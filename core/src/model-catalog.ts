import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdir, rename, unlink, writeFile } from "node:fs/promises";
import { join } from "node:path";

import {
  type AciServerModel,
  catalogEtag,
  filterCatalogModels,
  modelCatalogEndpoint,
  requestModelCatalog,
} from "./models.ts";
import { RefreshTask, type RefreshTaskOptions } from "./refresh-task.ts";

const FRESH_MS = 30 * 60_000;
const DISK_TTL_MS = 7 * 24 * 60 * 60_000;

interface Snapshot {
  raw: AciServerModel[];
  etag?: string;
  checkedAt: number;
}

interface Scope {
  url: string;
  apiKey: string;
  file: string;
  snapshot?: Snapshot;
  task: RefreshTask<void>;
  explicitWaiters: number;
  backgroundDemand: boolean;
}

export interface CatalogRefreshOptions {
  explicit?: boolean;
  force?: boolean;
  signal?: AbortSignal;
}

export interface CatalogSnapshotStatus {
  checkedAt?: number;
  refreshing: boolean;
  lastError?: string;
  nextRetryAt?: number;
}

interface CatalogDependencies extends RefreshTaskOptions {
  fetch?: typeof fetch;
}

function loadSnapshot(file: string, now: number): Snapshot | undefined {
  try {
    const data = JSON.parse(readFileSync(file, "utf8"));
    if (data?.version !== 1 || typeof data.checkedAt !== "number" ||
        !(data.checkedAt <= now && data.checkedAt >= now - DISK_TTL_MS)) return undefined;
    const raw = filterCatalogModels(data.raw);
    if (!raw.length) return undefined;
    return { raw, checkedAt: data.checkedAt, etag: catalogEtag(data.etag) };
  } catch {
    // Missing, invalid and unreadable caches all behave like a cold start.
    return undefined;
  }
}

async function saveSnapshot(directory: string, file: string, snapshot: Snapshot, signal: AbortSignal) {
  if (signal.aborted) return;
  const tmp = `${file}.${randomUUID()}.tmp`;
  try {
    const data = JSON.stringify({ version: 1, ...snapshot });
    await mkdir(directory, { recursive: true, mode: 0o700 });
    if (signal.aborted) return;
    await writeFile(tmp, data, { flag: "wx", mode: 0o600, signal });
    if (!signal.aborted) await rename(tmp, file);
  } catch {
    // Disk cache is best effort; a failure never invalidates the in-memory snapshot.
  } finally {
    await unlink(tmp).catch(() => {});
  }
}

/** Session-local catalog with a best-effort cache scoped to endpoint and account. */
export class PhalaModelCatalog {
  private readonly cacheDirectory: string;
  private readonly onChange: (raw: AciServerModel[]) => void;
  private readonly deps: CatalogDependencies;
  private readonly now: () => number;
  private readonly empty: AciServerModel[] = [];
  private scope?: Scope;
  private active = false;
  private disposed = false;

  constructor(cacheDirectory: string, onChange: (raw: AciServerModel[]) => void, deps: CatalogDependencies = {}) {
    this.cacheDirectory = cacheDirectory;
    this.onChange = onChange;
    this.deps = deps;
    this.now = deps.now ?? Date.now;
  }

  /** Hydrate on effective identity changes only. Same identity returns the
   * current in-memory snapshot with no disk I/O. Treat snapshots as read-only.
   * Configuration alone never starts network work or fires onChange. */
  configure(baseUrl: string, apiKey: string): AciServerModel[] {
    if (this.disposed) return this.empty;
    const url = apiKey ? modelCatalogEndpoint(baseUrl) : undefined;
    if (url && this.scope?.url === url && this.scope.apiKey === apiKey) {
      return this.scope.snapshot?.raw ?? this.empty;
    }
    this.scope?.task.stop();
    this.scope = undefined;
    if (!url) return this.empty;
    const id = createHash("sha256").update(JSON.stringify([url, apiKey])).digest("hex");
    const file = join(this.cacheDirectory, `catalog-${id}.json`);
    const scope: Scope = {
      url, apiKey, file,
      snapshot: loadSnapshot(file, this.now()),
      task: new RefreshTask((signal) => this.fetch(scope, signal), this.deps),
      explicitWaiters: 0,
      backgroundDemand: false,
    };
    this.scope = scope;
    return scope.snapshot?.raw ?? this.empty;
  }

  get raw(): AciServerModel[] {
    return this.scope?.snapshot?.raw ?? this.empty;
  }

  get status(): CatalogSnapshotStatus {
    const scope = this.scope;
    if (!scope) return { refreshing: false };
    const rawError = scope.task.lastError;
    const lastError = rawError === undefined
      ? undefined
      : rawError instanceof Error
        ? rawError.message
        : String(rawError);
    const nextAllowedAt = scope.task.nextAllowedAt;
    const nextRetryAt = Number.isFinite(nextAllowedAt) && nextAllowedAt > this.now()
      ? nextAllowedAt
      : undefined;
    return {
      checkedAt: scope.snapshot?.checkedAt,
      refreshing: Boolean(scope.task.inflight),
      ...(lastError ? { lastError } : {}),
      ...(nextRetryAt !== undefined ? { nextRetryAt } : {}),
    };
  }

  setActive(active: boolean): void {
    if (this.disposed) return;
    if (active) {
      this.active = true;
      void this.refresh();
    } else if (this.active) {
      this.active = false;
      if (this.scope) {
        this.scope.backgroundDemand = false;
        if (this.scope.explicitWaiters === 0) this.scope.task.stop();
      }
    }
  }

  /** Demand-driven refresh: honors freshness unless `force` is set, and always
   * respects retry cooldown. Supports caller cancellation via `signal`. */
  async refresh({ explicit = false, force = false, signal }: CatalogRefreshOptions = {}): Promise<void> {
    const scope = this.scope;
    if (!scope || (!this.active && !explicit) || signal?.aborted) return;
    const fresh = scope.snapshot && this.now() - scope.snapshot.checkedAt < FRESH_MS;
    if (!force && fresh && !scope.task.inflight) return;
    // A retry already running without explicit waiters belongs to the active
    // provider. Selection alone does not own a new caller's forced request.
    if (!scope.task.inflight) scope.backgroundDemand = false;
    if (this.active && (!explicit || (scope.task.inflight && scope.explicitWaiters === 0))) {
      scope.backgroundDemand = true;
    }
    if (explicit) scope.explicitWaiters++;
    try {
      const pending = scope.task.request();
      if (!signal) {
        await pending;
      } else {
        let onAbort: (() => void) | undefined;
        try {
          await Promise.race([
            pending,
            new Promise<void>((resolve) => {
              onAbort = () => resolve();
              signal.addEventListener("abort", onAbort, { once: true });
            }),
          ]);
        } finally {
          if (onAbort) signal.removeEventListener("abort", onAbort);
        }
      }
    } finally {
      if (explicit) scope.explicitWaiters--;
      if (this.scope === scope && scope.explicitWaiters === 0 &&
          (!this.active || (signal?.aborted && !scope.backgroundDemand))) {
        scope.task.stop();
      }
    }
  }

  dispose(): void {
    this.disposed = true;
    this.active = false;
    this.scope?.task.stop();
    this.scope = undefined;
  }

  private async fetch(scope: Scope, signal: AbortSignal): Promise<void> {
    const previous = scope.snapshot;
    const result = await requestModelCatalog(scope.url, scope.apiKey, {
      fetch: this.deps.fetch, now: this.now, signal, etag: previous?.etag,
      setTimer: this.deps.setTimer, clearTimer: this.deps.clearTimer,
    });
    if (signal.aborted || this.scope !== scope) return;
    const raw = "raw" in result ? result.raw : previous?.raw;
    if (!raw) return;
    const changed = !previous || (raw !== previous.raw && JSON.stringify(raw) !== JSON.stringify(previous.raw));
    const next = { raw: changed ? raw : (previous?.raw ?? raw), etag: result.etag, checkedAt: this.now() };
    scope.snapshot = next;
    if (changed) {
      try {
        this.onChange(raw);
      } catch {
        // Consumer publication errors must not trigger network retries.
      }
    }
    await saveSnapshot(this.cacheDirectory, scope.file, next, signal);
  }
}
