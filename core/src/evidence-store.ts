// Async, non-blocking local evidence store with strict 7-day retention.
//
// Design constraints:
// - Zero synchronous I/O on the hot inference/UI path (preserves 60fps TUI).
// - Eager background capture right after each exchange: receipts live only 1h
//   in gateway memory and model-node sessions expire after unreferenced TTL,
//   so capturing at exchange time (with exponential backoff retry) is required
//   for later offline ZDR verification.
// - Digest-only: never persists prompt or reply plaintext.
// - Deduplicated on disk:
//     <storeDir>/attestations/<digest-hex>.json   (gateway report + Intel collateral)
//     <storeDir>/sessions/<sessionId>.json        (full upstream session + node collateral)
//     <storeDir>/exchanges/<YYYY-MM-DD>.jsonl     (per-day digest-only exchanges + receipts)
// - Bounded retention: automatically prunes artifacts older than `retentionMs` (default 7d).

import os from "node:os";
import {
  appendFile,
  mkdir,
  readFile,
  readdir,
  rename,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import {
  type AttestationReport,
  type ChannelBinding,
  type ReceiptEnvelope,
  type WorkloadKeyset,
  fromHex,
} from "@phala/aci-verifier";
import {
  PHALA_PCCS_URL,
  getCollateral,
  type Collateral,
} from "@phala/dcap-qvl";

import {
  type ArtifactFetchResult,
  fetchReceiptDetailed,
  fetchSessionDetailed,
} from "./aci-connection.ts";
import { PROVIDER_ID } from "./constants.ts";
import {
  type AttestationRecord,
  type ChatEvidenceBundle,
  type ChatTurn,
  type CollateralSnapshot,
  DEFAULT_RETENTION_MS,
  type EvidenceExchange,
  type EvidenceRecord,
  type ExchangeDeliveryStatus,
  type SessionArtifact,
  buildEvidenceBundle,
  citedSessionId,
  extractModelNodeEvidence,
} from "./chat-evidence.ts";

const MAX_CONCURRENCY = 2;
const MAX_PENDING_TASKS = 64;
const MAX_MEMORY_EXCHANGES = 512;
const PRUNE_INTERVAL_MS = 60 * 60 * 1000;
const COLLATERAL_TIMEOUT_MS = 15_000;
const RETRY_DELAYS_MS = [100, 200, 400, 800] as const;

export interface CaptureAttestationInput {
  origin: string;
  composeHash: string;
  workloadKeysetDigest: string;
  keyset: WorkloadKeyset;
  nonce?: string;
  channel?: ChannelBinding;
  report?: AttestationReport;
  verifiedAt: number;
  expiresAt: number;
}

export interface CaptureExchangeInput {
  receiptId: string;
  baseUrl: string;
  apiKey?: string;
  model?: string;
  capturedAt?: number;
  workloadKeysetDigest?: string;
  requestBodyHash?: string;
  responseBodyHash?: string;
  responseBytes?: number;
  delivery: ExchangeDeliveryStatus;
  deliveryError?: string;
  e2ee?: boolean;
  conversationSessionId?: string;
}

export interface EvidenceStoreOptions {
  /** Directory for 7-day local evidence persistence. Omit for memory-only mode. */
  storeDir?: string;
  /** Maximum artifact age in ms. Default: 7 days. */
  retentionMs?: number;
  /** PCCS URL for Intel DCAP collateral. Default: PHALA_PCCS_URL. */
  pccsUrl?: string;
  /** Whether to eagerly fetch Intel DCAP collateral on capture. Default: true. */
  captureCollateral?: boolean;
  /** Clock override for deterministic tests. */
  now?: () => number;
  /** Injectable fetchers for tests or custom transports. */
  fetchReceipt?: (
    apiKey: string,
    receiptId: string,
    options: { baseUrl: string; signal: AbortSignal },
  ) => Promise<ArtifactFetchResult>;
  fetchSession?: (
    sessionId: string,
    options: { apiKey?: string; baseUrl: string; signal: AbortSignal },
  ) => Promise<ArtifactFetchResult>;
  fetchCollateral?: (
    pccsUrl: string,
    quoteBytes: Uint8Array,
    options: { signal: AbortSignal; timeoutMs: number },
  ) => Promise<Collateral>;
  /** Retry delays override (ms) for deterministic tests. */
  retryDelaysMs?: readonly number[];
}

export interface ExportBundleOptions {
  /** Only include exchanges matching these receipt ids (if provided). */
  receiptIds?: readonly string[];
  /** Only include exchanges tagged with this conversation/session id (if provided). */
  conversationSessionId?: string;
  /** Optional local chat messages to hash into conversation.hash (plaintext is NOT written). */
  messages?: readonly ChatTurn[];
  /** Optional time window start (ms, inclusive). Clamped to the 7-day retention window. */
  since?: number;
  /** Max time (ms) to wait for in-flight background captures before exporting. Default: 5000. */
  flushTimeoutMs?: number;
}

function digestFileSlug(digest: string): string {
  return digest.replace(/^sha256:/i, "").replace(/[^a-zA-Z0-9_-]+/g, "").slice(0, 64) || "unknown";
}

function sessionFileSlug(sessionId: string): string {
  return sessionId.replace(/[^a-zA-Z0-9_-]+/g, "").slice(0, 64) || "unknown";
}

function utcDateKey(timestampMs: number): string {
  return new Date(timestampMs).toISOString().slice(0, 10);
}

function sleepAbortable(ms: number, signal: AbortSignal): Promise<boolean> {
  if (signal.aborted) return Promise.resolve(false);
  if (ms <= 0) return Promise.resolve(true);
  return new Promise((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve(true);
    }, ms);
    timer.unref?.();
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

async function atomicWriteJson(filePath: string, data: unknown): Promise<void> {
  const tmpPath = `${filePath}.${process.pid}.${Math.random().toString(36).slice(2, 8)}.tmp`;
  await writeFile(tmpPath, `${JSON.stringify(data)}\n`, "utf8");
  try {
    await rename(tmpPath, filePath);
  } catch (error) {
    await unlink(tmpPath).catch(() => {});
    throw error;
  }
}

export class EvidenceStore {
  private readonly storeDir?: string;
  private readonly retentionMs: number;
  private readonly pccsUrl: string;
  private readonly captureCollateral: boolean;
  private readonly now: () => number;
  private readonly retryDelaysMs: readonly number[];
  private readonly fetchReceiptFn: NonNullable<EvidenceStoreOptions["fetchReceipt"]>;
  private readonly fetchSessionFn: NonNullable<EvidenceStoreOptions["fetchSession"]>;
  private readonly fetchCollateralFn: NonNullable<EvidenceStoreOptions["fetchCollateral"]>;

  private readonly attestations = new Map<string, AttestationRecord>();
  private readonly sessions = new Map<string, SessionArtifact>();
  private readonly exchanges = new Map<string, EvidenceExchange & { conversationSessionId?: string }>();
  private readonly records = new Map<string, EvidenceRecord>();

  private readonly inflightCollateral = new Map<string, Promise<CollateralSnapshot | undefined>>();
  private readonly inflightSessions = new Map<string, Promise<SessionArtifact | undefined>>();
  private readonly pendingAttestations = new Set<string>();
  private readonly activeTasks = new Set<Promise<void>>();
  private readonly pendingQueue: Array<() => Promise<void>> = [];
  private runningCount = 0;

  private readonly abortController = new AbortController();
  private dirsReady?: Promise<void>;
  private lastPruneAt = 0;
  private closed = false;

  constructor(options: EvidenceStoreOptions = {}) {
    this.storeDir = options.storeDir;
    this.retentionMs = Math.max(1_000, options.retentionMs ?? DEFAULT_RETENTION_MS);
    this.pccsUrl = options.pccsUrl ?? PHALA_PCCS_URL;
    this.captureCollateral = options.captureCollateral ?? true;
    this.now = options.now ?? Date.now;
    this.retryDelaysMs = options.retryDelaysMs ?? RETRY_DELAYS_MS;
    this.fetchReceiptFn = options.fetchReceipt ?? ((apiKey, id, opts) => fetchReceiptDetailed(apiKey, id, opts));
    this.fetchSessionFn = options.fetchSession ?? ((id, opts) => fetchSessionDetailed(id, opts));
    this.fetchCollateralFn = options.fetchCollateral ?? ((url, quote, opts) => getCollateral(url, quote, opts));

    // Defer initial prune off the constructor path so startup is never delayed.
    if (this.storeDir) {
      const timer = setTimeout(() => {
        if (!this.closed) void this.pruneExpired().catch(() => {});
      }, 0);
      timer.unref?.();
    }
  }

  get recordedExchanges(): readonly EvidenceRecord[] {
    return [...this.records.values()];
  }

  clearMemoryRecords(): void {
    this.records.clear();
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.pendingQueue.length = 0;
    this.abortController.abort();
  }

  /** Wait up to `timeoutMs` for currently queued/in-flight background captures. */
  async flush(timeoutMs = 5_000): Promise<void> {
    const deadline = this.now() + Math.max(0, timeoutMs);
    while (this.activeTasks.size > 0 || this.pendingQueue.length > 0) {
      const remaining = deadline - this.now();
      if (remaining <= 0) break;
      const snapshot = [...this.activeTasks];
      if (snapshot.length === 0) break;
      await Promise.race([
        Promise.allSettled(snapshot),
        sleepAbortable(remaining, this.abortController.signal),
      ]);
      if (this.closed) break;
    }
  }

  /**
   * Capture a verified gateway attestation generation asynchronously.
   * Deduplicated by `workloadKeysetDigest`: subsequent calls for the same boot
   * are O(1) no-ops.
   */
  captureAttestation(input: CaptureAttestationInput): void {
    if (this.closed || !input.workloadKeysetDigest) return;
    const existing = this.attestations.get(input.workloadKeysetDigest);
    const merged: AttestationRecord = {
      origin: input.origin,
      composeHash: input.composeHash,
      workloadKeysetDigest: input.workloadKeysetDigest,
      keyset: input.keyset,
      ...(input.nonce ? { nonce: input.nonce } : existing?.nonce ? { nonce: existing.nonce } : {}),
      ...(input.channel ? { channel: input.channel } : existing?.channel ? { channel: existing.channel } : {}),
      ...(input.report ? { report: input.report } : existing?.report ? { report: existing.report } : {}),
      ...(existing?.collateral ? { collateral: existing.collateral } : {}),
      verifiedAt: input.verifiedAt,
      expiresAt: input.expiresAt,
    };
    this.attestations.set(input.workloadKeysetDigest, merged);

    const needsPersist = !existing || (!existing.report && Boolean(merged.report));
    const quoteHex = (merged.report?.attestation?.evidence as Record<string, unknown> | undefined)?.quote;
    const needsCollateral = this.captureCollateral
      && !merged.collateral
      && typeof quoteHex === "string"
      && quoteHex.length > 0;

    if (!needsPersist && !needsCollateral) return;
    if (this.pendingAttestations.has(merged.workloadKeysetDigest)) return;
    this.pendingAttestations.add(merged.workloadKeysetDigest);

    this.enqueue(async () => {
      try {
        if (this.closed) return;
        const current = this.attestations.get(merged.workloadKeysetDigest) ?? merged;
        if (needsPersist) {
          await this.persistAttestation(current);
        }
        const currentQuoteHex = (current.report?.attestation?.evidence as Record<string, unknown> | undefined)?.quote;
        if (this.captureCollateral && !current.collateral && typeof currentQuoteHex === "string" && currentQuoteHex.length > 0) {
          const snapshot = await this.fetchCollateralOnce(`gw:${current.workloadKeysetDigest}`, currentQuoteHex);
          if (snapshot && !this.closed) {
            const latest = this.attestations.get(current.workloadKeysetDigest) ?? current;
            const updated: AttestationRecord = { ...latest, collateral: snapshot };
            this.attestations.set(current.workloadKeysetDigest, updated);
            await this.persistAttestation(updated);
          }
        }
        this.maybeSchedulePrune();
      } finally {
        this.pendingAttestations.delete(merged.workloadKeysetDigest);
      }
    });
  }

  /**
   * Record an exchange immediately in memory (digest-only) and enqueue
   * background capture of its receipt, cited attested session, and model-node
   * Intel DCAP collateral. Never blocks the caller or UI.
   */
  captureExchange(input: CaptureExchangeInput): void {
    if (this.closed || !input.receiptId) return;
    const capturedAt = input.capturedAt ?? this.now();

    const record: EvidenceRecord = {
      receiptId: input.receiptId,
      baseUrl: input.baseUrl,
      ...(input.model ? { model: input.model } : {}),
      capturedAt,
      ...(input.workloadKeysetDigest ? { workloadKeysetDigest: input.workloadKeysetDigest } : {}),
      ...(input.requestBodyHash ? { requestBodyHash: input.requestBodyHash } : {}),
      ...(input.responseBodyHash ? { responseBodyHash: input.responseBodyHash } : {}),
      ...(input.responseBytes !== undefined ? { responseBytes: input.responseBytes } : {}),
      delivery: input.delivery,
      ...(input.deliveryError ? { deliveryError: input.deliveryError } : {}),
      ...(input.e2ee ? { e2ee: true } : {}),
      ...(input.conversationSessionId ? { conversationSessionId: input.conversationSessionId } : {}),
    };
    this.records.set(input.receiptId, record);
    this.evictOldMemoryRecords();

    const baseExchange: EvidenceExchange & { conversationSessionId?: string } = {
      receiptId: input.receiptId,
      baseUrl: input.baseUrl,
      ...(input.model ? { model: input.model } : {}),
      capturedAt,
      ...(input.workloadKeysetDigest ? { workloadKeysetDigest: input.workloadKeysetDigest } : {}),
      ...(input.requestBodyHash ? { requestBodyHash: input.requestBodyHash } : {}),
      ...(input.responseBodyHash ? { responseBodyHash: input.responseBodyHash } : {}),
      ...(input.responseBytes !== undefined ? { responseBytes: input.responseBytes } : {}),
      delivery: input.delivery,
      ...(input.deliveryError ? { deliveryError: input.deliveryError } : {}),
      ...(input.e2ee ? { e2ee: true } : {}),
      ...(input.conversationSessionId ? { conversationSessionId: input.conversationSessionId } : {}),
    };
    this.exchanges.set(input.receiptId, baseExchange);

    this.enqueue(async () => {
      if (this.closed) return;
      const finalized = { ...baseExchange };
      if (input.apiKey) {
        const receiptResult = await this.fetchWithRetry(() =>
          this.fetchReceiptFn(input.apiKey!, input.receiptId, {
            baseUrl: input.baseUrl,
            signal: this.abortController.signal,
          }),
        );
        if (receiptResult.ok && receiptResult.data) {
          finalized.receipt = receiptResult.data as ReceiptEnvelope;
          const digest = typeof receiptResult.data.workload_keyset_digest === "string"
            ? receiptResult.data.workload_keyset_digest
            : undefined;
          if (!finalized.workloadKeysetDigest && digest) finalized.workloadKeysetDigest = digest;
          const sid = citedSessionId(receiptResult.data);
          if (sid) {
            finalized.sessionId = sid;
            await this.ensureSessionCaptured(sid, input.baseUrl, input.apiKey);
          }
        } else {
          finalized.receiptError = receiptResult.error ?? "receipt fetch failed";
        }
      } else {
        finalized.receiptError = "no API key available to fetch receipt";
      }

      if (this.closed) return;
      this.exchanges.set(input.receiptId, finalized);
      this.evictOldMemoryExchanges();
      await this.persistExchange(finalized);
      this.maybeSchedulePrune();
    });
  }

  /**
   * Assemble a self-contained, digest-only ZDR proof bundle from the already
   * captured artifacts (memory + 7-day local store). Never uploads anything.
   */
  async exportBundle(options: ExportBundleOptions = {}): Promise<ChatEvidenceBundle> {
    await this.flush(options.flushTimeoutMs ?? 5_000);

    const now = this.now();
    const minTs = Math.max(now - this.retentionMs, options.since ?? 0);
    const idFilter = options.receiptIds ? new Set(options.receiptIds) : undefined;
    const convFilter = options.conversationSessionId;

    const allExchanges = await this.loadAllExchanges(minTs);
    const selected: EvidenceExchange[] = [];
    for (const ex of allExchanges) {
      if (ex.capturedAt < minTs) continue;
      if (idFilter && !idFilter.has(ex.receiptId)) continue;
      if (convFilter && ex.conversationSessionId && ex.conversationSessionId !== convFilter) continue;
      if (convFilter && !idFilter && !ex.conversationSessionId) continue;
      const { conversationSessionId: _omit, ...clean } = ex;
      selected.push(clean);
    }
    selected.sort((a, b) => a.capturedAt - b.capturedAt);

    const neededDigests = new Set<string>();
    const neededSessions = new Set<string>();
    for (const ex of selected) {
      const digest = ex.workloadKeysetDigest
        ?? (typeof ex.receipt?.workload_keyset_digest === "string"
          ? ex.receipt.workload_keyset_digest
          : undefined);
      if (digest) neededDigests.add(digest);
      const sid = ex.sessionId ?? (ex.receipt ? citedSessionId(ex.receipt as Record<string, unknown>) : undefined);
      if (sid) neededSessions.add(sid);
    }

    const attestations: Record<string, AttestationRecord> = {};
    for (const digest of neededDigests) {
      const record = await this.loadAttestation(digest);
      if (record) attestations[digest] = record;
    }

    const sessions: Record<string, SessionArtifact> = {};
    for (const sid of neededSessions) {
      const artifact = await this.loadSession(sid);
      if (artifact) sessions[sid] = artifact;
    }

    return buildEvidenceBundle({
      messages: options.messages,
      exchanges: selected,
      attestations,
      sessions,
      sessionId: options.conversationSessionId,
      exportedAt: new Date(now),
    });
  }

  /**
   * Delete expired local evidence older than `retentionMs` (default 7 days).
   * Returns counts of removed files for diagnostics/tests.
   */
  async pruneExpired(nowMs = this.now()): Promise<{ exchanges: number; attestations: number; sessions: number }> {
    const removed = { exchanges: 0, attestations: 0, sessions: 0 };
    if (!this.storeDir) return removed;
    this.lastPruneAt = nowMs;

    const cutoff = nowMs - this.retentionMs;
    const cutoffDay = utcDateKey(cutoff);

    // 1. Prune expired daily exchange files & collect still-referenced digests/sessions.
    const referencedDigests = new Set<string>();
    const referencedSessions = new Set<string>();
    const exchangesDir = join(this.storeDir, "exchanges");
    for (const file of await safeReadDir(exchangesDir)) {
      if (!file.endsWith(".jsonl")) continue;
      const day = file.slice(0, -6);
      if (day < cutoffDay) {
        if (await safeUnlink(join(exchangesDir, file))) removed.exchanges++;
        continue;
      }
      // Scan surviving days to keep referenced attestations/sessions alive.
      for (const entry of await readJsonlFile(join(exchangesDir, file))) {
        if (typeof entry.capturedAt === "number" && entry.capturedAt < cutoff) continue;
        if (typeof entry.workloadKeysetDigest === "string") {
          referencedDigests.add(digestFileSlug(entry.workloadKeysetDigest));
        }
        if (typeof entry.sessionId === "string") {
          referencedSessions.add(sessionFileSlug(entry.sessionId));
        }
      }
    }

    // 2. Prune expired unreferenced attestations.
    const attestationsDir = join(this.storeDir, "attestations");
    for (const file of await safeReadDir(attestationsDir)) {
      if (!file.endsWith(".json")) continue;
      const slug = file.slice(0, -5);
      if (referencedDigests.has(slug)) continue;
      const fullPath = join(attestationsDir, file);
      if (await isFileOlderThan(fullPath, cutoff)) {
        if (await safeUnlink(fullPath)) removed.attestations++;
      }
    }

    // 3. Prune expired unreferenced sessions.
    const sessionsDir = join(this.storeDir, "sessions");
    for (const file of await safeReadDir(sessionsDir)) {
      if (!file.endsWith(".json")) continue;
      const slug = file.slice(0, -5);
      if (referencedSessions.has(slug)) continue;
      const fullPath = join(sessionsDir, file);
      if (await isFileOlderThan(fullPath, cutoff)) {
        if (await safeUnlink(fullPath)) removed.sessions++;
      }
    }

    // 4. Prune in-memory caches past retention.
    for (const [id, ex] of this.exchanges) {
      if (ex.capturedAt < cutoff) this.exchanges.delete(id);
    }
    for (const [id, rec] of this.records) {
      if (rec.capturedAt < cutoff) this.records.delete(id);
    }

    return removed;
  }

  // -------------------------------------------------------------------------
  // Internal async queue & persistence helpers
  // -------------------------------------------------------------------------

  private enqueue(task: () => Promise<void>): void {
    if (this.closed) return;
    if (this.pendingQueue.length >= MAX_PENDING_TASKS) {
      this.pendingQueue.shift();
    }
    this.pendingQueue.push(task);
    this.pump();
  }

  private pump(): void {
    while (!this.closed && this.runningCount < MAX_CONCURRENCY && this.pendingQueue.length > 0) {
      const next = this.pendingQueue.shift()!;
      this.runningCount++;
      const promise = Promise.resolve()
        .then(next)
        .catch(() => {
          // Background evidence capture must never throw unhandled rejections.
        })
        .finally(() => {
          this.runningCount--;
          this.activeTasks.delete(promise);
          this.pump();
        });
      this.activeTasks.add(promise);
    }
  }

  private async fetchWithRetry(
    attempt: () => Promise<ArtifactFetchResult>,
  ): Promise<ArtifactFetchResult> {
    let last: ArtifactFetchResult = { ok: false, error: "aborted", retryable: false };
    for (let i = 0; i <= this.retryDelaysMs.length; i++) {
      if (this.closed || this.abortController.signal.aborted) {
        return { ok: false, error: "aborted", retryable: false };
      }
      last = await attempt();
      if (last.ok || !last.retryable || i === this.retryDelaysMs.length) return last;
      const ok = await sleepAbortable(this.retryDelaysMs[i], this.abortController.signal);
      if (!ok) return { ok: false, error: "aborted", retryable: false };
    }
    return last;
  }

  private ensureSessionCaptured(
    sessionId: string,
    baseUrl: string,
    apiKey?: string,
  ): Promise<SessionArtifact | undefined> {
    const inflight = this.inflightSessions.get(sessionId);
    if (inflight) return inflight;

    const promise = (async (): Promise<SessionArtifact | undefined> => {
      const cached = await this.loadSession(sessionId);
      if (cached) {
        if (this.captureCollateral && !cached.collateral) {
          const extracted = extractModelNodeEvidence(cached.document);
          if (extracted.quoteHex) {
            const snapshot = await this.fetchCollateralOnce(`session:${sessionId}`, extracted.quoteHex);
            if (snapshot && !this.closed) {
              const latest = this.sessions.get(sessionId) ?? cached;
              const updated: SessionArtifact = { ...latest, collateral: snapshot };
              this.sessions.set(sessionId, updated);
              await this.persistSession(updated);
              return updated;
            }
          }
        }
        return cached;
      }

      const result = await this.fetchWithRetry(() =>
        this.fetchSessionFn(sessionId, {
          apiKey,
          baseUrl,
          signal: this.abortController.signal,
        }),
      );
      if (!result.ok || !result.data || this.closed) return undefined;
      const artifact: SessionArtifact = {
        sessionId,
        baseUrl,
        fetchedAt: this.now(),
        document: result.data,
      };
      this.sessions.set(sessionId, artifact);
      await this.persistSession(artifact);

      if (this.captureCollateral) {
        const extracted = extractModelNodeEvidence(artifact.document);
        if (extracted.quoteHex) {
          const snapshot = await this.fetchCollateralOnce(`session:${sessionId}`, extracted.quoteHex);
          if (snapshot && !this.closed) {
            artifact.collateral = snapshot;
            this.sessions.set(sessionId, artifact);
            await this.persistSession(artifact);
          }
        }
      }
      return artifact;
    })().finally(() => {
      this.inflightSessions.delete(sessionId);
    });

    this.inflightSessions.set(sessionId, promise);
    return promise;
  }

  private async fetchCollateralOnce(
    key: string,
    quoteHex: string,
  ): Promise<CollateralSnapshot | undefined> {
    const existing = this.inflightCollateral.get(key);
    if (existing) return existing;

    const promise = (async (): Promise<CollateralSnapshot | undefined> => {
      if (this.closed) return undefined;
      try {
        const quoteBytes = fromHex(quoteHex);
        const data = await this.fetchCollateralFn(this.pccsUrl, quoteBytes, {
          signal: this.abortController.signal,
          timeoutMs: COLLATERAL_TIMEOUT_MS,
        });
        const fetchedAt = this.now();
        return {
          source: this.pccsUrl,
          fetchedAt,
          appraisedAt: Math.floor(fetchedAt / 1000),
          data,
        };
      } catch {
        return undefined;
      }
    })().finally(() => {
      this.inflightCollateral.delete(key);
    });

    this.inflightCollateral.set(key, promise);
    return promise;
  }

  private async ensureDirs(): Promise<void> {
    if (!this.storeDir) return;
    if (!this.dirsReady) {
      this.dirsReady = Promise.all([
        mkdir(join(this.storeDir, "attestations"), { recursive: true }),
        mkdir(join(this.storeDir, "sessions"), { recursive: true }),
        mkdir(join(this.storeDir, "exchanges"), { recursive: true }),
      ]).then(() => {});
    }
    await this.dirsReady;
  }

  private async persistAttestation(record: AttestationRecord): Promise<void> {
    if (!this.storeDir || this.closed) return;
    try {
      await this.ensureDirs();
      const filePath = join(this.storeDir, "attestations", `${digestFileSlug(record.workloadKeysetDigest)}.json`);
      await atomicWriteJson(filePath, record);
    } catch {
      // Disk errors must never disrupt inference.
    }
  }

  private async persistSession(artifact: SessionArtifact): Promise<void> {
    if (!this.storeDir || this.closed) return;
    try {
      await this.ensureDirs();
      const filePath = join(this.storeDir, "sessions", `${sessionFileSlug(artifact.sessionId)}.json`);
      await atomicWriteJson(filePath, artifact);
    } catch {
      // Disk errors must never disrupt inference.
    }
  }

  private async persistExchange(
    exchange: EvidenceExchange & { conversationSessionId?: string },
  ): Promise<void> {
    if (!this.storeDir || this.closed) return;
    try {
      await this.ensureDirs();
      const filePath = join(this.storeDir, "exchanges", `${utcDateKey(exchange.capturedAt)}.jsonl`);
      await appendFile(filePath, `${JSON.stringify(exchange)}\n`, "utf8");
    } catch {
      // Disk errors must never disrupt inference.
    }
  }

  private async loadAttestation(digest: string): Promise<AttestationRecord | undefined> {
    const mem = this.attestations.get(digest);
    if (mem) return mem;
    if (!this.storeDir) return undefined;
    try {
      const filePath = join(this.storeDir, "attestations", `${digestFileSlug(digest)}.json`);
      const parsed = JSON.parse(await readFile(filePath, "utf8")) as AttestationRecord;
      if (parsed && parsed.workloadKeysetDigest === digest) {
        this.attestations.set(digest, parsed);
        return parsed;
      }
    } catch {
      // Missing or corrupted file.
    }
    return undefined;
  }

  private async loadSession(sessionId: string): Promise<SessionArtifact | undefined> {
    const mem = this.sessions.get(sessionId);
    if (mem) return mem;
    if (!this.storeDir) return undefined;
    try {
      const filePath = join(this.storeDir, "sessions", `${sessionFileSlug(sessionId)}.json`);
      const parsed = JSON.parse(await readFile(filePath, "utf8")) as SessionArtifact;
      if (parsed && parsed.sessionId === sessionId) {
        this.sessions.set(sessionId, parsed);
        return parsed;
      }
    } catch {
      // Missing or corrupted file.
    }
    return undefined;
  }

  private async loadAllExchanges(
    minTs: number,
  ): Promise<Array<EvidenceExchange & { conversationSessionId?: string }>> {
    const byId = new Map<string, EvidenceExchange & { conversationSessionId?: string }>();
    if (this.storeDir) {
      const minDay = utcDateKey(minTs);
      const dir = join(this.storeDir, "exchanges");
      const files = (await safeReadDir(dir)).filter((f) => f.endsWith(".jsonl")).sort();
      for (const file of files) {
        const day = file.slice(0, -6);
        if (day < minDay) continue;
        for (const raw of await readJsonlFile(join(dir, file))) {
          if (typeof raw.receiptId !== "string" || typeof raw.capturedAt !== "number") continue;
          if (raw.capturedAt < minTs) continue;
          byId.set(raw.receiptId, raw as unknown as EvidenceExchange & { conversationSessionId?: string });
        }
      }
    }
    for (const [id, ex] of this.exchanges) {
      if (ex.capturedAt >= minTs) byId.set(id, ex);
    }
    return [...byId.values()];
  }

  private maybeSchedulePrune(): void {
    if (!this.storeDir || this.closed) return;
    if (this.now() - this.lastPruneAt < PRUNE_INTERVAL_MS) return;
    this.lastPruneAt = this.now();
    this.enqueue(async () => {
      await this.pruneExpired();
    });
  }

  private evictOldMemoryRecords(): void {
    while (this.records.size > MAX_MEMORY_EXCHANGES) {
      const first = this.records.keys().next().value;
      if (!first) break;
      this.records.delete(first);
    }
  }

  private evictOldMemoryExchanges(): void {
    while (this.exchanges.size > MAX_MEMORY_EXCHANGES) {
      const first = this.exchanges.keys().next().value;
      if (!first) break;
      this.exchanges.delete(first);
    }
  }
}

export function createEvidenceCollector(options: EvidenceStoreOptions = {}): EvidenceStore {
  return new EvidenceStore(options);
}

let activeEvidenceStore: EvidenceStore | undefined;

/** @internal Wire the active provider's EvidenceStore for top-level exportChatEvidence(). */
export function setActiveEvidenceStore(store: EvidenceStore | undefined): void {
  activeEvidenceStore = store;
}

/** @internal Clear active store only if it matches `store`. */
export function clearActiveEvidenceStore(store: EvidenceStore): void {
  if (activeEvidenceStore === store) activeEvidenceStore = undefined;
}

/** Default 7-day evidence store directory (zero Pi host dependency). */
export function getDefaultEvidenceDir(providerId = PROVIDER_ID): string {
  const agentDir = process.env.PI_CODING_AGENT_DIR?.trim() || join(os.homedir(), ".pi", "agent");
  return join(agentDir, "evidence", providerId);
}

export interface ExportChatEvidenceOptions extends ExportBundleOptions {
  /** Use an explicit EvidenceStore instance instead of the active/default store. */
  store?: EvidenceStore;
  /** Read from a specific evidence store directory (defaults to getDefaultEvidenceDir()). */
  storeDir?: string;
  /** Retention window override in ms (default: 7 days). */
  retentionMs?: number;
  /** Optional file path; when set, writes the formatted JSON bundle to disk. */
  outputPath?: string;
}

/**
 * Programmatic SDK entrypoint: export a digest-only ZDR proof bundle from the
 * active provider's live EvidenceStore (flushing in-flight captures) or from
 * the 7-day local store on disk. Works with zero Pi TUI/host dependencies.
 */
export async function exportChatEvidence(
  options: ExportChatEvidenceOptions = {},
): Promise<ChatEvidenceBundle> {
  let bundle: ChatEvidenceBundle;
  if (options.store) {
    bundle = await options.store.exportBundle(options);
  } else if (!options.storeDir && activeEvidenceStore) {
    bundle = await activeEvidenceStore.exportBundle(options);
  } else {
    const temp = new EvidenceStore({
      storeDir: options.storeDir ?? getDefaultEvidenceDir(),
      retentionMs: options.retentionMs,
      captureCollateral: false,
    });
    try {
      bundle = await temp.exportBundle(options);
    } finally {
      temp.close();
    }
  }
  if (options.outputPath) {
    await writeFile(options.outputPath, `${JSON.stringify(bundle, null, 2)}\n`, "utf8");
  }
  return bundle;
}

async function safeReadDir(dir: string): Promise<string[]> {
  try {
    return await readdir(dir);
  } catch {
    return [];
  }
}

async function safeUnlink(filePath: string): Promise<boolean> {
  try {
    await unlink(filePath);
    return true;
  } catch {
    return false;
  }
}

async function isFileOlderThan(filePath: string, cutoffMs: number): Promise<boolean> {
  try {
    const info = await stat(filePath);
    return info.mtimeMs < cutoffMs;
  } catch {
    return false;
  }
}

async function readJsonlFile(filePath: string): Promise<Array<Record<string, unknown>>> {
  try {
    const text = await readFile(filePath, "utf8");
    const out: Array<Record<string, unknown>> = [];
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          out.push(parsed as Record<string, unknown>);
        }
      } catch {
        // Skip malformed line without losing the rest of the day's records.
      }
    }
    return out;
  } catch {
    return [];
  }
}
