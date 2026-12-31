import {
  AciError,
  AciFormatError,
  type AttestationReport,
  type ChannelBinding,
  type WorkloadKeyset,
} from "@phala/aci-verifier";
import {
  AciConnectionError,
  connectAci,
  type AciConnection,
  type ConnectAciOptions,
} from "@phala/aci-verifier/runtime";
import {
  type EvidenceRecord,
  hashRequestBody,
  teeResponseStream,
} from "./chat-evidence.ts";
import { DEFAULT_ATTESTATION_FETCH_TIMEOUT_MS, HEADER_ACI_KEYSET_DIGEST, HEADER_RECEIPT_ID } from "./constants.ts";
import {
  deriveE2eeChannel,
  E2eeError,
  verifyE2eeService,
  type E2eeProtocolSpec,
  type VerifiedE2eeService,
} from "./e2ee.ts";
import type { EvidenceStore, ExportBundleOptions } from "./evidence-store.ts";
import type { ChatEvidenceBundle } from "./chat-evidence.ts";
import { RefreshFailure, RefreshTask, retryAfterMs, type RefreshTaskOptions } from "./refresh-task.ts";

export type InferenceEndpoint = {
  baseUrl: string;
  apiKey: string;
  acceptedComposeHashes?: readonly string[];
};
export type InferenceRoutingConfig = {
  primary: InferenceEndpoint;
  backup?: InferenceEndpoint & { models: ReadonlySet<string> };
  pinningEnabled: boolean;
  e2eeEnabled?: boolean;
  requireVerified?: boolean;
  failOpenOnUnpinned: boolean;
};

export interface VerifiedRouteInfo {
  origin: string;
  keyset: WorkloadKeyset;
  workloadKeysetDigest: string;
  composeHash?: string;
  verifiedAt: number;
  expiresAt: number;
  report?: AttestationReport;
  nonce?: string;
  channel?: ChannelBinding;
  tlsPinned: boolean;
  e2eeProtocol?: string;
}

/** Definitive pre-send gate failure, safe to distinguish from I/O after admission. */
export class PhalaRequestBlocked extends Error {
  constructor(message = "Phala could not establish a verified route. No inference request was sent. See /attestation or choose a different model.") {
    super(message);
    this.name = "PhalaRequestBlocked";
  }
}

interface RouterDeps extends RefreshTaskOptions {
  connect?: (options: ConnectAciOptions) => Promise<AciConnection>;
  verifyE2ee?: typeof verifyE2eeService;
  fetch?: typeof fetch;
  evidenceStore?: EvidenceStore;
  admissionTimeoutMs?: number;
  connectionTimeoutMs?: number;
}

type Route = "/chat/completions" | "/systemone";
const ROUTES = ["/chat/completions", "/systemone"] as const;
const ADMISSION_TIMEOUT_MS = 5_000;
const CONNECTION_TIMEOUT_MS = 45_000;
const TIMEOUT = Symbol("timeout");

interface Target {
  baseUrl: string;
  origin: string;
  path: string;
  host: string;
  apiKey: string;
  acceptedComposeHashes?: readonly string[];
}

function normalizeComposeHashes(hashes: readonly string[] | undefined): string[] | undefined {
  if (!hashes || hashes.length === 0) return undefined;
  return [...new Set(hashes.map((hash) => hash.trim().toLowerCase()).filter(Boolean))];
}

function sameComposeHashes(a: readonly string[] | undefined, b: readonly string[] | undefined): boolean {
  const left = a ?? [];
  const right = b ?? [];
  return left.length === right.length && left.every((hash, index) => hash === right[index]);
}

function targetFor(endpoint: InferenceEndpoint): Target {
  let url: URL;
  try { url = new URL(endpoint.baseUrl); } catch { throw unavailable("Invalid Phala inference endpoint."); }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw unavailable("Phala inference endpoints must use HTTPS without credentials, query or fragment.");
  }
  const path = url.pathname.replace(/\/+$/, "");
  return {
    baseUrl: `${url.origin}${path}`,
    origin: url.origin,
    path,
    host: url.host,
    apiKey: endpoint.apiKey,
    acceptedComposeHashes: normalizeComposeHashes(endpoint.acceptedComposeHashes),
  };
}

function match(target: Target, request: Request): Route | undefined {
  const url = new URL(request.url);
  if (request.method === "POST" && url.origin === target.origin) {
    return ROUTES.find((route) => url.pathname === `${target.path}${route}`);
  }
}

function unavailable(message: string): Error {
  const error = new Error(message);
  error.name = "PhalaInferenceError";
  return error;
}

const preSendAborts = new WeakSet<object>();

function aborted(): DOMException {
  return new DOMException("Phala inference request was cancelled.", "AbortError");
}

function abortedPreSend(): DOMException {
  const error = aborted();
  preSendAborts.add(error);
  return error;
}

/** True when the router rejected with an abort before dispatching any inference request. */
export function isPreSendAbort(error: unknown): boolean {
  return typeof error === "object" && error !== null && preSendAborts.has(error);
}

interface Verified {
  connection?: AciConnection;
  info: VerifiedRouteInfo;
  e2ee?: { protocol: E2eeProtocolSpec; fetch: typeof fetch };
  digest: string;
  expiresAt: number;
  renewAt: number;
}

class AdmissionFailure extends RefreshFailure {
  readonly kind: "transient-bootstrap" | "transient" | "untrusted" | "permanent";

  constructor(message: string, kind: AdmissionFailure["kind"], delay = 0) {
    super(message, kind === "transient-bootstrap" || kind === "transient", delay);
    this.kind = kind;
  }
}

interface TrustHistory {
  everVerified: boolean;
  untrusted: boolean;
}

interface EndpointRun {
  target: Target;
  pinningEnabled: boolean;
  e2eeEnabled: boolean;
  task: RefreshTask<void>;
  trust: TrustHistory;
  verified?: Verified;
  failure?: AdmissionFailure;
  suspect: boolean;
  disposed: boolean;
}

interface Routing {
  primary: EndpointRun;
  backup?: EndpointRun;
  models: ReadonlySet<string>;
  pinningEnabled: boolean;
  e2eeEnabled: boolean;
  requireVerified: boolean;
  failOpenOnUnpinned: boolean;
  changed: AbortController;
}

/** Provider-local admission gate. After selecting a transport, no alternate
 * endpoint (or downgrade) may receive the same inference request. */
export class PhalaInferenceRouter {
  private routing?: Routing;
  private receipt?: { id: string; endpoint: InferenceEndpoint };
  private exchanges: EvidenceRecord[] = [];
  private conversationSessionId?: string;
  private readonly origins = new Map<string, TrustHistory>();
  private configError?: string;
  private active = false;
  private activeModel?: string;
  private demand = 0;
  private closed = false;
  private readonly connect: NonNullable<RouterDeps["connect"]>;
  private readonly verifyE2ee: NonNullable<RouterDeps["verifyE2ee"]>;
  private readonly plainFetch: typeof fetch;
  private readonly evidenceStore?: EvidenceStore;
  private readonly now: () => number;
  private readonly admissionTimeoutMs: number;
  private readonly connectionTimeoutMs: number;
  private readonly timing: RouterDeps;

  constructor(deps: RouterDeps = {}) {
    this.connect = deps.connect ?? connectAci;
    this.verifyE2ee = deps.verifyE2ee ?? verifyE2eeService;
    this.plainFetch = deps.fetch ?? globalThis.fetch;
    this.evidenceStore = deps.evidenceStore;
    this.now = deps.now ?? Date.now;
    this.admissionTimeoutMs = deps.admissionTimeoutMs ?? ADMISSION_TIMEOUT_MS;
    this.connectionTimeoutMs = deps.connectionTimeoutMs ?? CONNECTION_TIMEOUT_MS;
    this.timing = deps;
  }

  setConversationSessionId(sessionId?: string): void {
    this.conversationSessionId = sessionId;
  }

  /** Export a digest-only ZDR proof bundle from this router's EvidenceStore. */
  async exportEvidence(options: ExportBundleOptions = {}): Promise<ChatEvidenceBundle> {
    if (!this.evidenceStore) {
      throw new Error("PhalaInferenceRouter was constructed without an evidenceStore; pass { evidenceStore } to enable exportEvidence().");
    }
    return this.evidenceStore.exportBundle({
      ...(this.conversationSessionId && !options.conversationSessionId && !options.receiptIds
        ? { conversationSessionId: this.conversationSessionId }
        : {}),
      ...options,
    });
  }

  configure(config: InferenceRoutingConfig): void {
    if (this.closed) return;
    let primary: Target;
    try { primary = targetFor(config.primary); }
    catch {
      this.resetRuns();
      this.configError = "Phala inference requires a valid HTTPS primary endpoint.";
      return;
    }
    this.configError = undefined;
    const e2eeEnabled = Boolean(config.e2eeEnabled);
    const requireVerified = Boolean(config.requireVerified);
    const models = new Set(config.backup?.models);
    let backup: Target | undefined;
    if (config.backup && models.size) {
      try { backup = targetFor(config.backup); } catch { /* Invalid opt-in never becomes a route. */ }
    }
    const independent = backup && backup.origin !== primary.origin &&
      backup.apiKey && backup.apiKey !== primary.apiKey ? backup : undefined;
    const previous = this.routing;
    const sameEndpoint = (run: EndpointRun | undefined, target: Target | undefined) =>
      Boolean(run && target) &&
      run!.target.baseUrl === target!.baseUrl &&
      run!.target.apiKey === target!.apiKey &&
      run!.pinningEnabled === config.pinningEnabled &&
      run!.e2eeEnabled === e2eeEnabled &&
      sameComposeHashes(run!.target.acceptedComposeHashes, target!.acceptedComposeHashes);
    const samePrimary = sameEndpoint(previous?.primary, primary);
    const sameBackup = (!previous?.backup && !independent) || sameEndpoint(previous?.backup, independent);
    const sameModels = independent
      ? Boolean(previous) && models.size === previous!.models.size && [...models].every((id) => previous!.models.has(id))
      : !previous?.backup;
    if (
      previous &&
      samePrimary &&
      sameBackup &&
      previous.pinningEnabled === config.pinningEnabled &&
      previous.e2eeEnabled === e2eeEnabled &&
      previous.failOpenOnUnpinned === config.failOpenOnUnpinned &&
      sameModels
    ) {
      previous.requireVerified = requireVerified;
      return;
    }

    if (!samePrimary) this.dispose(previous?.primary);
    if (!sameBackup) this.dispose(previous?.backup);
    previous?.changed.abort();
    this.receipt = undefined;
    this.routing = {
      primary: previous && samePrimary ? previous.primary : this.endpoint(primary, config.pinningEnabled, e2eeEnabled),
      backup: previous && sameBackup ? previous.backup : independent && this.endpoint(independent, config.pinningEnabled, e2eeEnabled),
      models: independent ? models : new Set(),
      pinningEnabled: config.pinningEnabled,
      e2eeEnabled,
      requireVerified,
      failOpenOnUnpinned: config.failOpenOnUnpinned,
      changed: new AbortController(),
    };
    if (!config.pinningEnabled && !e2eeEnabled) this.stop();
    else this.warmSelected();
  }

  setActive(active: boolean, modelId?: string): void {
    if (this.closed || (this.active === active && this.activeModel === modelId)) return;
    this.active = active;
    this.activeModel = modelId;
    if (active) this.warmSelected();
    if (this.demand === 0) this.stopInactive();
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.exchanges = [];
    this.resetRuns();
  }

  get recordedExchanges(): readonly EvidenceRecord[] {
    return this.exchanges.slice();
  }

  clearRecordedExchanges(): void {
    this.exchanges = [];
  }

  private resetRuns(): void {
    this.receipt = undefined;
    this.routing?.changed.abort();
    this.dispose(this.routing?.primary);
    this.dispose(this.routing?.backup);
    this.routing = undefined;
  }

  get verifiedConnection(): AciConnection | undefined {
    const primary = this.routing?.primary;
    return this.routing?.pinningEnabled && primary && !this.closed ? this.fresh(primary)?.connection : undefined;
  }

  /** Fresh, independently verified backup identity; never a claim about primary. */
  get verifiedBackupConnection(): AciConnection | undefined {
    const routing = this.routing;
    return routing?.pinningEnabled && routing.backup && !this.closed ? this.fresh(routing.backup)?.connection : undefined;
  }

  get verifiedPrimary(): VerifiedRouteInfo | undefined {
    const routing = this.routing;
    if (!routing || (!routing.pinningEnabled && !routing.e2eeEnabled) || this.closed) return undefined;
    return this.fresh(routing.primary)?.info;
  }

  get verifiedBackup(): VerifiedRouteInfo | undefined {
    const routing = this.routing;
    if (!routing || (!routing.pinningEnabled && !routing.e2eeEnabled) || !routing.backup || this.closed) return undefined;
    return this.fresh(routing.backup)?.info;
  }

  get lastError(): string | undefined {
    return this.configError ?? this.routing?.primary.failure?.message;
  }

  get lastReceipt(): { id: string; endpoint: InferenceEndpoint } | undefined {
    const receipt = this.receipt;
    return receipt && { id: receipt.id, endpoint: { ...receipt.endpoint } };
  }

  private async beginExchangeCapture(
    receiptId: string,
    baseUrl: string,
    apiKey: string | undefined,
    modelId: string,
    body: RequestInit["body"],
    verified: Verified | undefined,
    useE2ee: boolean,
    response: Response,
  ): Promise<Response> {
    if (this.exchanges.some((exchange) => exchange.receiptId === receiptId)) {
      return response;
    }
    const capturedAt = this.now();
    let requestBodyHash: string | undefined;
    if (typeof body === "string") {
      try {
        requestBodyHash = await hashRequestBody(body);
      } catch {
        // A hash failure must not fail the inference response.
      }
    }
    const info = verified?.info;
    const conversationSessionId = this.conversationSessionId;
    const record: EvidenceRecord = {
      receiptId,
      baseUrl,
      model: modelId,
      capturedAt,
      ...(info?.origin ? { origin: info.origin } : {}),
      ...(info?.composeHash ? { composeHash: info.composeHash } : {}),
      ...(info?.workloadKeysetDigest ? { workloadKeysetDigest: info.workloadKeysetDigest } : {}),
      ...(requestBodyHash ? { requestBodyHash } : {}),
      ...(useE2ee ? { e2ee: true } : {}),
      ...(conversationSessionId ? { conversationSessionId } : {}),
    };
    this.exchanges.push(record);
    if (this.exchanges.length > 512) this.exchanges.shift();

    return teeResponseStream(response, (streamResult) => {
      record.delivery = streamResult.status;
      record.responseBytes = streamResult.bytes;
      if (!useE2ee) record.responseBodyHash = streamResult.digest;
      if (streamResult.error) record.deliveryError = streamResult.error;
      if (this.closed) return;
      this.evidenceStore?.captureExchange({
        receiptId,
        baseUrl,
        apiKey,
        model: modelId,
        capturedAt,
        workloadKeysetDigest: info?.workloadKeysetDigest,
        requestBodyHash,
        responseBodyHash: useE2ee ? undefined : streamResult.digest,
        responseBytes: streamResult.bytes,
        delivery: streamResult.status,
        deliveryError: streamResult.error,
        e2ee: useE2ee || undefined,
        conversationSessionId,
      });
    });
  }

  /** Primary's readiness. Backup admission never marks the primary pinned. */
  get state(): { host: string; status: "pinned" | "e2ee" | "unpinned" | "blocked" | "disabled" } {
    const routing = this.routing;
    const primary = routing?.primary;
    const host = primary?.target.host ?? "";
    if (this.closed) return { host, status: "disabled" };
    if (!primary || !routing) return { host, status: this.configError ? "blocked" : "disabled" };
    const verified = (routing.pinningEnabled || routing.e2eeEnabled) ? this.fresh(primary) : undefined;
    if (verified) return { host, status: verified.info.tlsPinned ? "pinned" : "e2ee" };
    if (primary.trust.untrusted) return { host, status: "blocked" };
    if (!routing.pinningEnabled && !routing.e2eeEnabled) return { host, status: "disabled" };
    return { host, status: this.canFailOpen(routing, primary) ? "unpinned" : "blocked" };
  }

  fetchForModel(modelId: string): typeof fetch {
    const routing = this.routing;
    return async (input, init) => {
      if (this.closed || routing !== this.routing) throw settingsChanged();
      if (!routing) throw new PhalaRequestBlocked();
      const sourceSignal = init?.signal === undefined
        ? (input instanceof Request ? input.signal : undefined)
        : init.signal ?? undefined;
      let request: Request;
      let body: RequestInit["body"];
      try {
        const options = { ...init, redirect: "error" as const };
        request = new Request(input, options);
        body = options.body;
      }
      catch { throw new PhalaRequestBlocked("Invalid Phala inference request. No inference request was sent."); }
      const route = match(routing.primary.target, request);
      if (!route) throw new PhalaRequestBlocked("Unexpected Phala inference endpoint. No inference request was sent.");
      // Observe the caller's AbortSignal directly instead of only Request's derived
      // signal, which can drop abort propagation on some Node/undici versions.
      const signal = sourceSignal ?? request.signal;
      if (signal.aborted) throw abortedPreSend();
      const bearer = request.headers.get("authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1];
      this.demand++;
      try {
        const primary = routing.primary;
        const run = await this.admit(routing, primary, signal, modelId, bearer);
        if (signal.aborted) throw abortedPreSend();
        if (routing !== this.routing || this.closed || run.disposed) throw settingsChanged();
        const isVerifiedMode = routing.pinningEnabled || routing.e2eeEnabled;
        // Recheck immediately before dispatch: a renewal, expiry or another
        // request's digest observation can change eligibility during the wait.
        const target = isVerifiedMode && this.fresh(primary) ? primary : run;
        if (target !== primary && route === "/chat/completions" && !matchesChatModel(body, modelId)) {
          throw new PhalaRequestBlocked("Phala could not authorize the serialized chat model for backup. No inference request was sent.");
        }
        const verified = isVerifiedMode ? this.fresh(target) : undefined;
        const allowPlain = target === primary && (!isVerifiedMode && !primary.trust.untrusted ||
          this.canFailOpen(routing, primary));
        if (!verified && !allowPlain) throw new PhalaRequestBlocked();
        if (verified && !verified.info.tlsPinned && verified.e2ee && !verified.e2ee.protocol.supportsRoute(route)) {
          throw new PhalaRequestBlocked("Phala E2EE does not support this endpoint without attested TLS pinning. No inference request was sent.");
        }
        const outbound = target === primary ? request : rebase(request, target.target, route, signal);
        const useE2ee = Boolean(verified?.e2ee && verified.e2ee.protocol.supportsRoute(route));
        let bodyOverride: string | undefined;
        if (routing.requireVerified || useE2ee) {
          let rawText: string;
          if (typeof body === "string") {
            rawText = body;
          } else {
            try { rawText = await outbound.text(); }
            catch (error) {
              if (signal.aborted) throw abortedPreSend();
              throw error;
            }
          }
          if (signal.aborted) throw abortedPreSend();
          bodyOverride = routing.requireVerified ? applyVerifiedServingConstraint(rawText) : rawText;
        }
        const response = verified
          ? await this.sendVerified(target, verified, outbound, route, bodyOverride, signal)
          : await send(this.plainFetch, outbound, undefined, undefined, bodyOverride, signal);
        const id = response.headers.get(HEADER_RECEIPT_ID) ?? response.headers.get("receipt-id");
        const apiKey = target === primary ? bearer : target.target.apiKey;
        if (id && routing === this.routing && !this.closed && !target.disposed) {
          if (apiKey) this.receipt = { id, endpoint: { baseUrl: target.target.baseUrl, apiKey } };
          return await this.beginExchangeCapture(
            id,
            target.target.baseUrl,
            apiKey,
            modelId,
            bodyOverride ?? body,
            verified,
            useE2ee,
            response,
          );
        }
        return response;
      } finally {
        this.demand--;
        if (this.demand === 0) this.stopInactive();
      }
    };
  }

  private async admit(routing: Routing, primary: EndpointRun, signal: AbortSignal, modelId: string, bearer?: string): Promise<EndpointRun> {
    if (!routing.pinningEnabled && !routing.e2eeEnabled) {
      if (!primary.trust.untrusted) return primary;
      throw new PhalaRequestBlocked();
    }
    const pending = this.request(primary);
    const candidate = routing.models.has(modelId) ? routing.backup : undefined;
    const backup = candidate && candidate.target.apiKey !== bearer ? candidate : undefined;
    const backupPending = backup && this.request(backup);
    if (this.fresh(primary)) return primary;
    try {
      await waitForAdmission(pending, backupPending, () => Boolean(this.fresh(primary) || backup && this.fresh(backup)),
        signal, routing.changed.signal, this.admissionTimeoutMs);
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") throw abortedPreSend();
      throw error;
    }
    if (this.fresh(primary)) return primary;
    if (backup && this.fresh(backup)) return backup;
    if (this.canFailOpen(routing, primary)) return primary;
    throw new PhalaRequestBlocked();
  }

  private warmSelected(): void {
    const routing = this.routing;
    if (!this.active || (!routing?.pinningEnabled && !routing?.e2eeEnabled) || !routing.primary.target.apiKey) return;
    void this.request(routing.primary);
    if (routing.backup && this.activeModel && routing.models.has(this.activeModel)) void this.request(routing.backup);
  }

  private stopInactive(): void {
    if (!this.active) this.stop();
    else if (!this.activeModel || !this.routing?.models.has(this.activeModel)) this.routing?.backup?.task.stop();
  }

  private request(run: EndpointRun): Promise<void | undefined> {
    if (run.disposed || (!run.pinningEnabled && !run.e2eeEnabled)) return Promise.resolve(undefined);
    if (run.verified && this.now() >= run.verified.expiresAt) {
      closeConnection(run.verified.connection);
      run.verified = undefined;
    }
    return run.task.request();
  }

  private stop(): void {
    this.routing?.primary.task.stop();
    this.routing?.backup?.task.stop();
  }

  private canFailOpen(routing: Routing, run: EndpointRun): boolean {
    return routing.failOpenOnUnpinned && !run.trust.everVerified && !run.trust.untrusted &&
      run.failure?.kind === "transient-bootstrap";
  }

  private fresh(run: EndpointRun): Verified | undefined {
    const verified = run.verified;
    return !run.disposed && !run.suspect && !run.trust.untrusted && verified && this.now() < verified.expiresAt ? verified : undefined;
  }

  private endpoint(target: Target, pinningEnabled: boolean, e2eeEnabled: boolean): EndpointRun {
    const task = new RefreshTask<void>((signal) => this.refresh(run, signal), this.timing);
    const trust = this.origins.get(target.origin) ?? { everVerified: false, untrusted: false };
    this.origins.set(target.origin, trust);
    const run: EndpointRun = { target, pinningEnabled, e2eeEnabled, task, trust, disposed: false, suspect: false };
    return run;
  }

  private dispose(run: EndpointRun | undefined): void {
    if (!run || run.disposed) return;
    run.disposed = true;
    run.task.stop();
    if (run.verified) closeConnection(run.verified.connection);
    run.verified = undefined;
  }

  private async refresh(run: EndpointRun, signal: AbortSignal): Promise<void> {
    const current = this.fresh(run);
    if (current && this.now() < current.renewAt) {
      run.task.scheduleAt(current.renewAt);
      return;
    }
    if (run.e2eeEnabled && !run.target.acceptedComposeHashes?.length) {
      const failure = new AdmissionFailure("Phala E2EE requires acceptedComposeHashes.", "permanent");
      run.failure = failure;
      throw failure;
    }
    const controller = new AbortController();
    const connectSignal = AbortSignal.any([signal, controller.signal]);
    const proxy = process.env.https_proxy || process.env.HTTPS_PROXY || process.env.http_proxy || process.env.HTTP_PROXY;
    const bootstrapCapture: { nonce?: string; report?: AttestationReport } = {};
    let attempt: Promise<AciConnection | undefined>;
    let e2eeServiceAttempt: ReturnType<NonNullable<RouterDeps["verifyE2ee"]>> | undefined;
    if (run.pinningEnabled) {
      attempt = Promise.resolve().then(() => this.connect({
        baseURL: run.target.baseUrl,
        policy: run.target.acceptedComposeHashes?.length ? { acceptedComposeHashes: run.target.acceptedComposeHashes } : undefined,
        // Serving constraints are injected uniformly before E2EE so bodies are never mutated after encryption.
        serving: { requireReceipt: false, requireVerified: false },
        receiptHistorySize: 0,
        timeoutMs: DEFAULT_ATTESTATION_FETCH_TIMEOUT_MS,
        bootstrapFetch: (input, init) => this.bootstrap(run.target, connectSignal, input, init, bootstrapCapture, false),
        proxy,
      }));
    } else {
      attempt = Promise.resolve(undefined);
      e2eeServiceAttempt = Promise.resolve().then(() => this.verifyE2ee({
        baseUrl: run.target.baseUrl,
        acceptedComposeHashes: run.target.acceptedComposeHashes!,
        fetchImpl: (input, init) => this.bootstrap(run.target, connectSignal, input, init, bootstrapCapture, true),
        timeoutMs: DEFAULT_ATTESTATION_FETCH_TIMEOUT_MS,
      }));
    }

    let accepted = false;
    try {
      const result = await wait<AciConnection | VerifiedE2eeService | undefined>(
        run.pinningEnabled ? attempt : e2eeServiceAttempt!,
        signal,
        undefined,
        this.connectionTimeoutMs,
      );
      if (result === TIMEOUT) throw new AdmissionFailure("Phala attestation attempt timed out.", "transient");
      if (signal.aborted || run.disposed) return;

      const now = this.now();
      let nextVerified: Verified;
      if (run.pinningEnabled) {
        const connection = result as AciConnection;
        const identity = connection.identity;
        if (identity.origin !== run.target.origin || !identity.workloadKeysetDigest ||
          !Number.isFinite(identity.expiresAt) || identity.expiresAt <= now) {
          throw new AdmissionFailure("Phala verifier returned an invalid or expired identity.", "untrusted");
        }
        let e2ee: Verified["e2ee"];
        if (run.e2eeEnabled) {
          const derived = deriveE2eeChannel(identity, run.target.acceptedComposeHashes!);
          e2ee = {
            protocol: derived.protocol,
            fetch: derived.protocol.wrapFetch(derived.transcript, (input, init) => connection.fetch(input, init)),
          };
        }
        const lifetime = identity.expiresAt - now;
        const renewAt = identity.expiresAt - Math.min(60_000, Math.floor(lifetime / 4));
        nextVerified = {
          connection,
          e2ee,
          digest: identity.workloadKeysetDigest,
          expiresAt: identity.expiresAt,
          renewAt,
          info: {
            origin: identity.origin,
            keyset: identity.keyset,
            workloadKeysetDigest: identity.workloadKeysetDigest,
            composeHash: identity.composeHash,
            verifiedAt: identity.verifiedAt,
            expiresAt: identity.expiresAt,
            report: identity.report,
            ...(bootstrapCapture.nonce ? { nonce: bootstrapCapture.nonce } : {}),
            ...(identity.transcript?.channel ? { channel: identity.transcript.channel } : {}),
            tlsPinned: true,
            ...(e2ee ? { e2eeProtocol: e2ee.protocol.id } : {}),
          },
        };
      } else {
        const verifiedService = result as VerifiedE2eeService;
        if (verifiedService.origin !== run.target.origin || !verifiedService.workloadKeysetDigest ||
          !Number.isFinite(verifiedService.expiresAt) || verifiedService.expiresAt <= now) {
          throw new AdmissionFailure("Phala verifier returned an invalid or expired identity.", "untrusted");
        }
        const lifetime = verifiedService.expiresAt - now;
        const renewAt = verifiedService.expiresAt - Math.min(60_000, Math.floor(lifetime / 4));
        const e2eeFetch = verifiedService.protocol.wrapFetch(verifiedService.transcript, this.plainFetch);
        nextVerified = {
          e2ee: { protocol: verifiedService.protocol, fetch: e2eeFetch },
          digest: verifiedService.workloadKeysetDigest,
          expiresAt: verifiedService.expiresAt,
          renewAt,
          info: {
            origin: verifiedService.origin,
            keyset: verifiedService.keyset,
            workloadKeysetDigest: verifiedService.workloadKeysetDigest,
            composeHash: verifiedService.composeHash,
            verifiedAt: verifiedService.verifiedAt,
            expiresAt: verifiedService.expiresAt,
            ...(bootstrapCapture.report ? { report: bootstrapCapture.report } : {}),
            ...(bootstrapCapture.nonce ? { nonce: bootstrapCapture.nonce } : {}),
            channel: verifiedService.protocol.channel,
            tlsPinned: false,
            e2eeProtocol: verifiedService.protocol.id,
          },
        };
      }

      const previous = run.verified;
      run.verified = nextVerified;
      accepted = true;
      run.trust.everVerified = true;
      run.trust.untrusted = false;
      run.suspect = false;
      run.failure = undefined;
      this.evidenceStore?.captureAttestation({
        origin: nextVerified.info.origin,
        composeHash: nextVerified.info.composeHash ?? "",
        workloadKeysetDigest: nextVerified.info.workloadKeysetDigest,
        keyset: nextVerified.info.keyset,
        nonce: nextVerified.info.nonce,
        channel: nextVerified.info.channel,
        report: nextVerified.info.report,
        verifiedAt: nextVerified.info.verifiedAt,
        expiresAt: nextVerified.info.expiresAt,
      });
      if (previous?.connection && previous.connection !== nextVerified.connection) {
        closeConnection(previous.connection);
      }
      run.task.scheduleAt(nextVerified.renewAt);
    } catch (error) {
      if (signal.aborted || run.disposed) return;
      const failure = classifyFailure(error);
      if (failure.kind === "untrusted") this.markUntrusted(run);
      run.failure = failure;
      throw failure;
    } finally {
      // Only bootstrap fetch accepts our signal; PCCS/probe can outlive it.
      // A late result is closed, never published or used by a request.
      if (!accepted) {
        controller.abort();
        void attempt.then(closeConnection, () => {});
      }
    }
  }

  private async bootstrap(
    target: Target,
    signal: AbortSignal,
    input: RequestInfo | URL,
    init?: RequestInit,
    capture?: { nonce?: string; report?: AttestationReport },
    captureReport = false,
  ): Promise<Response> {
    const original = new Request(input, init);
    const url = new URL(original.url);
    const attestationPath = `${target.path.replace(/\/v\d+$/, "")}/v1/aci/attestation`;
    if (url.origin !== target.origin || url.pathname !== attestationPath || original.method !== "GET") {
      throw new AdmissionFailure("Phala refused an unexpected attestation endpoint.", "untrusted");
    }
    const nonce = url.searchParams.get("nonce");
    if (capture && nonce && /^[0-9a-f]{64}$/i.test(nonce)) {
      capture.nonce = nonce.toLowerCase();
    }
    // The proof identifies the endpoint, not the account sending inference.
    const headers = new Headers({ Accept: "application/json" });
    if (target.apiKey) headers.set("Authorization", `Bearer ${target.apiKey}`);
    let response: Response;
    try {
      response = await this.plainFetch(new Request(original, {
        headers,
        redirect: "error",
        credentials: "omit",
        signal: AbortSignal.any([signal, original.signal]),
      }));
    } catch (error) {
      throw classifyFailure(error, true);
    }
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      const retryable = response.status === 408 || response.status === 425 || response.status === 429 || response.status >= 500;
      throw new AdmissionFailure(`Phala attestation endpoint returned HTTP ${response.status}.`,
        retryable ? "transient-bootstrap" : "permanent", retryAfterMs(response.headers.get("retry-after"), this.now()));
    }
    if (capture && captureReport) {
      try {
        capture.report = await response.clone().json() as AttestationReport;
      } catch {
        // Best-effort capture; verification still reads the original response.
      }
    }
    return response;
  }

  private async sendVerified(
    run: EndpointRun,
    verified: Verified,
    request: Request,
    route: Route,
    bodyOverride?: string,
    signal: AbortSignal = request.signal,
  ): Promise<Response> {
    const useE2ee = Boolean(verified.e2ee && verified.e2ee.protocol.supportsRoute(route));
    const transport: typeof fetch = useE2ee
      ? (input, init) => verified.e2ee!.fetch(input, init)
      : (input, init) => verified.connection!.fetch(input, init);
    return send(transport, request, (response) => {
      const digest = response.headers.get(HEADER_ACI_KEYSET_DIGEST);
      if (digest !== null && digest !== verified.digest) {
        this.suspect(run, verified, "Phala inference rejected: the response advertised an unverified workload identity.", true);
        throw unavailable("Phala inference rejected: the response advertised an unverified workload identity.");
      }
    }, (error) => {
      const failure = classifyFailure(error);
      if (error instanceof AciConnectionError || error instanceof E2eeError || failure.kind === "untrusted") {
        const untrusted = failure.kind === "untrusted";
        const message = untrusted
          ? "Phala verified transport lost its trusted channel."
          : "Phala verified transport was temporarily interrupted.";
        this.suspect(run, verified, message, untrusted);
      }
    }, bodyOverride, signal);
  }

  private suspect(run: EndpointRun, verified: Verified, message: string, untrusted: boolean): void {
    if (run.verified !== verified) return;
    run.suspect = true;
    if (untrusted) this.markUntrusted(run);
    run.failure = new AdmissionFailure(message, untrusted ? "untrusted" : "transient");
    void this.request(run);
  }

  private markUntrusted(run: EndpointRun): void {
    run.trust.untrusted = true;
    run.suspect = true;
  }
}

function classifyFailure(error: unknown, bootstrap = false): AdmissionFailure {
  if (error instanceof AdmissionFailure) return error;
  if (error instanceof E2eeError) {
    return new AdmissionFailure("Phala E2EE verification failed.", "untrusted");
  }
  if (error instanceof AciFormatError) {
    return new AdmissionFailure("Phala attestation response was malformed.", "untrusted");
  }
  const outer = error instanceof AciConnectionError ? error.code : undefined;
  // Proof/pin outcomes take precedence over incidental errors in their causes.
  if (outer === "invalid_tls_pin" || outer === "attestation_verification" || outer === "identity_expired" || outer === "origin_mismatch") {
    return new AdmissionFailure("Phala attestation or TLS pin could not be verified.", "untrusted");
  }
  // The SDK passes a bootstrap error through or nests it under attestation_fetch.
  // Match structured causes only. Never include SDK messages, URLs or headers.
  for (let current = error, depth = 0; current instanceof Error && depth < 8; depth++, current = current.cause) {
    if (outer === "attestation_fetch") {
      if (current instanceof AdmissionFailure) return current;
      if (current instanceof SyntaxError) return new AdmissionFailure("Phala attestation response was malformed.", "untrusted");
    }
    const rawCode = (current as Error & { code?: unknown }).code;
    const code = typeof rawCode === "string" ? rawCode : "";
    if (current.name === "TimeoutError" || current.name === "AbortError" || [
      "ETIMEDOUT", "ECONNRESET", "ECONNABORTED", "ECONNREFUSED", "EHOSTUNREACH", "ENETUNREACH",
      "EAI_AGAIN", "ENOTFOUND", "EPIPE",
      "UND_ERR_CONNECT_TIMEOUT", "UND_ERR_HEADERS_TIMEOUT", "UND_ERR_BODY_TIMEOUT", "UND_ERR_SOCKET", "UND_ERR_ABORTED",
    ].includes(code)) {
      return new AdmissionFailure("Phala attestation transport is temporarily unavailable.", bootstrap ? "transient-bootstrap" : "transient");
    }
  }
  if (outer === "channel_binding") {
    return new AdmissionFailure("Phala attestation or TLS pin could not be verified.", "untrusted");
  }
  if (error instanceof AciError && !(error instanceof AciConnectionError)) {
    if (error.message === "ACI request timed out") {
      return new AdmissionFailure("Phala attestation transport is temporarily unavailable.", "transient-bootstrap");
    }
    return new AdmissionFailure("Phala attestation could not be verified.", "untrusted");
  }
  // An ambiguous verifier fetch error can be retried, but does not authorize
  // a downgrade.
  return new AdmissionFailure("Phala could not establish a verified connection.",
    outer === "attestation_fetch" ? "transient" : "permanent");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function applyVerifiedServingConstraint(bodyText: string): string {
  let root: unknown;
  try {
    root = JSON.parse(bodyText);
  } catch {
    throw new PhalaRequestBlocked("Phala verified serving requires a valid JSON request body. No inference request was sent.");
  }
  if (!isPlainObject(root)) {
    throw new PhalaRequestBlocked("Phala verified serving requires a JSON object request body. No inference request was sent.");
  }
  if (root.provider !== undefined && root.provider !== null && !isPlainObject(root.provider)) {
    throw new PhalaRequestBlocked("Phala request provider field must be a JSON object. No inference request was sent.");
  }
  const provider = isPlainObject(root.provider) ? { ...root.provider } : {};
  for (const key of Object.keys(provider)) {
    if (key.startsWith("aci_") && key !== "aci_verified" && key !== "aci_session_ids") {
      throw new PhalaRequestBlocked("Phala request contains an unsupported aci_ provider constraint. No inference request was sent.");
    }
  }
  if (provider.aci_verified !== undefined && typeof provider.aci_verified !== "boolean") {
    throw new PhalaRequestBlocked("Phala request provider.aci_verified must be a boolean. No inference request was sent.");
  }
  if (provider.aci_session_ids !== undefined) {
    if (
      !Array.isArray(provider.aci_session_ids) ||
      provider.aci_session_ids.length === 0 ||
      provider.aci_session_ids.some((id) => typeof id !== "string" || !/^[0-9a-f]{64}$/.test(id))
    ) {
      throw new PhalaRequestBlocked("Phala request provider.aci_session_ids must be a non-empty array of 64-hex ids. No inference request was sent.");
    }
    if (provider.aci_verified === false) {
      throw new PhalaRequestBlocked("Phala request cannot combine provider.aci_session_ids with aci_verified=false. No inference request was sent.");
    }
  }
  provider.aci_verified = true;
  root.provider = provider;
  return JSON.stringify(root);
}

function matchesChatModel(body: BodyInit | null | undefined, modelId: string): boolean {
  if (typeof body !== "string") return false;
  try {
    return JSON.parse(body)?.model === modelId;
  } catch {
    return false;
  }
}

function rebase(original: Request, target: Target, route: Route, signal: AbortSignal = original.signal): Request {
  const headers = new Headers({ Authorization: `Bearer ${target.apiKey}`, "Content-Type": "application/json" });
  const accept = original.headers.get("accept");
  if (accept === "application/json" || accept === "text/event-stream" || accept === "*/*") headers.set("accept", accept);
  if (route === "/systemone" && original.headers.get("typesafe-danger-zone-images") === "true") {
    headers.set("typesafe-danger-zone-images", "true");
  }
  const init: RequestInit & { duplex: "half" } = {
    method: "POST", headers, body: original.body, signal,
    redirect: "error", credentials: "omit", referrerPolicy: "no-referrer", duplex: "half",
  };
  return new Request(`${target.baseUrl}${route}`, init);
}

function closeConnection(connection: AciConnection | undefined): void {
  if (!connection) return;
  void Promise.resolve().then(() => connection.close()).catch(() => {});
}

async function send(
  transport: typeof fetch,
  request: Request,
  validate?: (response: Response) => void,
  onError?: (error: unknown) => void,
  bodyOverride?: string,
  signal: AbortSignal = request.signal,
): Promise<Response> {
  const controller = new AbortController();
  const onAbort = () => controller.abort(aborted());
  if (signal.aborted) throw abortedPreSend();
  signal.addEventListener("abort", onAbort, { once: true });
  const pending = (async () => {
    try {
      if (bodyOverride !== undefined) {
        const headers = new Headers(request.headers);
        headers.delete("content-length");
        return await transport(request.url, {
          method: request.method,
          headers,
          body: bodyOverride,
          signal: controller.signal,
          redirect: "error",
          credentials: "omit",
          referrerPolicy: "no-referrer",
        });
      }
      return await transport(new Request(request, { signal: controller.signal }));
    } catch (error) {
      if (controller.signal.aborted) throw aborted();
      onError?.(error);
      throw unavailable("Phala inference transport failed; the request was not replayed.");
    }
  })();
  let response: Response | undefined;
  try {
    response = await wait(pending, signal);
    validate?.(response);
    // Leave the relay on this request's private signal while its body streams
    // so caller cancellation still reaches the native transport.
    if (!response.body) signal.removeEventListener("abort", onAbort);
    return response;
  } catch (error) {
    signal.removeEventListener("abort", onAbort);
    if (response) discard(response);
    else void pending.then(discard, () => {});
    throw error;
  }
}

function discard(response: Response): void {
  void response.body?.cancel().catch(() => {});
}

function settingsChanged(): PhalaRequestBlocked {
  return new PhalaRequestBlocked("Phala inference settings changed. No inference request was sent; start a new request.");
}

function waitForAdmission(
  primary: Promise<void | undefined>,
  backup: Promise<void | undefined> | undefined,
  ready: () => boolean,
  signal: AbortSignal,
  changed: AbortSignal,
  timeoutMs: number,
): Promise<unknown> {
  if (ready()) return Promise.resolve();
  const pending = backup ? new Promise<void>((resolve) => {
    let left = 2;
    const settled = () => { if (--left === 0 || ready()) resolve(); };
    void primary.then(settled, settled);
    void backup.then(settled, settled);
  }) : primary;
  return wait(pending, signal, changed, timeoutMs);
}

function wait<T>(pending: Promise<T>, signal: AbortSignal): Promise<T>;
function wait<T>(pending: Promise<T>, signal: AbortSignal, changed: AbortSignal | undefined, timeoutMs: number): Promise<T | typeof TIMEOUT>;
function wait<T>(pending: Promise<T>, signal: AbortSignal, changed?: AbortSignal, timeoutMs?: number): Promise<T | typeof TIMEOUT> {
  return new Promise((resolve, reject) => {
    const timer = timeoutMs === undefined ? undefined : setTimeout(() => finish(() => resolve(TIMEOUT)), timeoutMs);
    const onAbort = () => finish(() => reject(aborted()));
    const onChange = () => finish(() => reject(settingsChanged()));
    function finish(settle: () => void) {
      if (timer !== undefined) clearTimeout(timer);
      signal.removeEventListener("abort", onAbort);
      changed?.removeEventListener("abort", onChange);
      settle();
    }
    pending.then((value) => finish(() => resolve(value)), (error) => finish(() => reject(error)));
    if (signal.aborted) onAbort();
    else if (changed?.aborted) onChange();
    else {
      signal.addEventListener("abort", onAbort, { once: true });
      changed?.addEventListener("abort", onChange, { once: true });
    }
  });
}
