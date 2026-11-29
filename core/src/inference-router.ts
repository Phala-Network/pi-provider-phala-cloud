import {
  AciConnectionError,
  connectAci,
  type AciConnection,
  type ConnectAciOptions,
} from "@phala/aci-verifier/runtime";
import { DEFAULT_ATTESTATION_FETCH_TIMEOUT_MS, HEADER_ACI_KEYSET_DIGEST, HEADER_RECEIPT_ID } from "./constants.ts";
import { RefreshFailure, RefreshTask, retryAfterMs, type RefreshTaskOptions } from "./refresh-task.ts";

export type InferenceEndpoint = { baseUrl: string; apiKey: string };
export type InferenceRoutingConfig = {
  primary: InferenceEndpoint;
  backup?: InferenceEndpoint & { models: ReadonlySet<string> };
  pinningEnabled: boolean;
  failOpenOnUnpinned: boolean;
};

/** Definitive pre-send gate failure, safe to distinguish from I/O after admission. */
export class PhalaRequestBlocked extends Error {
  constructor(message = "Phala could not establish a verified route. No inference request was sent. See /attestation or choose a different model.") {
    super(message);
    this.name = "PhalaRequestBlocked";
  }
}

interface RouterDeps extends RefreshTaskOptions {
  connect?: (options: ConnectAciOptions) => Promise<AciConnection>;
  fetch?: typeof fetch;
  admissionTimeoutMs?: number;
  connectionTimeoutMs?: number;
}

type Route = "/chat/completions" | "/systemone";
const ROUTES = ["/chat/completions", "/systemone"] as const;
const ADMISSION_TIMEOUT_MS = 5_000;
const CONNECTION_TIMEOUT_MS = 20_000;
const MAX_ATTESTATION_BYTES = 2 * 1024 * 1024;
const TIMEOUT = Symbol("timeout");

interface Target {
  baseUrl: string;
  origin: string;
  path: string;
  host: string;
  apiKey: string;
}

function targetFor(endpoint: InferenceEndpoint): Target {
  let url: URL;
  try { url = new URL(endpoint.baseUrl); } catch { throw unavailable("Invalid Phala inference endpoint."); }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw unavailable("Phala inference endpoints must use HTTPS without credentials, query or fragment.");
  }
  const path = url.pathname.replace(/\/+$/, "");
  return { baseUrl: `${url.origin}${path}`, origin: url.origin, path, host: url.host, apiKey: endpoint.apiKey };
}

function match(target: Target | undefined, input: RequestInfo | URL, init?: RequestInit): Route | undefined {
  if (!target) return;
  const method = init?.method ?? (input instanceof Request ? input.method : "GET");
  if (method.toUpperCase() !== "POST") return;
  let url: URL;
  try { url = new URL(input instanceof Request ? input.url : input); } catch { return; }
  if (url.origin === target.origin) return ROUTES.find((route) => url.pathname === `${target.path}${route}`);
}

function unavailable(message: string): Error {
  const error = new Error(message);
  error.name = "PhalaInferenceError";
  return error;
}

function aborted(): DOMException {
  return new DOMException("Phala inference request was cancelled.", "AbortError");
}

interface Verified {
  connection: AciConnection;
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
  failOpenOnUnpinned: boolean;
  changed: AbortController;
}

/** Provider-local admission gate. After selecting a transport, no alternate
 * endpoint (or downgrade) may receive the same inference request. */
export class PhalaInferenceRouter {
  private routing?: Routing;
  private override?: EndpointRun;
  private latestPrimary?: EndpointRun;
  private receipt?: { id: string; endpoint: InferenceEndpoint };
  private readonly origins = new Map<string, TrustHistory>();
  private readonly settling = new Map<string, Set<Promise<AciConnection>>>();
  private configError?: string;
  private active = false;
  private activeModel?: string;
  private demand = 0;
  private closed = false;
  private readonly connect: NonNullable<RouterDeps["connect"]>;
  private readonly plainFetch: typeof fetch;
  private readonly now: () => number;
  private readonly admissionTimeoutMs: number;
  private readonly connectionTimeoutMs: number;
  private readonly timing: RouterDeps;

  constructor(deps: RouterDeps = {}) {
    this.connect = deps.connect ?? connectAci;
    this.plainFetch = deps.fetch ?? globalThis.fetch;
    this.now = deps.now ?? Date.now;
    this.admissionTimeoutMs = deps.admissionTimeoutMs ?? ADMISSION_TIMEOUT_MS;
    this.connectionTimeoutMs = deps.connectionTimeoutMs ?? CONNECTION_TIMEOUT_MS;
    this.timing = deps;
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
    const models = new Set(config.backup?.models);
    let backup: Target | undefined;
    if (config.backup && models.size) {
      try { backup = targetFor(config.backup); } catch { /* Invalid opt-in never becomes a route. */ }
    }
    const independent = backup && backup.origin !== primary.origin &&
      backup.apiKey && backup.apiKey !== primary.apiKey ? backup : undefined;
    const previous = this.routing;
    const same = (run: EndpointRun | undefined, target: Target | undefined) =>
      run?.target.baseUrl === target?.baseUrl && run?.target.apiKey === target?.apiKey;
    const samePrimary = same(previous?.primary, primary);
    const sameBackup = same(previous?.backup, independent);
    if (previous && samePrimary && sameBackup && previous.pinningEnabled === config.pinningEnabled &&
      previous.failOpenOnUnpinned === config.failOpenOnUnpinned &&
      (independent ? models.size === previous.models.size && [...models].every((id) => previous.models.has(id)) : true)) return;

    if (!samePrimary) {
      this.dispose(previous?.primary);
      this.dispose(this.override);
      this.override = undefined;
      this.latestPrimary = undefined;
    }
    if (!sameBackup) this.dispose(previous?.backup);
    previous?.changed.abort();
    this.receipt = undefined;
    this.routing = {
      primary: previous && samePrimary ? previous.primary : this.endpoint(primary),
      backup: previous && sameBackup ? previous.backup : independent && this.endpoint(independent),
      models: independent ? models : new Set(),
      pinningEnabled: config.pinningEnabled,
      failOpenOnUnpinned: config.failOpenOnUnpinned,
      changed: new AbortController(),
    };
    if (!config.pinningEnabled) this.stop();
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
    this.resetRuns();
  }

  private resetRuns(): void {
    this.receipt = undefined;
    this.routing?.changed.abort();
    this.dispose(this.routing?.primary);
    this.dispose(this.routing?.backup);
    this.dispose(this.override);
    this.routing = this.override = this.latestPrimary = undefined;
  }

  get verifiedConnection(): AciConnection | undefined {
    const primary = this.latestPrimary ?? this.routing?.primary;
    return this.routing?.pinningEnabled && primary && !this.closed ? this.fresh(primary)?.connection : undefined;
  }

  /** Fresh, independently verified backup identity; never a claim about primary. */
  get verifiedBackupConnection(): AciConnection | undefined {
    const routing = this.routing;
    return routing?.pinningEnabled && routing.backup && !this.closed ? this.fresh(routing.backup)?.connection : undefined;
  }

  get lastError(): string | undefined {
    return this.configError ?? (this.latestPrimary ?? this.routing?.primary)?.failure?.message;
  }

  get lastReceipt(): { id: string; endpoint: InferenceEndpoint } | undefined {
    const receipt = this.receipt;
    return receipt && { id: receipt.id, endpoint: { ...receipt.endpoint } };
  }

  /** Primary's readiness. Backup admission never marks the primary pinned. */
  get state(): { host: string; status: "pinned" | "unpinned" | "blocked" | "disabled" } {
    const routing = this.routing;
    const primary = this.latestPrimary ?? routing?.primary;
    const host = primary?.target.host ?? "";
    if (this.closed) return { host, status: "disabled" };
    if (!primary || !routing) return { host, status: this.configError ? "blocked" : "disabled" };
    if (this.verifiedConnection) return { host, status: "pinned" };
    if (primary.trust.untrusted) return { host, status: "blocked" };
    if (!routing.pinningEnabled) return { host, status: "disabled" };
    return { host, status: this.canFailOpen(routing, primary) ? "unpinned" : "blocked" };
  }

  fetchForModel(modelId: string, primaryApiKey?: string): typeof fetch {
    const scopedRouting = this.routing;
    return async (input, init) => {
      const routing = scopedRouting ?? this.routing;
      if (this.closed || routing !== this.routing) throw settingsChanged();
      if (!routing) throw new PhalaRequestBlocked();
      const route = match(routing.primary.target, input, init);
      if (!route) throw new PhalaRequestBlocked("Unexpected Phala inference endpoint. No inference request was sent.");
      let request: Request;
      try { request = new Request(input, { ...init, redirect: "error" }); }
      catch { throw new PhalaRequestBlocked("Invalid Phala inference request. No inference request was sent."); }
      if (match(routing.primary.target, request) !== route) throw new PhalaRequestBlocked();
      if (request.signal.aborted) throw aborted();
      this.demand++;
      try {
        const primary = this.primaryRun(routing, primaryApiKey);
        this.latestPrimary = primary;
        const run = await this.admit(routing, primary, request, modelId);
        if (request.signal.aborted) throw aborted();
        if (routing !== this.routing || this.closed || run.disposed) throw settingsChanged();
        // Recheck immediately before dispatch: a renewal, expiry or another
        // request's digest observation can change eligibility during the wait.
        const target = routing.pinningEnabled && this.fresh(primary) ? primary : run;
        const verified = routing.pinningEnabled ? this.fresh(target) : undefined;
        const allowPlain = target === primary && (!routing.pinningEnabled && !primary.trust.untrusted ||
          this.canFailOpen(routing, primary));
        if (!verified && !allowPlain) throw new PhalaRequestBlocked();
        const outbound = target === primary ? request : rebase(request, target.target, route);
        const response = verified ? await this.sendVerified(target, verified, outbound) : await send(this.plainFetch, outbound);
        const id = response.headers.get(HEADER_RECEIPT_ID) ?? response.headers.get("receipt-id");
        if (id && routing === this.routing && !this.closed && !target.disposed) {
          const { baseUrl, apiKey } = target.target;
          this.receipt = { id, endpoint: { baseUrl, apiKey } };
        }
        return response;
      } finally {
        this.demand--;
        if (this.demand === 0) this.stopInactive();
      }
    };
  }

  private async admit(routing: Routing, primary: EndpointRun, request: Request, modelId: string): Promise<EndpointRun> {
    if (!routing.pinningEnabled) {
      if (!primary.trust.untrusted) return primary;
      throw new PhalaRequestBlocked();
    }
    const pending = this.request(primary);
    const candidate = routing.models.has(modelId) ? routing.backup : undefined;
    const primaryBearer = request.headers.get("authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1];
    const backup = candidate && candidate.target.apiKey !== primary.target.apiKey &&
      candidate.target.apiKey !== primaryBearer ? candidate : undefined;
    const backupPending = backup && this.request(backup);
    if (this.fresh(primary)) return primary;
    await waitForAdmission(pending, backupPending, () => Boolean(this.fresh(primary) || backup && this.fresh(backup)),
      request.signal, routing.changed.signal, this.admissionTimeoutMs);
    if (this.fresh(primary)) return primary;
    if (backup && this.fresh(backup)) return backup;
    if (this.canFailOpen(routing, primary)) return primary;
    throw new PhalaRequestBlocked();
  }

  private primaryRun(routing: Routing, apiKey: string | undefined): EndpointRun {
    if (!apiKey || apiKey === routing.primary.target.apiKey) return routing.primary;
    if (this.override?.target.apiKey !== apiKey) {
      this.dispose(this.override);
      this.override = this.endpoint({ ...routing.primary.target, apiKey });
    }
    return this.override;
  }

  private warmSelected(): void {
    const routing = this.routing;
    if (!this.active || !routing?.pinningEnabled) return;
    const primary = this.latestPrimary ?? routing.primary;
    void this.request(primary);
    if (routing.backup && routing.backup.target.apiKey !== primary.target.apiKey &&
      this.activeModel && routing.models.has(this.activeModel)) void this.request(routing.backup);
  }

  private stopInactive(): void {
    if (!this.active) this.stop();
    else if (!this.activeModel || !this.routing?.models.has(this.activeModel)) this.routing?.backup?.task.stop();
  }

  private request(run: EndpointRun): Promise<void | undefined> {
    if (run.disposed || !run.target.apiKey || !this.routing?.pinningEnabled) return Promise.resolve(undefined);
    if (run.verified && this.now() >= run.verified.expiresAt) {
      closeConnection(run.verified.connection);
      run.verified = undefined;
    }
    return run.task.request();
  }

  private stop(): void {
    this.routing?.primary.task.stop();
    this.routing?.backup?.task.stop();
    this.override?.task.stop();
  }

  private canFailOpen(routing: Routing, run: EndpointRun): boolean {
    return routing.failOpenOnUnpinned && !run.trust.everVerified && !run.trust.untrusted &&
      run.failure?.kind === "transient-bootstrap";
  }

  private fresh(run: EndpointRun): Verified | undefined {
    const verified = run.verified;
    return !run.disposed && !run.suspect && !run.trust.untrusted && verified && this.now() < verified.expiresAt ? verified : undefined;
  }

  private endpoint(target: Target): EndpointRun {
    const task = new RefreshTask<void>((signal) => this.refresh(run, signal), this.timing);
    const trust = this.origins.get(target.origin) ?? { everVerified: false, untrusted: false };
    this.origins.set(target.origin, trust);
    const run: EndpointRun = { target, task, trust, disposed: false, suspect: false };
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
    // A PCCS/probe phase may outlive abort/deadline. Bound admission without
    // starting additional attempts at that origin until abandoned work settles.
    if (this.settling.has(run.target.origin)) {
      const failure = new AdmissionFailure("A prior Phala verifier attempt is still settling.", "transient");
      run.failure = failure;
      throw failure;
    }
    const controller = new AbortController();
    const connectSignal = AbortSignal.any([signal, controller.signal]);
    const attempt = Promise.resolve().then(() => this.connect({
      baseURL: run.target.baseUrl,
      serving: { requireReceipt: false, requireVerified: false },
      receiptHistorySize: 0,
      timeoutMs: DEFAULT_ATTESTATION_FETCH_TIMEOUT_MS,
      bootstrapFetch: (input, init) => this.bootstrap(run.target, connectSignal, input, init),
      proxy: process.env.https_proxy || process.env.HTTPS_PROXY || process.env.http_proxy || process.env.HTTP_PROXY,
    }));
    let accepted = false;
    let settled = false;
    const didSettle = () => { settled = true; };
    void attempt.then(didSettle, didSettle);
    try {
      const connection = await wait(attempt, signal, undefined, this.connectionTimeoutMs);
      if (connection === TIMEOUT) throw new AdmissionFailure("Phala attestation attempt timed out.", "transient");
      if (signal.aborted || run.disposed) return;
      const identity = connection.identity;
      const now = this.now();
      if (identity.origin !== run.target.origin || !identity.workloadKeysetDigest ||
        !Number.isFinite(identity.expiresAt) || identity.expiresAt <= now) {
        throw new AdmissionFailure("Phala verifier returned an invalid or expired identity.", "untrusted");
      }
      const previous = run.verified;
      const lifetime = identity.expiresAt - now;
      const renewAt = identity.expiresAt - Math.min(60_000, Math.floor(lifetime / 4));
      run.verified = { connection, digest: identity.workloadKeysetDigest, expiresAt: identity.expiresAt, renewAt };
      accepted = true;
      run.trust.everVerified = true;
      run.trust.untrusted = false;
      run.suspect = false;
      run.failure = undefined;
      if (previous && previous.connection !== connection) closeConnection(previous.connection);
      run.task.scheduleAt(renewAt);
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
        if (!settled) this.trackAbandoned(run.target.origin, attempt);
        void attempt.then(closeConnection, () => {});
      }
    }
  }

  private trackAbandoned(origin: string, attempt: Promise<AciConnection>): void {
    const pending = this.settling.get(origin) ?? new Set();
    this.settling.set(origin, pending.add(attempt));
    const done = () => { if (pending.delete(attempt) && pending.size === 0) this.settling.delete(origin); };
    void attempt.then(done, done);
  }

  private async bootstrap(target: Target, signal: AbortSignal, input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const original = new Request(input, init);
    const url = new URL(original.url);
    const attestationPath = `${target.path.replace(/\/v\d+$/, "")}/v1/aci/attestation`;
    if (url.origin !== target.origin || url.pathname !== attestationPath || original.method !== "GET") {
      throw new AdmissionFailure("Phala refused an unexpected attestation endpoint.", "untrusted");
    }
    let response: Response;
    try {
      response = await this.plainFetch(new Request(original, {
        headers: { Authorization: `Bearer ${target.apiKey}`, Accept: "application/json" },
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
    return limitAttestation(response);
  }

  private async sendVerified(run: EndpointRun, verified: Verified, request: Request): Promise<Response> {
    return send((input, init) => verified.connection.fetch(input, init), request, (response) => {
      const digest = response.headers.get(HEADER_ACI_KEYSET_DIGEST);
      if (digest !== null && digest !== verified.digest) {
        this.suspect(run, verified, "Phala inference rejected: the response advertised an unverified workload identity.", true);
        throw unavailable("Phala inference rejected: the response advertised an unverified workload identity.");
      }
    }, (error) => {
      const failure = classifyFailure(error);
      if (error instanceof AciConnectionError || failure.kind === "untrusted") {
        this.suspect(run, verified, "Phala verified transport lost its trusted channel.", failure.kind === "untrusted");
      }
    });
  }

  private suspect(run: EndpointRun, verified: Verified, message: string, untrusted: boolean): void {
    if (run.verified !== verified) return;
    run.suspect = true;
    if (untrusted) this.markUntrusted(run);
    run.failure = new AdmissionFailure(message, "untrusted");
    void this.request(run);
  }

  private markUntrusted(run: EndpointRun): void {
    run.trust.untrusted = true;
    for (const existing of [this.routing?.primary, this.override, this.routing?.backup]) {
      if (existing?.trust === run.trust) existing.suspect = true;
    }
  }
}

function classifyFailure(error: unknown, bootstrap = false): AdmissionFailure {
  if (error instanceof AdmissionFailure) return error;
  const outer = error instanceof AciConnectionError ? error.code : undefined;
  // Proof/pin outcomes take precedence over incidental errors in their causes.
  if (outer === "invalid_tls_pin" || outer === "attestation_verification" || outer === "identity_expired" || outer === "origin_mismatch") {
    return new AdmissionFailure("Phala attestation or TLS pin could not be verified.", "untrusted");
  }
  // The SDK passes a bootstrap error through or nests it under attestation_fetch.
  // Match structured causes only. Never include SDK messages, URLs or headers.
  for (let current = error, depth = 0; current instanceof Error && depth < 8; depth++, current = current.cause) {
    if (current instanceof AdmissionFailure && outer === "attestation_fetch") return current;
    const code = (current as Error & { code?: string }).code ?? "";
    if (/^(?:ERR_TLS_|ERR_SSL_|CERT_|DEPTH_ZERO_|SELF_SIGNED_|UNABLE_TO_)/.test(code)) {
      return new AdmissionFailure("Phala TLS certificate validation failed.", "untrusted");
    }
    if (["ETIMEDOUT", "ECONNRESET", "ECONNREFUSED", "EHOSTUNREACH", "ENETUNREACH", "EAI_AGAIN",
      "UND_ERR_CONNECT_TIMEOUT", "UND_ERR_HEADERS_TIMEOUT", "UND_ERR_BODY_TIMEOUT", "UND_ERR_SOCKET"].includes(code)) {
      return new AdmissionFailure("Phala attestation transport is temporarily unavailable.", bootstrap ? "transient-bootstrap" : "transient");
    }
  }
  if (outer === "channel_binding") {
    return new AdmissionFailure("Phala attestation or TLS pin could not be verified.", "untrusted");
  }
  if (error instanceof AciConnectionError && outer === "attestation_fetch" &&
    error.message === `ACI request exceeded the ${DEFAULT_ATTESTATION_FETCH_TIMEOUT_MS}ms deadline`) {
    return new AdmissionFailure("Phala attestation attempt timed out.", "transient");
  }
  // In particular, attestation_fetch can mean malformed JSON, not a network
  // outage. Unknown/ambiguous errors never authorize unpinned inference.
  return new AdmissionFailure("Phala could not establish a verified connection.", "permanent");
}

function limitAttestation(response: Response): Response {
  if (!response.body) return response;
  const oversized = () => new AdmissionFailure("Phala attestation response exceeded the size limit.", "untrusted");
  if (Number(response.headers.get("content-length")) > MAX_ATTESTATION_BYTES) {
    discard(response);
    throw oversized();
  }
  const reader = response.body.getReader();
  let bytes = 0;
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      const chunk = await reader.read();
      if (chunk.done) controller.close();
      else if ((bytes += chunk.value.byteLength) > MAX_ATTESTATION_BYTES) {
        controller.error(oversized());
        void reader.cancel().catch(() => {});
      } else controller.enqueue(chunk.value);
    },
    cancel() { return reader.cancel(); },
  });
  return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
}

function rebase(original: Request, target: Target, route: Route): Request {
  const headers = new Headers({ Authorization: `Bearer ${target.apiKey}`, "Content-Type": "application/json" });
  const accept = original.headers.get("accept");
  if (accept === "application/json" || accept === "text/event-stream" || accept === "*/*") headers.set("accept", accept);
  if (route === "/systemone" && original.headers.get("typesafe-danger-zone-images") === "true") {
    headers.set("typesafe-danger-zone-images", "true");
  }
  const init: RequestInit & { duplex: "half" } = {
    method: "POST", headers, body: original.body, signal: original.signal,
    redirect: "error", credentials: "omit", referrerPolicy: "no-referrer", duplex: "half",
  };
  return new Request(`${target.baseUrl}${route}`, init);
}

function closeConnection(connection: AciConnection): void {
  void Promise.resolve().then(() => connection.close()).catch(() => {});
}

async function send(
  transport: typeof fetch,
  request: Request,
  validate?: (response: Response) => void,
  onError?: (error: unknown) => void,
): Promise<Response> {
  const controller = new AbortController();
  const onAbort = () => controller.abort(aborted());
  if (request.signal.aborted) throw aborted();
  request.signal.addEventListener("abort", onAbort, { once: true });
  let dispatched: Promise<Response>;
  try { dispatched = transport(new Request(request, { signal: controller.signal })); }
  catch (error) { dispatched = Promise.reject(error); }
  const pending = dispatched.catch((error) => {
    if (controller.signal.aborted) throw aborted();
    onError?.(error);
    throw unavailable("Phala inference transport failed; the request was not replayed.");
  });
  let response: Response | undefined;
  try {
    const result = await wait(pending, request.signal);
    if (result === TIMEOUT) throw unavailable("Phala inference transport timed out.");
    response = result;
    validate?.(response);
    // Leave the relay on this request's private signal while its body streams
    // so caller cancellation still reaches the native transport.
    if (!response.body) request.signal.removeEventListener("abort", onAbort);
    return response;
  } catch (error) {
    request.signal.removeEventListener("abort", onAbort);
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
