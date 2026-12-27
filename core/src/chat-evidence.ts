// Post-hoc ZDR chat evidence SDK:
// - Digest-only bundles (no prompt or reply plaintext stored)
// - Deduplicated gateway AttestationReports + nonces + channel bindings + Intel DCAP collateral
// - Deduplicated full Attested Session documents + model-node Intel DCAP collateral
// - Zero-buffering byte-exact response stream teeing (adapted from private-ai-gateway capture.rs)
// - Offline three-valued verification (pass / incomplete / fail) per Verification Procedure §9

import { createHash } from "node:crypto";
import {
  type AttestationReport,
  type ChannelBinding,
  type ReceiptEnvelope,
  type WorkloadKeyset,
  checkSessionApiVersion,
  checkSessionEvidence,
  computeKeysetDigest,
  computeSessionId,
  fromHex,
  hashBody,
  jcsBytes,
  receiptTranscriptFromDigests,
  sha256Hex,
  sha256Prefixed,
  verifyComposeMeasurement,
  verifyReportBinding,
} from "@phala/aci-verifier";
import { verify as verifyDcapQuote, type Collateral } from "@phala/dcap-qvl";

import { fetchReceipt, fetchSession } from "./aci-connection.ts";
import { PROVIDER_ID, PROVIDER_VERSION } from "./constants.ts";

export const EVIDENCE_FORMAT = "aci-chat-evidence/2";
export const EVIDENCE_ENTRY_TYPE = "aci-evidence";
export const DEFAULT_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;

export type EvidenceVerdictStatus = "pass" | "incomplete" | "fail";
export type EvidenceCheckStatus = "pass" | "incomplete" | "fail" | "skip";
export type ExchangeDeliveryStatus = "complete" | "errored" | "cancelled";

export interface ChatTurn {
  role: string;
  content: string;
}

export interface CollateralSnapshot {
  /** PCCS base URL that served this collateral (Appendix A). */
  source: string;
  /** Unix timestamp (ms) when collateral was fetched. */
  fetchedAt: number;
  /** Unix timestamp (seconds) for historical offline appraisal (§8). */
  appraisedAt: number;
  /** Raw Intel DCAP collateral JSON returned by @phala/dcap-qvl. */
  data: Collateral;
}

/** Deduplicated gateway attestation generation keyed by workloadKeysetDigest (§8). */
export interface AttestationRecord {
  origin: string;
  composeHash: string;
  workloadKeysetDigest: string;
  keyset: WorkloadKeyset;
  /** 64-hex client challenge nonce sent to /v1/aci/attestation (§3.1/§3.6). */
  nonce?: string;
  /** Live channel binding observed at connection time (§3.7). */
  channel?: ChannelBinding;
  /** Full AttestationReport JSON as received (§3.1). */
  report?: AttestationReport;
  /** Saved Intel DCAP collateral for offline quote verification (§3.2/§8). */
  collateral?: CollateralSnapshot;
  verifiedAt: number;
  expiresAt: number;
}

/** Deduplicated upstream attested session record keyed by sessionId (§4/§5/§8). */
export interface SessionArtifact {
  sessionId: string;
  baseUrl: string;
  fetchedAt: number;
  /** Full Attested Session JSON document as served by /v1/aci/sessions/<id>. */
  document: Record<string, unknown>;
  /** Saved Intel DCAP collateral for the model node's embedded TDX quote (§5/§8). */
  collateral?: CollateralSnapshot;
}

/** Compact per-turn pointer stored in Pi session entries (digest-only). */
export interface EvidenceRecord {
  receiptId: string;
  baseUrl: string;
  model?: string;
  capturedAt: number;
  origin?: string;
  composeHash?: string;
  workloadKeysetDigest?: string;
  requestBodyHash?: string;
  responseBodyHash?: string;
  responseBytes?: number;
  delivery?: ExchangeDeliveryStatus;
  deliveryError?: string;
  /** True when wire response bytes were E2EE-encrypted (§6.3). */
  e2ee?: boolean;
  /** Optional conversation/session id scoping this turn. */
  conversationSessionId?: string;
}

/** Per-turn exchange in a digest-only proof bundle. */
export interface EvidenceExchange {
  receiptId: string;
  baseUrl: string;
  model?: string;
  capturedAt: number;
  workloadKeysetDigest?: string;
  sessionId?: string;
  requestBodyHash?: string;
  responseBodyHash?: string;
  responseBytes?: number;
  delivery: ExchangeDeliveryStatus;
  deliveryError?: string;
  e2ee?: boolean;
  receipt?: ReceiptEnvelope;
  receiptError?: string;
}

/** Self-contained, digest-only post-hoc ZDR evidence bundle. */
export interface ChatEvidenceBundle {
  format: typeof EVIDENCE_FORMAT;
  mode: "digest-only";
  exportedAt: string;
  provider: { id: string; version: string };
  conversation: {
    sessionId?: string;
    /** SHA-256(JCS(messages)) when bound at export time. Plaintext is never stored. */
    hash?: string;
    turnCount?: number;
  };
  /** Deduplicated gateway attestations keyed by workloadKeysetDigest. */
  attestations: Record<string, AttestationRecord>;
  /** Deduplicated attested session documents keyed by sessionId. */
  sessions: Record<string, SessionArtifact>;
  /** Per-turn receipt & wire-digest records (no prompt or reply plaintext). */
  exchanges: EvidenceExchange[];
}

export interface EvidenceCheck {
  name: string;
  status: EvidenceCheckStatus;
  /** Convenience boolean: true when status === "pass". */
  ok: boolean;
  detail?: string;
}

export interface EvidenceVerification {
  /** Three-valued verdict per Verification Procedure §9. */
  status: EvidenceVerdictStatus;
  /** True only when status === "pass" (zero failures and zero incomplete checks). */
  ok: boolean;
  /** True when no check failed (even if some offline/optional checks were incomplete). */
  verifiedWithoutFailure: boolean;
  identity?: {
    origin: string;
    composeHash: string;
    workloadKeysetDigest: string;
    tcbStatus?: string;
    sourceProvenance?: { repoUrl?: string | null; repoCommit?: string | null };
  };
  upstreamSessions?: Array<{
    sessionId: string;
    verifierId?: string;
    endpoint?: string;
    composeHash?: string;
    tcbStatus?: string;
  }>;
  checks: EvidenceCheck[];
}

export interface VerifyEvidenceOptions {
  /** Optional local chat history to match against bundle.conversation.hash. */
  history?: readonly ChatTurn[];
  /** Optional reviewed gateway compose hashes (e.g. from visibility/ accepted-releases.json). */
  acceptedComposeHashes?: readonly string[];
  /** Require upstream.verified required=true on aggregator receipts. Default: true. */
  requiresVerified?: boolean;
  /** Optional override for offline DCAP quote verification (for tests). */
  verifyQuoteOffline?: (
    quoteBytes: Uint8Array,
    collateral: Collateral,
    nowSecs: number,
  ) => { status: string; advisoryIds?: string[]; tdReportData?: Uint8Array };
}

export interface StreamTeeResult {
  status: ExchangeDeliveryStatus;
  digest: string;
  bytes: number;
  error?: string;
}

/**
 * Byte-exact, zero-buffering streaming response tee (adapted from
 * private-ai-gateway/apps/desktop/cli/capture.rs). Forwards every chunk
 * immediately without buffering bodies, hashing incrementally in native crypto
 * so TUI frame timing (60fps) is unaffected.
 */
export function teeResponseStream(
  response: Response,
  onComplete: (result: StreamTeeResult) => void,
): Response {
  if (!response.body) {
    const emptyDigest = `sha256:${createHash("sha256").digest("hex")}`;
    queueMicrotask(() => {
      try {
        onComplete({ status: "complete", digest: emptyDigest, bytes: 0 });
      } catch {
        // Capture hook errors must never disturb response delivery.
      }
    });
    return response;
  }

  const reader = response.body.getReader();
  const hasher = createHash("sha256");
  let bytes = 0;
  let finished = false;

  const finish = (status: ExchangeDeliveryStatus, error?: string) => {
    if (finished) return;
    finished = true;
    const digest = `sha256:${hasher.digest("hex")}`;
    queueMicrotask(() => {
      try {
        onComplete({
          status,
          digest,
          bytes,
          ...(error !== undefined ? { error } : {}),
        });
      } catch {
        // Capture hook errors must never disturb response delivery.
      }
    });
  };

  const teed = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done, value } = await reader.read();
        if (done) {
          finish("complete");
          controller.close();
          return;
        }
        hasher.update(value);
        bytes += value.byteLength;
        controller.enqueue(value);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        finish("errored", message);
        controller.error(err);
      }
    },
    async cancel(reason) {
      finish("cancelled");
      try {
        await reader.cancel(reason);
      } catch {
        // Ignore downstream cancel errors.
      }
    },
  });

  return new Response(teed, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

export async function hashRequestBody(body: string): Promise<string> {
  return hashBody(body);
}

export async function hashConversation(messages: readonly ChatTurn[]): Promise<string> {
  const canonical = messages.map((message) => ({ role: message.role, content: message.content }));
  return sha256Prefixed(jcsBytes(canonical));
}

export function isEvidenceRecord(value: unknown): value is EvidenceRecord {
  if (!value || typeof value !== "object") return false;
  const record = value as Record<string, unknown>;
  return typeof record.receiptId === "string" && record.receiptId.length > 0
    && typeof record.baseUrl === "string" && record.baseUrl.length > 0;
}

export function recordsFromSessionEntries(entries: readonly unknown[]): EvidenceRecord[] {
  const records: EvidenceRecord[] = [];
  for (const entry of entries) {
    if (!entry || typeof entry !== "object") continue;
    const custom = entry as { type?: string; customType?: string; data?: unknown };
    if (custom.type !== "custom" || custom.customType !== EVIDENCE_ENTRY_TYPE) continue;
    if (!isEvidenceRecord(custom.data)) continue;
    const data = custom.data as EvidenceRecord;
    records.push({
      ...data,
      capturedAt: typeof data.capturedAt === "number" && Number.isFinite(data.capturedAt)
        ? data.capturedAt
        : Date.now(),
    });
  }
  return records;
}

export function mergeEvidenceRecords(...lists: readonly (readonly EvidenceRecord[])[]): EvidenceRecord[] {
  const byId = new Map<string, EvidenceRecord>();
  for (const list of lists) {
    for (const record of list) {
      if (!record.receiptId) continue;
      const previous = byId.get(record.receiptId);
      if (!previous) {
        byId.set(record.receiptId, record);
      } else {
        byId.set(record.receiptId, {
          ...previous,
          ...record,
          workloadKeysetDigest: record.workloadKeysetDigest ?? previous.workloadKeysetDigest,
          requestBodyHash: record.requestBodyHash ?? previous.requestBodyHash,
          responseBodyHash: record.responseBodyHash ?? previous.responseBodyHash,
          responseBytes: record.responseBytes ?? previous.responseBytes,
          delivery: record.delivery ?? previous.delivery,
        });
      }
    }
  }
  return [...byId.values()];
}

export function turnsFromSessionEntries(entries: readonly unknown[]): ChatTurn[] {
  const turns: ChatTurn[] = [];
  for (const entry of entries) {
    const turn = turnFromEntry(entry);
    if (turn) turns.push(turn);
  }
  return turns;
}

function turnFromEntry(entry: unknown): ChatTurn | undefined {
  if (!entry || typeof entry !== "object") return undefined;
  const rec = entry as Record<string, unknown>;
  if (rec.type === "custom" || rec.type === "custom_message") return undefined;
  const message = rec.message && typeof rec.message === "object"
    ? rec.message as Record<string, unknown>
    : rec;
  const role = typeof message.role === "string" ? message.role : typeof rec.type === "string" ? rec.type : "";
  if (role !== "user" && role !== "assistant" && role !== "system") return undefined;
  const content = textFromContent(message.content) || textFromContent(rec.result) || textFromContent(rec.content);
  if (!content) return undefined;
  return { role, content };
}

function textFromContent(content: unknown): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  const parts: string[] = [];
  for (const part of content) {
    if (typeof part === "string") {
      parts.push(part);
      continue;
    }
    if (!part || typeof part !== "object") continue;
    const rec = part as Record<string, unknown>;
    if (typeof rec.text === "string") parts.push(rec.text);
  }
  return parts.join("");
}

export function citedSessionId(receipt: Record<string, unknown>): string | undefined {
  if (typeof receipt.session_id === "string" && receipt.session_id) return receipt.session_id;
  const events = Array.isArray(receipt.event_log) ? receipt.event_log : [];
  for (const item of events) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    if (rec.type === "upstream.verified" && typeof rec.session_id === "string" && rec.session_id) {
      return rec.session_id;
    }
  }
  return undefined;
}

/** Extract a hex TDX quote embedded inside an Attested Session's `evidence.data`. */
export function extractModelNodeEvidence(sessionDoc: Record<string, unknown>): {
  quoteHex?: string;
  composeHash?: string;
  raw?: Record<string, unknown>;
} {
  const evidence = sessionDoc.evidence as { data?: unknown } | undefined;
  if (!evidence || typeof evidence.data !== "string" || !evidence.data) return {};
  const decoded = decodeEvidenceData(evidence.data);
  if (!decoded) return {};
  try {
    const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(decoded)) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const quoteHex = typeof parsed.intel_quote === "string" && parsed.intel_quote
      ? parsed.intel_quote
      : typeof parsed.quote === "string" && parsed.quote
        ? parsed.quote
        : undefined;
    const tcbInfo = (parsed.info as { tcb_info?: Record<string, unknown> } | undefined)?.tcb_info;
    const appCompose = typeof tcbInfo?.app_compose === "string" ? tcbInfo.app_compose : undefined;
    return {
      quoteHex: quoteHex?.replace(/^0x/i, ""),
      ...(appCompose ? { composeHash: undefined } : {}),
      raw: parsed,
    };
  } catch {
    return {};
  }
}

function decodeEvidenceData(data: string): Uint8Array | undefined {
  const dataUri = /^data:[^,]*;base64,(.+)$/s.exec(data);
  const b64 = dataUri ? dataUri[1] : data;
  try {
    return new Uint8Array(Buffer.from(b64, "base64"));
  } catch {
    return undefined;
  }
}

type ReceiptFetcher = (
  apiKey: string,
  receiptId: string,
  options?: { baseUrl?: string },
) => Promise<Record<string, unknown> | null>;

type SessionFetcher = (
  apiKey: string,
  sessionId: string,
  options?: { baseUrl?: string },
) => Promise<Record<string, unknown> | null>;

/** On-demand fallback materializer for callers that have bare EvidenceRecords
 *  without a pre-populated EvidenceStore. */
export async function materializeExchanges(
  records: readonly EvidenceRecord[],
  apiKey: string,
  fetchers: { fetchReceipt?: ReceiptFetcher; fetchSession?: SessionFetcher } = {},
): Promise<{ exchanges: EvidenceExchange[]; sessions: Record<string, SessionArtifact> }> {
  const loadReceipt = fetchers.fetchReceipt ?? fetchReceipt;
  const loadSession = fetchers.fetchSession ?? fetchSession;
  const exchanges: EvidenceExchange[] = [];
  const sessions: Record<string, SessionArtifact> = {};
  for (const record of records) {
    const receipt = await loadReceipt(apiKey, record.receiptId, { baseUrl: record.baseUrl });
    const exchange: EvidenceExchange = {
      receiptId: record.receiptId,
      baseUrl: record.baseUrl,
      ...(record.model ? { model: record.model } : {}),
      capturedAt: record.capturedAt,
      ...(record.workloadKeysetDigest ? { workloadKeysetDigest: record.workloadKeysetDigest } : {}),
      ...(record.requestBodyHash ? { requestBodyHash: record.requestBodyHash } : {}),
      ...(record.responseBodyHash ? { responseBodyHash: record.responseBodyHash } : {}),
      ...(record.responseBytes !== undefined ? { responseBytes: record.responseBytes } : {}),
      delivery: record.delivery ?? "complete",
      ...(record.deliveryError ? { deliveryError: record.deliveryError } : {}),
      ...(record.e2ee ? { e2ee: true } : {}),
    };
    if (receipt) {
      exchange.receipt = receipt as ReceiptEnvelope;
      const digest = typeof receipt.workload_keyset_digest === "string"
        ? receipt.workload_keyset_digest
        : undefined;
      if (!exchange.workloadKeysetDigest && digest) exchange.workloadKeysetDigest = digest;
      const sid = citedSessionId(receipt);
      if (sid) {
        exchange.sessionId = sid;
        if (!sessions[sid]) {
          const doc = await loadSession(apiKey, sid, { baseUrl: record.baseUrl });
          if (doc) {
            sessions[sid] = {
              sessionId: sid,
              baseUrl: record.baseUrl,
              fetchedAt: Date.now(),
              document: doc,
            };
          }
        }
      }
    } else {
      exchange.receiptError = "receipt could not be fetched";
    }
    exchanges.push(exchange);
  }
  return { exchanges, sessions };
}

export async function buildEvidenceBundle(input: {
  messages?: readonly ChatTurn[];
  exchanges: readonly EvidenceExchange[];
  attestations?: Readonly<Record<string, AttestationRecord>>;
  sessions?: Readonly<Record<string, SessionArtifact>>;
  sessionId?: string;
  exportedAt?: Date;
}): Promise<ChatEvidenceBundle> {
  const conversation: ChatEvidenceBundle["conversation"] = {};
  if (input.sessionId) conversation.sessionId = input.sessionId;
  if (input.messages && input.messages.length > 0) {
    conversation.hash = await hashConversation(input.messages);
    conversation.turnCount = input.messages.length;
  }

  // Only include attestations and sessions actually referenced by the exported exchanges
  // (or all provided ones when exchanges omit explicit digests).
  const referencedDigests = new Set<string>();
  const referencedSessions = new Set<string>();
  for (const exchange of input.exchanges) {
    const digest = exchange.workloadKeysetDigest
      ?? (typeof exchange.receipt?.workload_keyset_digest === "string"
        ? exchange.receipt.workload_keyset_digest
        : undefined);
    if (digest) referencedDigests.add(digest);
    const sid = exchange.sessionId ?? (exchange.receipt ? citedSessionId(exchange.receipt as Record<string, unknown>) : undefined);
    if (sid) referencedSessions.add(sid);
  }

  const attestations: Record<string, AttestationRecord> = {};
  for (const [digest, record] of Object.entries(input.attestations ?? {})) {
    if (referencedDigests.size === 0 || referencedDigests.has(digest)) {
      attestations[digest] = record;
    }
  }

  const sessions: Record<string, SessionArtifact> = {};
  for (const [sid, artifact] of Object.entries(input.sessions ?? {})) {
    if (referencedSessions.size === 0 || referencedSessions.has(sid)) {
      sessions[sid] = artifact;
    }
  }

  return {
    format: EVIDENCE_FORMAT,
    mode: "digest-only",
    exportedAt: (input.exportedAt ?? new Date()).toISOString(),
    provider: { id: PROVIDER_ID, version: PROVIDER_VERSION },
    conversation,
    attestations,
    sessions,
    exchanges: [...input.exchanges],
  };
}

export function parseChatEvidenceBundle(value: unknown): ChatEvidenceBundle | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const rec = value as Record<string, unknown>;
  if (rec.format !== EVIDENCE_FORMAT) return undefined;
  if (rec.mode !== "digest-only") return undefined;
  const conversation = rec.conversation && typeof rec.conversation === "object" && !Array.isArray(rec.conversation)
    ? rec.conversation as Record<string, unknown>
    : undefined;
  if (!conversation) return undefined;
  if (conversation.hash !== undefined && typeof conversation.hash !== "string") return undefined;
  if (!rec.attestations || typeof rec.attestations !== "object" || Array.isArray(rec.attestations)) {
    return undefined;
  }
  if (!rec.sessions || typeof rec.sessions !== "object" || Array.isArray(rec.sessions)) {
    return undefined;
  }
  if (!Array.isArray(rec.exchanges)) return undefined;
  const providerObj = rec.provider as { id?: unknown; version?: unknown } | undefined;
  return {
    format: EVIDENCE_FORMAT,
    mode: "digest-only",
    exportedAt: typeof rec.exportedAt === "string" ? rec.exportedAt : "",
    provider: {
      id: typeof providerObj?.id === "string" ? providerObj.id : "",
      version: typeof providerObj?.version === "string" ? providerObj.version : "",
    },
    conversation: {
      ...(typeof conversation.sessionId === "string" ? { sessionId: conversation.sessionId } : {}),
      ...(typeof conversation.hash === "string" ? { hash: conversation.hash } : {}),
      ...(typeof conversation.turnCount === "number" ? { turnCount: conversation.turnCount } : {}),
    },
    attestations: rec.attestations as Record<string, AttestationRecord>,
    sessions: rec.sessions as Record<string, SessionArtifact>,
    exchanges: rec.exchanges as EvidenceExchange[],
  };
}

function pushCheck(
  checks: EvidenceCheck[],
  name: string,
  status: EvidenceCheckStatus,
  detail?: string,
): void {
  checks.push({
    name,
    status,
    ok: status === "pass",
    ...(detail ? { detail } : {}),
  });
}

function defaultOfflineQuoteVerify(
  quoteBytes: Uint8Array,
  collateral: Collateral,
  nowSecs: number,
): { status: string; advisoryIds?: string[]; tdReportData?: Uint8Array } {
  const verified = verifyDcapQuote(quoteBytes, collateral, nowSecs);
  const td = verified.report.asTd10();
  if (!td) {
    throw new Error(`verified quote is ${verified.report.type}, not a TDX TD report`);
  }
  return {
    status: verified.status,
    advisoryIds: verified.advisory_ids,
    tdReportData: td.reportData,
  };
}

function verifyChannelInKeyset(channel: ChannelBinding, keyset: WorkloadKeyset): { ok: boolean; detail?: string } {
  if ("observedSpkiSha256" in channel) {
    const pins = Array.isArray(keyset.tls_public_keys) ? keyset.tls_public_keys : [];
    const target = channel.observedSpkiSha256.toLowerCase();
    const matched = pins.some((pin) => {
      if (!pin || typeof pin.spki_sha256 !== "string") return false;
      if (pin.spki_sha256.toLowerCase() !== target) return false;
      if (pin.domain && channel.host && pin.domain.toLowerCase() !== channel.host.toLowerCase()) {
        return false;
      }
      return true;
    });
    return matched
      ? { ok: true, detail: `recorded SPKI belongs to keyset (live socket binding observed at capture time)` }
      : { ok: false, detail: `recorded SPKI ${channel.observedSpkiSha256} is not in keyset tls_public_keys` };
  }
  const e2eeKeys = Array.isArray(keyset.e2ee_public_keys) ? keyset.e2ee_public_keys : [];
  const matched = e2eeKeys.some((entry) => entry?.algo === channel.e2ee);
  return matched
    ? { ok: true, detail: `E2EE protocol ${channel.e2ee} key present in keyset` }
    : { ok: false, detail: `E2EE protocol ${channel.e2ee} key not found in keyset` };
}

/**
 * Offline three-valued verification of a digest-only ZDR evidence bundle.
 * Never performs network requests. Distinguishes `pass`, `incomplete`, and `fail`
 * per Verification Procedure §9.
 */
export async function verifyChatEvidence(
  bundle: unknown,
  optionsOrHistory?: VerifyEvidenceOptions | readonly ChatTurn[],
): Promise<EvidenceVerification> {
  const options: VerifyEvidenceOptions = Array.isArray(optionsOrHistory)
    ? { history: optionsOrHistory }
    : (optionsOrHistory as VerifyEvidenceOptions | undefined) ?? {};

  const checks: EvidenceCheck[] = [];
  const parsed = parseChatEvidenceBundle(bundle);
  if (!parsed) {
    pushCheck(checks, "format", "fail", `not an ${EVIDENCE_FORMAT} digest-only bundle`);
    return { status: "fail", ok: false, verifiedWithoutFailure: false, checks };
  }

  // 1. Optional local conversation hash check (digest-only: caller supplies local messages).
  if (options.history && options.history.length > 0) {
    if (!parsed.conversation.hash) {
      pushCheck(checks, "conversation_hash", "incomplete", "bundle does not carry a conversation hash");
    } else {
      const expected = await hashConversation(options.history);
      if (expected === parsed.conversation.hash) {
        pushCheck(checks, "conversation_hash", "pass");
      } else {
        pushCheck(
          checks,
          "conversation_hash",
          "fail",
          "provided chat history does not match the exported conversation hash",
        );
      }
    }
  } else if (parsed.conversation.hash) {
    pushCheck(
      checks,
      "conversation_hash",
      "skip",
      "digest-only bundle; supply local history to verify conversation hash",
    );
  }

  // 2. Evidence presence.
  const withReceipts = parsed.exchanges.filter((exchange) => exchange.receipt);
  if (parsed.exchanges.length === 0 || withReceipts.length === 0) {
    pushCheck(checks, "evidence_present", "fail", "bundle contains no receipt documents");
  } else {
    pushCheck(checks, "evidence_present", "pass", `${withReceipts.length}/${parsed.exchanges.length} exchanges carry receipts`);
  }

  const verifyQuoteFn = options.verifyQuoteOffline ?? defaultOfflineQuoteVerify;
  const acceptedComposeSet = options.acceptedComposeHashes?.length
    ? new Set(options.acceptedComposeHashes.map((h) => h.trim().toLowerCase()))
    : undefined;
  const requiresVerified = options.requiresVerified ?? true;

  // 3. Verify each referenced gateway attestation generation (§3 + §8).
  const verifiedAttestations = new Set<string>();
  let primaryIdentity: EvidenceVerification["identity"];

  const referencedDigests = new Set<string>();
  for (const exchange of parsed.exchanges) {
    const digest = exchange.workloadKeysetDigest
      ?? (typeof exchange.receipt?.workload_keyset_digest === "string"
        ? exchange.receipt.workload_keyset_digest
        : undefined);
    if (digest) referencedDigests.add(digest);
  }
  for (const digest of Object.keys(parsed.attestations)) referencedDigests.add(digest);

  for (const digest of referencedDigests) {
    const prefix = `attestation[${digest.slice(0, 19)}]`;
    const att = parsed.attestations[digest];
    if (!att) {
      pushCheck(checks, `${prefix}.record`, "fail", `missing attestation record for ${digest}`);
      continue;
    }

    const computedKeysetDigest = await computeKeysetDigest(att.keyset);
    if (computedKeysetDigest !== digest || computedKeysetDigest !== att.workloadKeysetDigest) {
      pushCheck(
        checks,
        `${prefix}.keyset_digest`,
        "fail",
        `recomputed keyset digest ${computedKeysetDigest} != ${digest}`,
      );
      continue;
    }
    pushCheck(checks, `${prefix}.keyset_digest`, "pass");

    let tcbStatus: string | undefined;
    let measuredComposeHash = att.composeHash;

    if (!att.report) {
      pushCheck(
        checks,
        `${prefix}.report`,
        "incomplete",
        "raw AttestationReport not captured; hardware quote and RTMR3 compose measurement cannot be replayed offline",
      );
    } else {
      const appraisalSecs = att.collateral?.appraisedAt ?? Math.floor(att.verifiedAt / 1000);
      const binding = await verifyReportBinding(att.report, att.nonce ?? null, { now: appraisalSecs });
      if (binding.ok) {
        pushCheck(checks, `${prefix}.report_binding`, "pass");
      } else {
        const failedDetails = binding.checks
          .filter((c) => !c.ok)
          .map((c) => `${c.name}: ${c.detail ?? "failed"}`)
          .join("; ");
        pushCheck(checks, `${prefix}.report_binding`, "fail", failedDetails);
      }

      try {
        const compose = await verifyComposeMeasurement(att.report);
        if (compose.ok && compose.composeHash) {
          measuredComposeHash = compose.composeHash;
          pushCheck(checks, `${prefix}.compose_measurement`, "pass", compose.composeHash);
        } else {
          const failedDetails = compose.checks
            .filter((c) => !c.ok)
            .map((c) => `${c.name}: ${c.detail ?? "failed"}`)
            .join("; ");
          pushCheck(checks, `${prefix}.compose_measurement`, "fail", failedDetails);
        }
      } catch (err) {
        pushCheck(
          checks,
          `${prefix}.compose_measurement`,
          "fail",
          err instanceof Error ? err.message : String(err),
        );
      }

      if (acceptedComposeSet) {
        const normalized = measuredComposeHash.replace(/^sha256:/i, "").toLowerCase();
        if (normalized && acceptedComposeSet.has(normalized)) {
          pushCheck(checks, `${prefix}.compose_policy`, "pass", normalized);
        } else {
          pushCheck(
            checks,
            `${prefix}.compose_policy`,
            "fail",
            `compose hash ${measuredComposeHash || "(none)"} is not in acceptedComposeHashes`,
          );
        }
      }

      const quoteHex = (att.report.attestation.evidence as Record<string, unknown> | undefined)?.quote;
      if (typeof quoteHex !== "string" || !quoteHex) {
        pushCheck(checks, `${prefix}.hardware_quote`, "fail", "AttestationReport carries no TDX quote");
      } else if (!att.collateral) {
        pushCheck(
          checks,
          `${prefix}.hardware_quote`,
          "incomplete",
          "Intel DCAP collateral not captured; TDX hardware root cannot be verified offline",
        );
      } else {
        try {
          const quoteResult = verifyQuoteFn(
            fromHex(quoteHex),
            att.collateral.data,
            att.collateral.appraisedAt,
          );
          const expectedRd = new Uint8Array(64);
          expectedRd.set(fromHex(att.report.attestation.report_data));
          const rdOk = quoteResult.tdReportData !== undefined
            && quoteResult.tdReportData.length === 64
            && expectedRd.every((b, i) => b === quoteResult.tdReportData![i]);
          if (!rdOk) {
            pushCheck(
              checks,
              `${prefix}.hardware_quote`,
              "fail",
              "verified TDX quote report_data does not match report.attestation.report_data",
            );
          } else {
            tcbStatus = quoteResult.status;
            pushCheck(
              checks,
              `${prefix}.hardware_quote`,
              "pass",
              `TDX quote verified offline (TCB ${quoteResult.status}, appraised at ${new Date(att.collateral.appraisedAt * 1000).toISOString()})`,
            );
          }
        } catch (err) {
          pushCheck(
            checks,
            `${prefix}.hardware_quote`,
            "fail",
            `offline TDX quote verification failed: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
    }

    if (!att.channel) {
      pushCheck(
        checks,
        `${prefix}.channel_binding`,
        "incomplete",
        "no capture-time channel binding recorded",
      );
    } else {
      const channelCheck = verifyChannelInKeyset(att.channel, att.keyset);
      pushCheck(
        checks,
        `${prefix}.channel_binding`,
        channelCheck.ok ? "pass" : "fail",
        channelCheck.detail,
      );
    }

    verifiedAttestations.add(digest);
    if (!primaryIdentity) {
      const prov = att.report?.attestation?.source_provenance;
      primaryIdentity = {
        origin: att.origin,
        composeHash: measuredComposeHash,
        workloadKeysetDigest: att.workloadKeysetDigest,
        ...(tcbStatus ? { tcbStatus } : {}),
        ...(prov ? { sourceProvenance: { repoUrl: prov.repo_url, repoCommit: prov.repo_commit } } : {}),
      };
    }
  }

  // 4. Verify each exchange + receipt + cited session (§4, §5, §6, §9).
  const auditedSessions = new Map<
    string,
    { sessionId: string; verifierId?: string; endpoint?: string; composeHash?: string; tcbStatus?: string }
  >();

  for (const [index, exchange] of parsed.exchanges.entries()) {
    const prefix = `exchange[${index}]`;

    if (exchange.delivery === "errored") {
      pushCheck(
        checks,
        `${prefix}.delivery`,
        "fail",
        exchange.deliveryError
          ? `response stream interrupted: ${exchange.deliveryError}`
          : "response stream interrupted before completion",
      );
    } else if (exchange.delivery === "cancelled") {
      pushCheck(
        checks,
        `${prefix}.delivery`,
        "incomplete",
        "client cancelled response stream before completion; full response hash unavailable",
      );
    } else {
      pushCheck(checks, `${prefix}.delivery`, "pass");
    }

    if (!exchange.receipt) {
      pushCheck(
        checks,
        `${prefix}.receipt`,
        "fail",
        exchange.receiptError ?? `receipt ${exchange.receiptId || "(missing id)"} is not in the bundle`,
      );
      continue;
    }

    const digest = exchange.workloadKeysetDigest
      ?? (typeof exchange.receipt.workload_keyset_digest === "string"
        ? exchange.receipt.workload_keyset_digest
        : undefined);
    const att = digest ? parsed.attestations[digest] : undefined;
    if (!att || !digest || !verifiedAttestations.has(digest)) {
      pushCheck(
        checks,
        `${prefix}.attestation`,
        "fail",
        `no valid attestation record for keyset digest ${digest ?? "(none)"}`,
      );
      continue;
    }

    const sid = exchange.sessionId ?? citedSessionId(exchange.receipt as Record<string, unknown>);
    const sessionArtifact = sid ? parsed.sessions[sid] : undefined;

    const digests = {
      ...(exchange.requestBodyHash ? { request: exchange.requestBodyHash } : {}),
      // Under E2EE v2.1, response.returned covers encrypted wire bytes; only
      // pass responseBodyHash when captured at the wire layer.
      ...(exchange.responseBodyHash && !exchange.e2ee ? { response: exchange.responseBodyHash } : {}),
    };

    const transcript = await receiptTranscriptFromDigests(
      exchange.receipt,
      att.keyset,
      digest,
      digests,
      sessionArtifact
        ? { session: sessionArtifact.document, requiresVerified }
        : undefined,
    );

    const failedLines = transcript.lines.filter((line) => line.status === "fail");
    if (failedLines.length > 0) {
      pushCheck(
        checks,
        `${prefix}.receipt`,
        "fail",
        failedLines.map((l) => `${l.id}: ${l.detail || l.title}`).join("; ") || transcript.verdict.line,
      );
    } else if (!transcript.verdict.verified) {
      pushCheck(
        checks,
        `${prefix}.receipt`,
        "incomplete",
        transcript.verdict.line,
      );
    } else {
      pushCheck(checks, `${prefix}.receipt`, "pass", transcript.verdict.line);
    }

    if (!exchange.requestBodyHash) {
      pushCheck(checks, `${prefix}.request_hash`, "incomplete", "request body hash was not recorded");
    }
    if (!exchange.responseBodyHash) {
      pushCheck(
        checks,
        `${prefix}.response_hash`,
        exchange.e2ee ? "skip" : "incomplete",
        exchange.e2ee
          ? "E2EE v2.1 wire response hash skipped (decryption verified per-chunk AEAD MACs at capture time)"
          : "response wire hash was not recorded",
      );
    }

    // Audit cited upstream attested session (once per unique sessionId).
    if (sid && !auditedSessions.has(sid)) {
      const sPrefix = `session[${sid.slice(0, 12)}]`;
      if (!sessionArtifact) {
        pushCheck(
          checks,
          `${sPrefix}.record`,
          "incomplete",
          `cited attested session ${sid} was not captured in the bundle`,
        );
        auditedSessions.set(sid, { sessionId: sid });
      } else {
        const doc = sessionArtifact.document;
        const versionOk = checkSessionApiVersion(doc as { api_version: string });
        pushCheck(
          checks,
          `${sPrefix}.api_version`,
          versionOk ? "pass" : "fail",
          versionOk ? undefined : "session api_version is not aci/1",
        );

        const computedId = await computeSessionId(doc);
        const idOk = computedId === sid;
        pushCheck(
          checks,
          `${sPrefix}.session_id`,
          idOk ? "pass" : "fail",
          idOk ? undefined : `recomputed session id ${computedId} != cited ${sid}`,
        );

        const evObj = doc.evidence as { digest?: string; data?: string } | undefined;
        let nodeComposeHash: string | undefined;
        let nodeTcbStatus: string | undefined;
        if (!evObj || (!evObj.digest && !evObj.data)) {
          pushCheck(
            checks,
            `${sPrefix}.evidence`,
            "incomplete",
            "session carries an empty evidence object (provider claims only; no re-verifiable model-node quote)",
          );
        } else {
          const evOk = await checkSessionEvidence(evObj as { digest: string; data?: string });
          pushCheck(
            checks,
            `${sPrefix}.evidence`,
            evOk ? "pass" : "fail",
            evOk ? undefined : "session evidence.data does not hash to evidence.digest",
          );
          if (evOk) {
            const extracted = extractModelNodeEvidence(doc);
            const tcbInfo = (extracted.raw?.info as { tcb_info?: Record<string, unknown> } | undefined)?.tcb_info;
            if (typeof tcbInfo?.app_compose === "string" && tcbInfo.app_compose) {
              nodeComposeHash = (await sha256Hex(new TextEncoder().encode(tcbInfo.app_compose))).toLowerCase();
            }
            if (extracted.quoteHex) {
              if (!sessionArtifact.collateral) {
                pushCheck(
                  checks,
                  `${sPrefix}.node_quote`,
                  "incomplete",
                  "model-node Intel DCAP collateral not captured; node TDX quote not verified offline",
                );
              } else {
                try {
                  const res = verifyQuoteFn(
                    fromHex(extracted.quoteHex),
                    sessionArtifact.collateral.data,
                    sessionArtifact.collateral.appraisedAt,
                  );
                  nodeTcbStatus = res.status;
                  pushCheck(
                    checks,
                    `${sPrefix}.node_quote`,
                    "pass",
                    `model-node TDX quote verified offline (TCB ${res.status})`,
                  );
                } catch (err) {
                  pushCheck(
                    checks,
                    `${sPrefix}.node_quote`,
                    "fail",
                    `model-node TDX quote verification failed: ${err instanceof Error ? err.message : String(err)}`,
                  );
                }
              }
            }
          }
        }

        auditedSessions.set(sid, {
          sessionId: sid,
          ...(typeof doc.verifier_id === "string" ? { verifierId: doc.verifier_id } : {}),
          ...(typeof doc.endpoint === "string" ? { endpoint: doc.endpoint } : {}),
          ...(nodeComposeHash ? { composeHash: nodeComposeHash } : {}),
          ...(nodeTcbStatus ? { tcbStatus: nodeTcbStatus } : {}),
        });
      }
    }
  }

  // Honest protocol skips per Verification Procedure §3.4 & §8.
  pushCheck(
    checks,
    "key_custody",
    "skip",
    "key-custody chain verification is not implemented in shipped ACI verifiers (§3.4)",
  );

  const hasFail = checks.some((check) => check.status === "fail");
  const hasIncomplete = checks.some((check) => check.status === "incomplete");
  const status: EvidenceVerdictStatus = hasFail ? "fail" : hasIncomplete ? "incomplete" : "pass";

  return {
    status,
    ok: status === "pass",
    verifiedWithoutFailure: !hasFail,
    ...(primaryIdentity ? { identity: primaryIdentity } : {}),
    ...(auditedSessions.size > 0 ? { upstreamSessions: [...auditedSessions.values()] } : {}),
    checks,
  };
}

export function summarizeEvidenceVerification(result: EvidenceVerification): string[] {
  const headline = result.status === "pass"
    ? "Chat evidence (ZDR proof): VERIFIED"
    : result.status === "incomplete"
      ? "Chat evidence (ZDR proof): INCOMPLETE (no cryptographic failures, some offline inputs missing)"
      : "Chat evidence (ZDR proof): FAILED";
  const lines = [headline];
  if (result.identity) {
    lines.push(`Origin: ${result.identity.origin}`);
    lines.push(`Gateway compose hash: ${result.identity.composeHash || "(none)"}`);
    lines.push(`Keyset digest: ${result.identity.workloadKeysetDigest}`);
    if (result.identity.tcbStatus) lines.push(`Gateway TCB status: ${result.identity.tcbStatus}`);
    if (result.identity.sourceProvenance?.repoCommit) {
      lines.push(`Gateway commit: ${result.identity.sourceProvenance.repoCommit}`);
    }
  }
  for (const session of result.upstreamSessions ?? []) {
    const bits = [
      `session=${session.sessionId.slice(0, 12)}…`,
      ...(session.verifierId ? [`verifier=${session.verifierId}`] : []),
      ...(session.composeHash ? [`compose=${session.composeHash.slice(0, 12)}…`] : []),
      ...(session.tcbStatus ? [`TCB=${session.tcbStatus}`] : []),
    ];
    lines.push(`Upstream: ${bits.join(" ")}`);
  }
  for (const check of result.checks) {
    if (check.status === "pass" || check.status === "skip") continue;
    lines.push(`  [${check.status}] ${check.name}: ${check.detail ?? check.status}`);
  }
  return lines;
}
