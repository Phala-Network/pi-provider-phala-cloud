// Post-hoc chat evidence: export the receipts, attested sessions, and
// workload identity this provider already obtains, bound to the conversation
// that produced them. Live pinning still happens at connect time; this file
// is the offline audit trail that can travel with a past chat.

import {
  type ReceiptEnvelope,
  type WorkloadKeyset,
  checkSessionApiVersion,
  checkSessionEvidence,
  computeSessionId,
  hashBody,
  jcsBytes,
  receiptTranscriptFromDigests,
  sha256Prefixed,
} from "@phala/aci-verifier";

import { fetchReceipt, fetchSession } from "./aci-connection.ts";
import { PROVIDER_ID, PROVIDER_VERSION } from "./constants.ts";

export const EVIDENCE_FORMAT = "aci-chat-evidence/1";
export const EVIDENCE_ENTRY_TYPE = "aci-evidence";

export interface ChatTurn {
  role: string;
  content: string;
}

export interface EvidenceIdentity {
  origin: string;
  composeHash: string;
  workloadKeysetDigest: string;
  keyset: WorkloadKeyset;
  verifiedAt: number;
  expiresAt: number;
}

/** Compact per-turn record stored in the Pi session and held in memory. */
export interface EvidenceRecord {
  receiptId: string;
  baseUrl: string;
  requestBodyHash?: string;
  identity?: EvidenceIdentity;
}

export interface EvidenceExchange extends EvidenceRecord {
  receipt?: ReceiptEnvelope;
  session?: Record<string, unknown>;
}

export interface ChatEvidenceBundle {
  format: typeof EVIDENCE_FORMAT;
  exportedAt: string;
  provider: { id: string; version: string };
  conversation: {
    hash: string;
    sessionId?: string;
    messages: ChatTurn[];
  };
  exchanges: EvidenceExchange[];
}

export interface EvidenceCheck {
  name: string;
  ok: boolean;
  detail?: string;
}

export interface EvidenceVerification {
  ok: boolean;
  identity?: {
    origin: string;
    composeHash: string;
    workloadKeysetDigest: string;
  };
  checks: EvidenceCheck[];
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

export async function hashRequestBody(body: string): Promise<string> {
  const digest = await hashBody(body);
  return digest;
}

export async function hashConversation(messages: readonly ChatTurn[]): Promise<string> {
  const canonical = messages.map((message) => ({ role: message.role, content: message.content }));
  const bytes = jcsBytes(canonical);
  const digest = await sha256Prefixed(bytes);
  return digest;
}

export function snapshotIdentity(identity: {
  origin: string;
  composeHash?: string;
  workloadKeysetDigest: string;
  keyset: WorkloadKeyset;
  verifiedAt: number;
  expiresAt: number;
} | undefined): EvidenceIdentity | undefined {
  if (!identity?.origin || !identity.workloadKeysetDigest || !identity.keyset) return undefined;
  return {
    origin: identity.origin,
    composeHash: identity.composeHash ?? "",
    workloadKeysetDigest: identity.workloadKeysetDigest,
    keyset: identity.keyset,
    verifiedAt: identity.verifiedAt,
    expiresAt: identity.expiresAt,
  };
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
    records.push(custom.data);
  }
  return records;
}

export function mergeEvidenceRecords(...lists: readonly (readonly EvidenceRecord[])[]): EvidenceRecord[] {
  const byId = new Map<string, EvidenceRecord>();
  for (const list of lists) {
    for (const record of list) {
      if (!record.receiptId) continue;
      const previous = byId.get(record.receiptId);
      if (!previous || (!previous.identity && record.identity)) byId.set(record.receiptId, record);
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

export async function materializeExchanges(
  records: readonly EvidenceRecord[],
  apiKey: string,
  fetchers: { fetchReceipt?: ReceiptFetcher; fetchSession?: SessionFetcher } = {},
): Promise<EvidenceExchange[]> {
  const loadReceipt = fetchers.fetchReceipt ?? fetchReceipt;
  const loadSession = fetchers.fetchSession ?? fetchSession;
  const exchanges: EvidenceExchange[] = [];
  for (const record of records) {
    const receipt = await loadReceipt(apiKey, record.receiptId, { baseUrl: record.baseUrl });
    const exchange: EvidenceExchange = {
      receiptId: record.receiptId,
      baseUrl: record.baseUrl,
    };
    if (record.requestBodyHash) exchange.requestBodyHash = record.requestBodyHash;
    if (record.identity) exchange.identity = record.identity;
    if (receipt) {
      exchange.receipt = receipt as ReceiptEnvelope;
      const sessionId = citedSessionId(receipt);
      if (sessionId) {
        const session = await loadSession(apiKey, sessionId, { baseUrl: record.baseUrl });
        if (session) exchange.session = session;
      }
    }
    exchanges.push(exchange);
  }
  return exchanges;
}

export async function buildEvidenceBundle(input: {
  messages: readonly ChatTurn[];
  exchanges: readonly EvidenceExchange[];
  sessionId?: string;
  exportedAt?: Date;
}): Promise<ChatEvidenceBundle> {
  const hash = await hashConversation(input.messages);
  const conversation: ChatEvidenceBundle["conversation"] = {
    hash,
    messages: input.messages.map((message) => ({ role: message.role, content: message.content })),
  };
  if (input.sessionId) conversation.sessionId = input.sessionId;
  return {
    format: EVIDENCE_FORMAT,
    exportedAt: (input.exportedAt ?? new Date()).toISOString(),
    provider: { id: PROVIDER_ID, version: PROVIDER_VERSION },
    conversation,
    exchanges: [...input.exchanges],
  };
}

export function parseChatEvidenceBundle(value: unknown): ChatEvidenceBundle | undefined {
  if (!value || typeof value !== "object") return undefined;
  const rec = value as Record<string, unknown>;
  if (rec.format !== EVIDENCE_FORMAT) return undefined;
  const conversation = rec.conversation && typeof rec.conversation === "object"
    ? rec.conversation as Record<string, unknown>
    : undefined;
  if (!conversation || typeof conversation.hash !== "string" || !Array.isArray(conversation.messages)) {
    return undefined;
  }
  if (!Array.isArray(rec.exchanges)) return undefined;
  const messages: ChatTurn[] = [];
  for (const item of conversation.messages) {
    if (!item || typeof item !== "object") return undefined;
    const turn = item as Record<string, unknown>;
    if (typeof turn.role !== "string" || typeof turn.content !== "string") return undefined;
    messages.push({ role: turn.role, content: turn.content });
  }
  const parsed: ChatEvidenceBundle = {
    format: EVIDENCE_FORMAT,
    exportedAt: typeof rec.exportedAt === "string" ? rec.exportedAt : "",
    provider: {
      id: typeof (rec.provider as { id?: unknown } | undefined)?.id === "string"
        ? (rec.provider as { id: string }).id
        : "",
      version: typeof (rec.provider as { version?: unknown } | undefined)?.version === "string"
        ? (rec.provider as { version: string }).version
        : "",
    },
    conversation: {
      hash: conversation.hash,
      messages,
    },
    exchanges: rec.exchanges as EvidenceExchange[],
  };
  if (typeof conversation.sessionId === "string") parsed.conversation.sessionId = conversation.sessionId;
  return parsed;
}

export async function verifyChatEvidence(
  bundle: unknown,
  history?: readonly ChatTurn[],
): Promise<EvidenceVerification> {
  const checks: EvidenceCheck[] = [];
  const parsed = parseChatEvidenceBundle(bundle);
  if (!parsed) {
    return {
      ok: false,
      checks: [{ name: "format", ok: false, detail: "not an aci-chat-evidence/1 bundle" }],
    };
  }

  const messages = history ?? parsed.conversation.messages;
  const expectedHash = await hashConversation(messages);
  const hashOk = expectedHash === parsed.conversation.hash;
  checks.push({
    name: "conversation_hash",
    ok: hashOk,
    ...(hashOk ? {} : {
      detail: history
        ? "provided chat history does not match the exported conversation hash"
        : "bundle conversation hash does not match its messages",
    }),
  });

  const withReceipts = parsed.exchanges.filter((exchange) => exchange.receipt);
  const evidencePresent = withReceipts.length > 0;
  checks.push({
    name: "evidence_present",
    ok: evidencePresent,
    ...(evidencePresent ? {} : { detail: "bundle contains no receipt documents" }),
  });

  let identity: EvidenceVerification["identity"];
  for (const [index, exchange] of parsed.exchanges.entries()) {
    const prefix = `exchange[${index}]`;
    const recorded = await verifyExchange(exchange, prefix);
    checks.push(...recorded.checks);
    if (!identity && recorded.identity) identity = recorded.identity;
  }

  const ok = checks.every((check) => check.ok);
  return { ok, ...(identity ? { identity } : {}), checks };
}

async function verifyExchange(
  exchange: EvidenceExchange,
  prefix: string,
): Promise<{ checks: EvidenceCheck[]; identity?: EvidenceVerification["identity"] }> {
  const checks: EvidenceCheck[] = [];
  if (!exchange.receipt) {
    checks.push({
      name: `${prefix}.receipt`,
      ok: false,
      detail: `receipt ${exchange.receiptId || "(missing id)"} is not in the bundle`,
    });
    return { checks };
  }

  const identity = exchange.identity;
  if (!identity?.keyset || !identity.workloadKeysetDigest) {
    checks.push({
      name: `${prefix}.identity`,
      ok: false,
      detail: "no attested keyset was recorded for this exchange",
    });
    return { checks };
  }

  const reportedIdentity = {
    origin: identity.origin,
    composeHash: identity.composeHash,
    workloadKeysetDigest: identity.workloadKeysetDigest,
  };

  const digests = {
    ...(exchange.requestBodyHash ? { request: exchange.requestBodyHash } : {}),
  };
  const transcript = await receiptTranscriptFromDigests(
    exchange.receipt,
    identity.keyset,
    identity.workloadKeysetDigest,
    digests,
    exchange.session ? { session: exchange.session, requiresVerified: false } : undefined,
  );
  const receiptOk = transcript.verdict.verified;
  checks.push({
    name: `${prefix}.receipt`,
    ok: receiptOk,
    ...(receiptOk ? {} : {
      detail: transcript.lines.filter((line) => line.status === "fail").map((line) => line.detail || line.title).join("; ")
        || transcript.verdict.line,
    }),
  });

  if (exchange.session) {
    const sessionChecks = await verifySession(exchange, prefix);
    checks.push(...sessionChecks);
  }

  return { checks, identity: reportedIdentity };
}

async function verifySession(exchange: EvidenceExchange, prefix: string): Promise<EvidenceCheck[]> {
  const checks: EvidenceCheck[] = [];
  const session = exchange.session;
  if (!session) return checks;

  const versionOk = checkSessionApiVersion(session as { api_version: string });
  checks.push({
    name: `${prefix}.session_api_version`,
    ok: versionOk,
    ...(versionOk ? {} : { detail: `session api_version is not aci/1` }),
  });

  const computedId = await computeSessionId(session);
  const cited = citedSessionId((exchange.receipt ?? {}) as Record<string, unknown>);
  const idOk = Boolean(cited) && cited === computedId;
  checks.push({
    name: `${prefix}.session_id`,
    ok: idOk,
    ...(idOk ? {} : { detail: `cited session ${cited ?? "(none)"} does not match document id ${computedId}` }),
  });

  const evidence = (session as { evidence?: { digest?: string; data?: string } }).evidence;
  if (evidence) {
    const evidenceOk = await checkSessionEvidence(evidence as { digest: string; data?: string });
    checks.push({
      name: `${prefix}.session_evidence`,
      ok: evidenceOk,
      ...(evidenceOk ? {} : { detail: "session evidence data does not hash to evidence.digest" }),
    });
  }
  return checks;
}

export function summarizeEvidenceVerification(result: EvidenceVerification): string[] {
  const lines = [result.ok ? "Chat evidence: verified" : "Chat evidence: not verified"];
  if (result.identity) {
    lines.push(`Origin: ${result.identity.origin}`);
    lines.push(`Compose hash: ${result.identity.composeHash || "(none)"}`);
    lines.push(`Keyset digest: ${result.identity.workloadKeysetDigest}`);
  }
  for (const check of result.checks) {
    if (check.ok) continue;
    lines.push(`  ${check.name}: ${check.detail ?? "failed"}`);
  }
  return lines;
}
