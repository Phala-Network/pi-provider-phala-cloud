// On-demand ACI diagnostics. Inference admission and failover live in
// inference-router.ts; these helpers never authorize inference.

import type { VerifiedAciIdentity } from "@phala/aci-verifier/runtime";
import {
  DEFAULT_RECEIPT_FETCH_TIMEOUT_MS,
  DEFAULT_SESSION_FETCH_TIMEOUT_MS,
  MAX_AUDIT_RESPONSE_BYTES,
  buildReceiptUrl,
  buildSessionUrl,
} from "./constants.ts";
import type { VerifiedRouteInfo } from "./inference-router.ts";

export function formatVerifiedAttestation(identity: VerifiedRouteInfo | VerifiedAciIdentity): string[] {
  const { report, workloadKeysetDigest, keyset, verifiedAt, expiresAt } = identity;
  const ids = (entries: Array<{ key_id?: string; algo?: string }> | undefined) => {
    const values = entries
      ?.map((entry) => (entry.key_id ? (entry.algo ? `${entry.key_id} (${entry.algo})` : entry.key_id) : undefined))
      .filter((value): value is string => Boolean(value)) ?? [];
    return values.length > 0 ? values.join(", ") : "none";
  };
  const channel = "tlsPinned" in identity
    ? identity.tlsPinned
      ? identity.e2eeProtocol
        ? `TLS SPKI pin + E2EE ${identity.e2eeProtocol}`
        : "TLS SPKI pin"
      : `E2EE ${identity.e2eeProtocol ?? "v2.1"} (relay)`
    : "TLS SPKI pin";
  const supportedE2ee = report?.service_capabilities?.supported_e2ee_versions;
  return [
    "ACI attestation: verified",
    `Endpoint: ${identity.origin}`,
    `Channel: ${channel}`,
    `API version: ${String(report?.api_version ?? "aci/1")}`,
    `Compose hash: ${identity.composeHash ?? "(unmeasured)"}`,
    `Keyset digest: ${workloadKeysetDigest}`,
    `Keyset not_after: ${new Date(expiresAt).toISOString()}`,
    `Verified at: ${new Date(verifiedAt).toISOString()}`,
    `Encryption keys: ${ids(keyset.e2ee_public_keys)}`,
    ...(Array.isArray(supportedE2ee) && supportedE2ee.length > 0
      ? [`Supported E2EE versions: ${supportedE2ee.join(", ")}`]
      : []),
    `Receipt signing keys: ${ids(keyset.receipt_signing_keys)}`,
  ];
}

// ---------------------------------------------------------------------------
// On-request audit fetches (raw documents — no verification). These power the
// /aci-receipt and /aci-session commands. They are NOT wired into the chat
// path: prevention is pinning, and receipts/sessions are only shown when the
// user asks.
// ---------------------------------------------------------------------------

async function readBoundedJson(response: Response, maxBytes: number): Promise<unknown | null> {
  const advertisedLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(advertisedLength) && advertisedLength > maxBytes) {
    void response.body?.cancel().catch(() => {});
    return null;
  }
  if (!response.body) return null;
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(combined));
}

export interface ArtifactFetchResult {
  ok: boolean;
  status?: number;
  data?: Record<string, unknown>;
  error?: string;
  retryable: boolean;
}

async function fetchJsonDetailed(
  url: string,
  apiKey: string | undefined,
  timeoutMs: number,
  options: { requireAuth?: boolean; signal?: AbortSignal; maxBytes?: number; fetchImpl?: typeof fetch } = {},
): Promise<ArtifactFetchResult> {
  const requireAuth = options.requireAuth ?? true;
  if (requireAuth && !apiKey) {
    return { ok: false, error: "missing API key", retryable: false };
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  timeout.unref?.();
  const signal = options.signal
    ? AbortSignal.any([controller.signal, options.signal])
    : controller.signal;
  const headers: Record<string, string> = { Accept: "application/json" };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
  const doFetch = options.fetchImpl ?? fetch;
  try {
    const response = await doFetch(url, {
      signal,
      redirect: "error",
      headers,
    });
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      const retryable = response.status === 404 || response.status === 429 || response.status >= 500;
      return {
        ok: false,
        status: response.status,
        error: `HTTP ${response.status}`,
        retryable,
      };
    }
    const parsed = await readBoundedJson(response, options.maxBytes ?? MAX_AUDIT_RESPONSE_BYTES);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, status: response.status, error: "invalid JSON response", retryable: false };
    }
    return { ok: true, status: response.status, data: parsed as Record<string, unknown>, retryable: false };
  } catch (error) {
    if (options.signal?.aborted) {
      return { ok: false, error: "aborted", retryable: false };
    }
    return {
      ok: false,
      error: error instanceof Error ? error.message : String(error),
      retryable: true,
    };
  } finally {
    clearTimeout(timeout);
  }
}

/** Fetch a receipt document with HTTP status / retryability metadata. */
export async function fetchReceiptDetailed(
  apiKey: string,
  receiptId: string,
  options: { baseUrl?: string; signal?: AbortSignal; fetchImpl?: typeof fetch } = {},
): Promise<ArtifactFetchResult> {
  return fetchJsonDetailed(
    buildReceiptUrl(receiptId, options.baseUrl),
    apiKey,
    DEFAULT_RECEIPT_FETCH_TIMEOUT_MS,
    { requireAuth: true, signal: options.signal, fetchImpl: options.fetchImpl },
  );
}

/** Fetch an attested session document with HTTP status / retryability metadata.
 *  Sessions are public transparency artifacts (§4), so `apiKey` is optional. */
export async function fetchSessionDetailed(
  sessionId: string,
  options: { apiKey?: string; baseUrl?: string; signal?: AbortSignal; fetchImpl?: typeof fetch } = {},
): Promise<ArtifactFetchResult> {
  return fetchJsonDetailed(
    buildSessionUrl(sessionId, options.baseUrl),
    options.apiKey,
    DEFAULT_SESSION_FETCH_TIMEOUT_MS,
    { requireAuth: false, signal: options.signal, fetchImpl: options.fetchImpl },
  );
}

/** Fetch a receipt document by id (raw; no signature verification). */
export async function fetchReceipt(
  apiKey: string,
  receiptId: string,
  options: { baseUrl?: string; signal?: AbortSignal } = {},
): Promise<Record<string, unknown> | null> {
  const result = await fetchReceiptDetailed(apiKey, receiptId, options);
  return result.ok && result.data ? result.data : null;
}

/** Fetch an attested session document by id (raw). */
export async function fetchSession(
  apiKey: string,
  sessionId: string,
  options: { baseUrl?: string; signal?: AbortSignal } = {},
): Promise<Record<string, unknown> | null> {
  const result = await fetchSessionDetailed(sessionId, {
    apiKey: apiKey || undefined,
    baseUrl: options.baseUrl,
    signal: options.signal,
  });
  return result.ok && result.data ? result.data : null;
}

/** Compact summary of a raw receipt's key fields for the on-request audit
 *  display. Always present: receipt_id, key_id, api_version, served_at, model,
 *  and a one-line rendering of each interesting event_log entry. */
export function summarizeReceipt(receipt: Record<string, unknown>): string[] {
  const lines: string[] = [];
  const push = (label: string, value: unknown): void => {
    lines.push(`${label}: ${value === undefined || value === null ? "(none)" : String(value)}`);
  };
  push("Receipt", receipt.receipt_id);
  push("API version", receipt.api_version);
  push("Signing key", receipt.key_id);
  push("Model", receipt.model);
  push("Endpoint", receipt.endpoint);
  push(
    "Served at",
    receipt.served_at
      ? new Date(Number(receipt.served_at) * 1000).toISOString()
      : receipt.served_at,
  );
  push("Keyset digest", receipt.workload_keyset_digest);
  const events = Array.isArray(receipt.event_log) ? (receipt.event_log as unknown[]) : [];
  lines.push(`events: ${events.length}`);
  const interesting = [
    "upstream.verified",
    "route.selected",
    "upstream.tinfoil_enclave",
    "request.received",
    "request.forwarded",
    "response.received",
    "response.returned",
  ];
  for (const ev of events) {
    const e = ev as Record<string, unknown>;
    const type = String(e.type ?? "?");
    if (!interesting.includes(type)) continue;
    const summary = summarizeEvent(e, type);
    if (summary) lines.push(`  ${type} ${summary}`);
  }
  return lines;
}

function summarizeEvent(e: Record<string, unknown>, type: string): string {
  if (type === "upstream.verified") {
    const bits: string[] = [];
    if (e.result !== undefined) bits.push(`result=${String(e.result)}`);
    if (e.required !== undefined) bits.push(`required=${String(e.required)}`);
    if (e.provider !== undefined) bits.push(`provider=${String(e.provider)}`);
    if (e.model_id !== undefined) bits.push(`model=${String(e.model_id)}`);
    if (e.session_id !== undefined) bits.push(`session=${String(e.session_id)}`);
    if (e.reason !== undefined) bits.push(`reason=${String(e.reason)}`);
    return bits.length ? bits.join(" ") : "";
  }
  if (type === "route.selected" && e.target_route_id !== undefined) {
    return `route=${String(e.target_route_id)}`;
  }
  if (type === "upstream.tinfoil_enclave" && e.enclave !== undefined) {
    return `enclave=${String(e.enclave)}`;
  }
  if (e.body_hash !== undefined) return `body_hash=${String(e.body_hash)}`;
  return "";
}

/** Compact summary of a raw attested session's key fields. */
export function summarizeSession(session: Record<string, unknown>): string[] {
  return [
    `Session: ${String(session.session_id ?? session.id ?? "?")}`,
    `API version: ${String(session.api_version ?? "?")}`,
    `Upstream: ${String(session.upstream_name ?? "?")}`,
    `Endpoint: ${String(session.endpoint ?? "(none)")}`,
    `Verifier: ${String(session.verifier_id ?? "?")}`,
    `Established: ${session.established_at ? new Date(Number(session.established_at) * 1000).toISOString() : "?"}`,
    `Expires: ${session.expires_at ? new Date(Number(session.expires_at) * 1000).toISOString() : "?"}`,
  ];
}

export { AciConnectionError } from "@phala/aci-verifier/runtime";
