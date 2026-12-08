// Version-agnostic E2EE protocol selection and verification.
//
// All E2EE wire details stay behind E2eeProtocolSpec so adding a future
// protocol version (such as E2EE v3 HPKE/OHTTP) only requires prepending an
// entry to SUPPORTED_E2EE_PROTOCOLS without changing router or config code.

import {
  computeVerdict,
  createE2eeFetch,
  E2EE_V2_1_X25519,
  E2eeError,
  verifyService,
  type ChannelBinding,
  type ReportTranscript,
  type TranscriptLine,
  type WorkloadKeyset,
} from "@phala/aci-verifier";
import type { VerifiedAciIdentity } from "@phala/aci-verifier/runtime";

export type E2eeRoute = "/chat/completions" | "/systemone";

export interface E2eeProtocolSpec {
  readonly id: string;
  readonly algo: string;
  readonly channel: ChannelBinding;
  supportsRoute(route: E2eeRoute): boolean;
  wrapFetch(transcript: ReportTranscript, transport: typeof fetch): typeof fetch;
}

const V2_1_X25519_PROTOCOL: E2eeProtocolSpec = {
  id: "v2.1",
  algo: E2EE_V2_1_X25519,
  channel: { e2ee: E2EE_V2_1_X25519 },
  supportsRoute(route: E2eeRoute): boolean {
    return route === "/chat/completions";
  },
  wrapFetch(transcript: ReportTranscript, transport: typeof fetch): typeof fetch {
    return createE2eeFetch({ transcript, fetch: transport });
  },
};

/** Ordered highest-priority first so newer protocol versions are chosen automatically. */
export const SUPPORTED_E2EE_PROTOCOLS: readonly E2eeProtocolSpec[] = [V2_1_X25519_PROTOCOL];

export function selectE2eeProtocol(keyset: WorkloadKeyset): E2eeProtocolSpec | undefined {
  const keys = Array.isArray(keyset.e2ee_public_keys) ? keyset.e2ee_public_keys : [];
  for (const protocol of SUPPORTED_E2EE_PROTOCOLS) {
    if (keys.some((entry) => entry?.algo === protocol.algo)) return protocol;
  }
  return undefined;
}

function normalizeHashes(hashes: readonly string[]): string[] {
  return [...new Set(hashes.map((hash) => hash.trim().toLowerCase()).filter(Boolean))];
}

/** Derive an E2EE-bound transcript from an already-verified TLS-pinned identity
 *  without repeating the remote attestation fetch or PCCS verification. */
export function deriveE2eeChannel(
  identity: VerifiedAciIdentity,
  acceptedComposeHashes: readonly string[],
): { protocol: E2eeProtocolSpec; transcript: ReportTranscript } {
  const allowed = normalizeHashes(acceptedComposeHashes);
  if (allowed.length === 0) {
    throw new E2eeError("E2EE requires at least one accepted compose hash.");
  }
  const requiredIds = ["id-1", "id-2", "id-3", "id-4"];
  const missing = requiredIds.filter(
    (id) => !identity.transcript.lines.some((line) => line.id === id && line.status === "pass"),
  );
  if (!identity.transcript.verdict.verified || missing.length > 0) {
    throw new E2eeError(`Attestation transcript is not verified for E2EE (${missing.join(", ") || identity.transcript.verdict.line}).`);
  }
  if (!identity.composeHash || !allowed.includes(identity.composeHash.toLowerCase())) {
    throw new E2eeError("Measured compose hash is not in acceptedComposeHashes.");
  }
  const protocol = selectE2eeProtocol(identity.keyset);
  if (!protocol) {
    throw new E2eeError("Attested workload keyset does not publish a supported E2EE key.");
  }
  const key = identity.keyset.e2ee_public_keys.find((entry) => entry?.algo === protocol.algo);
  if (!key) {
    throw new E2eeError(`Attested workload keyset lists no ${protocol.algo} key.`);
  }

  let replaced = false;
  const e2eeLine = (existing?: TranscriptLine): TranscriptLine => ({
    id: "id-6",
    section: existing?.section ?? "9.1(6)",
    title: existing?.title ?? "the channel actually used is bound to the attested keyset",
    status: "pass",
    detail: `E2EE key ${key.key_id} (${protocol.algo}) is in the attested keyset`,
  });
  const lines = identity.transcript.lines.map((line) => {
    if (line.id !== "id-6") return line;
    replaced = true;
    return e2eeLine(line);
  });
  if (!replaced) lines.push(e2eeLine());

  const transcript: ReportTranscript = {
    ...identity.transcript,
    lines,
    verdict: computeVerdict(lines),
    channel: protocol.channel,
  };
  if (!transcript.verdict.verified) {
    throw new E2eeError(`E2EE transcript did not verify: ${transcript.verdict.line}`);
  }
  return { protocol, transcript };
}

export interface VerifyE2eeServiceOptions {
  baseUrl: string;
  acceptedComposeHashes: readonly string[];
  fetchImpl: typeof fetch;
  timeoutMs: number;
  pccsUrl?: string;
}

export interface VerifiedE2eeService {
  protocol: E2eeProtocolSpec;
  transcript: ReportTranscript;
  origin: string;
  keyset: WorkloadKeyset;
  workloadKeysetDigest: string;
  composeHash: string;
  verifiedAt: number;
  expiresAt: number;
}

/** Verify a gateway directly for E2EE-only (relayed/CDN) operation where TLS
 *  SPKI pinning cannot observe the TEE certificate. */
export async function verifyE2eeService(options: VerifyE2eeServiceOptions): Promise<VerifiedE2eeService> {
  const allowed = normalizeHashes(options.acceptedComposeHashes);
  if (allowed.length === 0) {
    throw new E2eeError("E2EE requires at least one accepted compose hash.");
  }
  const parsed = new URL(options.baseUrl);
  const rootPath = parsed.pathname.replace(/\/v\d+\/?$/, "").replace(/\/+$/, "");
  const gatewayRoot = `${parsed.origin}${rootPath}`;
  const primaryProtocol = SUPPORTED_E2EE_PROTOCOLS[0];

  const transcript = await verifyService(gatewayRoot, {
    acceptedComposeHashes: allowed,
    channel: primaryProtocol.channel,
    fetchImpl: options.fetchImpl,
    timeoutMs: options.timeoutMs,
    ...(options.pccsUrl ? { pccsUrl: options.pccsUrl } : {}),
  });

  const requiredIds = ["id-1", "id-2", "id-3", "id-4", "id-6"];
  const failed = requiredIds
    .map((id) => ({ id, line: transcript.lines.find((entry) => entry.id === id) }))
    .filter(({ line }) => line?.status !== "pass");
  if (!transcript.verdict.verified || failed.length > 0) {
    const detail = failed
      .map(({ id, line }) => `${id}: ${line?.detail ?? "check did not run"}`)
      .join("; ");
    throw new E2eeError(`E2EE attestation verification failed: ${detail || transcript.verdict.line}`);
  }

  const keyset = transcript.verification.keyset;
  const workloadKeysetDigest = transcript.verification.workloadKeysetDigest;
  const composeHash = transcript.composeHash;
  if (!keyset || !workloadKeysetDigest || !composeHash || !Number.isFinite(keyset.not_after)) {
    throw new E2eeError("E2EE attestation did not establish a valid workload identity.");
  }
  const expiresAt = keyset.not_after * 1000;
  const verifiedAt = Date.now();
  if (expiresAt <= verifiedAt) {
    throw new E2eeError("Attested workload keyset has expired.");
  }
  const selected = selectE2eeProtocol(keyset);
  if (!selected || selected.id !== primaryProtocol.id) {
    throw new E2eeError(`Attested workload keyset lists no ${primaryProtocol.algo} key.`);
  }

  return {
    protocol: selected,
    transcript,
    origin: parsed.origin,
    keyset,
    workloadKeysetDigest,
    composeHash,
    verifiedAt,
    expiresAt,
  };
}

export { E2eeError };
