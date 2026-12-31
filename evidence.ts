/**
 * Standalone programmatic ZDR evidence SDK entrypoint.
 * Zero dependency on `@earendil-works/pi-coding-agent` or `@earendil-works/pi-tui`.
 *
 * Usage:
 *   import {
 *     createEvidenceCollector,
 *     exportChatEvidence,
 *     verifyChatEvidence,
 *   } from "pi-provider-phala-cloud/evidence";
 */
export {
  DEFAULT_RETENTION_MS,
  EVIDENCE_ENTRY_TYPE,
  EVIDENCE_FORMAT,
  buildEvidenceBundle,
  citedSessionId,
  extractModelNodeEvidence,
  hashConversation,
  hashRequestBody,
  isEvidenceRecord,
  materializeExchanges,
  mergeEvidenceRecords,
  parseChatEvidenceBundle,
  recordsFromSessionEntries,
  summarizeEvidenceVerification,
  teeResponseStream,
  turnsFromSessionEntries,
  verifyChatEvidence,
  type AttestationRecord,
  type ChatEvidenceBundle,
  type ChatTurn,
  type CollateralSnapshot,
  type EvidenceCheck,
  type EvidenceCheckStatus,
  type EvidenceExchange,
  type EvidenceRecord,
  type EvidenceVerdictStatus,
  type EvidenceVerification,
  type ExchangeDeliveryStatus,
  type SessionArtifact,
  type StreamTeeResult,
  type VerifyEvidenceOptions,
} from "./core/src/chat-evidence.ts";
export {
  EvidenceStore,
  createEvidenceCollector,
  exportChatEvidence,
  getDefaultEvidenceDir,
  type CaptureAttestationInput,
  type CaptureExchangeInput,
  type EvidenceStoreOptions,
  type ExportBundleOptions,
  type ExportChatEvidenceOptions,
} from "./core/src/evidence-store.ts";
export {
  PhalaInferenceRouter,
  PhalaRequestBlocked,
  type InferenceEndpoint,
  type InferenceRoutingConfig,
  type VerifiedRouteInfo,
} from "./core/src/inference-router.ts";
