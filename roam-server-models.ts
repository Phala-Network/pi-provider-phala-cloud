import { createHash } from "node:crypto";
import type { Api, JsonValue, Model } from "@earendil-works/pi-roam/v1";
import { modelDefinition } from "@earendil-works/pi-roam/v1/server/providers";
import type { AciCloudConfig } from "./core/src/config.ts";
import {
  type AciServerModel,
  mapAciServerModel,
} from "./core/src/models.ts";
import { PHALA_ACI_API, PHALA_GATEWAY_BASE_URL, PHALA_PROVIDER_ID } from "./roam-security.ts";

function mappingConfig(baseUrl: string, e2eeEnabled: boolean): AciCloudConfig {
  return {
    baseUrl,
    // Roam always lists TEE chat models only; non-TEE or non-chat entries are not offered.
    models: { isTeeOnly: true, thinkingFormat: "auto" },
    verify: { failOpenOnUnpinned: false },
    pinning: { enabled: true },
    e2ee: { enabled: e2eeEnabled },
  };
}

/** One catalog entry as a Phala custom-API chat definition; no plaintext or auth fields. */
export function mapPhalaChatModel(model: AciServerModel, e2eeEnabled = false): Model<Api> | undefined {
  const mapped = mapAciServerModel(model, mappingConfig(PHALA_GATEWAY_BASE_URL, e2eeEnabled));
  if (!mapped || (mapped.type ?? "chat") !== "chat") return undefined;
  return {
    ...mapped,
    api: PHALA_ACI_API,
    baseUrl: PHALA_GATEWAY_BASE_URL,
    provider: PHALA_PROVIDER_ID,
  } as unknown as Model<Api>;
}

export function mapPhalaChatModels(raw: readonly AciServerModel[], e2eeEnabled = false): Model<Api>[] {
  const seen = new Set<string>();
  const models: Model<Api>[] = [];
  for (const entry of raw) {
    const mapped = mapPhalaChatModel(entry, e2eeEnabled);
    if (!mapped || seen.has(mapped.id)) continue;
    seen.add(mapped.id);
    models.push(mapped);
  }
  return models;
}

export function definitionOf(model: Model<Api>): JsonValue {
  return modelDefinition(model);
}

/** Reads definitions persisted by `definitionOf`, rejecting malformed rows. */
export function modelsFromSnapshot(value: unknown): Model<Api>[] {
  if (!Array.isArray(value)) return [];
  const result: Model<Api>[] = [];
  const seen = new Set<string>();
  for (const item of value) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const row = item as Record<string, unknown>;
    if (
      typeof row.id !== "string" || !row.id || seen.has(row.id) ||
      typeof row.name !== "string" || typeof row.api !== "string" ||
      row.api !== PHALA_ACI_API || row.baseUrl !== PHALA_GATEWAY_BASE_URL ||
      typeof row.reasoning !== "boolean" || !Array.isArray(row.input)
    ) continue;
    seen.add(row.id);
    result.push(item as unknown as Model<Api>);
  }
  return result;
}

export function apiKeyHash(apiKey: string): string {
  return createHash("sha256").update(apiKey).digest("hex");
}
