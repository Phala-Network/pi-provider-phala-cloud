import type { JsonValue } from "@earendil-works/pi-roam/v1";
import { flowOf } from "@earendil-works/pi-roam/v1/auth";
import type { CredentialFlow } from "@earendil-works/pi-roam/v1/server/auth";
import { messages, PhalaAciModels } from "./contract.ts";
import { runPhalaDeviceFlow, type PhalaDeviceFlowOptions } from "./login-device.ts";
import { PHALA_CLOUD_API_URL } from "./roam-security.ts";

export type StoredPhalaCredential =
  | {
      readonly type: "oauth";
      readonly access: string;
      readonly refresh: "";
      readonly expires: number;
      readonly username?: string;
      readonly workspace?: string;
    }
  | { readonly type: "api_key"; readonly key: string };

export interface PhalaSecretKey {
  apiKey: string;
  method: "oauth" | "api_key";
  username?: string;
  workspace?: string;
}

/** Rejects whitespace and control characters before a key reaches an HTTP header. */
export function checkedApiKey(value: unknown): string {
  if (typeof value !== "string" || value.length < 4 || value.length > 4096 || value.trim() !== value) {
    throw new Error("Invalid Phala API key");
  }
  // Printable ASCII non-space characters only; Authorization headers cannot carry others.
  if (!/^[\x21-\x7e]+$/.test(value)) throw new Error("Invalid Phala API key");
  return value;
}

/** Canonical JSON stored in Secrets, plus the non-secret selection metadata. */
export function normalizePhalaCredential(value: unknown): {
  credential: StoredPhalaCredential;
  json: JsonValue;
  secret: PhalaSecretKey;
} {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid Phala sign-in credential");
  }
  const row = value as Record<string, unknown>;
  if (row.type === "oauth") {
    const apiKey = checkedApiKey(row.access);
    const username = typeof row.username === "string" && row.username ? row.username.slice(0, 200) : undefined;
    const workspace = typeof row.workspace === "string" && row.workspace
      ? row.workspace.slice(0, 200)
      : typeof row.workspace_name === "string" && row.workspace_name
        ? row.workspace_name.slice(0, 200)
        : undefined;
    const expires = typeof row.expires === "number" && Number.isFinite(row.expires) ? row.expires : undefined;
    const credential: StoredPhalaCredential = {
      type: "oauth",
      access: apiKey,
      refresh: "",
      expires: expires ?? Date.now() + 100 * 365 * 24 * 60 * 60 * 1000,
      ...(username ? { username } : {}),
      ...(workspace ? { workspace } : {}),
    };
    return {
      credential,
      json: credential as unknown as JsonValue,
      secret: { apiKey, method: "oauth", ...(username ? { username } : {}), ...(workspace ? { workspace } : {}) },
    };
  }
  if (row.type === "api_key") {
    const apiKey = checkedApiKey(row.key);
    const credential: StoredPhalaCredential = { type: "api_key", key: apiKey };
    return { credential, json: credential as unknown as JsonValue, secret: { apiKey, method: "api_key" } };
  }
  throw new Error("Invalid Phala sign-in credential");
}

export function secretKeyFromBytes(bytes: Uint8Array): PhalaSecretKey {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new Error("Invalid stored Phala credential");
  }
  return normalizePhalaCredential(parsed).secret;
}

export function createPhalaCredentialFlow(options: {
  cloudApiBaseUrl?: string;
  fetch?: typeof fetch;
  sleep?: PhalaDeviceFlowOptions["sleep"];
} = {}): CredentialFlow {
  const cloudApiBaseUrl = options.cloudApiBaseUrl ?? PHALA_CLOUD_API_URL;
  return {
    flow: flowOf(PhalaAciModels),
    failures: "own",
    methods: [
      { method: "oauth", label: messages.message("methodDevice") },
      { method: "api_key", label: messages.message("methodApiKey") },
    ],
    run: async (interaction, { method }) => {
      interaction.signal.throwIfAborted();
      if (method === "oauth") {
        const result = await runPhalaDeviceFlow({
          cloudApiBaseUrl,
          signal: interaction.signal,
          ...(options.fetch ? { fetch: options.fetch } : {}),
          ...(options.sleep ? { sleep: options.sleep } : {}),
          onDeviceCode: (info) => {
            interaction.notify({
              type: "device_code",
              userCode: info.userCode,
              verificationUri: info.verificationUri,
              ...(info.verificationUriComplete
                ? { verificationUriComplete: info.verificationUriComplete }
                : {}),
              intervalSeconds: info.intervalSeconds,
              expiresInSeconds: info.expiresInSeconds,
            });
          },
        });
        return normalizePhalaCredential({ type: "oauth", ...result }).json;
      }
      if (method === "api_key") {
        const entered = await interaction.prompt({
          type: "secret",
          message: "Paste your Phala Cloud inference API key",
          placeholder: "sk-...",
        });
        let key: string;
        try {
          key = checkedApiKey(entered.trim());
        } catch {
          throw new Error("That Phala inference API key is not valid. Paste the sk- key and try again.");
        }
        return normalizePhalaCredential({ type: "api_key", key }).json;
      }
      throw new Error("Phala Cloud does not offer that sign-in method.");
    },
  };
}
