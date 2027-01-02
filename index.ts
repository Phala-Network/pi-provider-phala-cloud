/**
 * pi-provider-phala-cloud — Phala Cloud branded distribution of the
 * vendor-neutral private-ai-gateway (ACI) Pi provider.
 *
 * This package is a thin skin: it imports the core `@phala/pi-provider-aci` and
 * registers it with the Phala Cloud identity (provider id, endpoint, env vars,
 * fallback catalog, OAuth login). All protocol logic — attestation, TLS SPKI
 * pinning, model discovery — lives in the core.
 *
 * Usage:
 *   pi install git:…  (see README)
 *   # /login phala (or set PHALA_LLM_API_KEY), then /model phala/<model-id>
 */
import type { OAuthCredentials, OAuthLoginCallbacks } from "@earendil-works/pi-ai";
import { PHALA_DEFAULT_COMPOSE_HASHES } from "./core/src/phala-stable.ts";
import { createProvider } from "./core/index.ts";
import { runPhalaDeviceFlow } from "./login-device.ts";

// Phala Cloud (teahouse) API base for account-level endpoints: the OAuth
// device authorization flow and the LLM-key self lookup live here, not on
// the inference gateway.
const DEFAULT_CLOUD_API_URL = "https://cloud-api.phala.com";

export function getCloudApiBase(): string {
  const value = process.env.PHALA_CLOUD_API_BASE_URL || DEFAULT_CLOUD_API_URL;
  return value.trim().replace(/\/+$/, "") || DEFAULT_CLOUD_API_URL;
}

export async function loginPhalaDeviceFlow(callbacks: OAuthLoginCallbacks): Promise<OAuthCredentials> {
  const credentials = await runPhalaDeviceFlow({
    cloudApiBaseUrl: getCloudApiBase(),
    signal: callbacks.signal,
    onDeviceCode: (info) => callbacks.onDeviceCode({
      userCode: info.userCode,
      verificationUri: info.verificationUriComplete ?? info.verificationUri,
      intervalSeconds: info.intervalSeconds,
      expiresInSeconds: info.expiresInSeconds,
    }),
    onProgress: (message) => callbacks.onProgress?.(message),
    detailedHttpErrors: true,
  });
  return { ...credentials };
}

export default createProvider({
  providerId: "phala",
  label: "Phala Cloud",
  defaultBaseUrl: "https://inference.phala.com/v1",
  apiKeyEnv: "PHALA_LLM_API_KEY",
  envPrefix: "PHALA",
  footerKey: "phala",
  logPrefix: "[phala]",
  baseUrlAliases: ["PHALA_CLOUD_API_PREFIX", "PHALA_BASE_URL", "PHALA_CLOUD_BASE_URL"],
  // Usage/balance display in /phala-settings. The console management API
  // does NOT accept the inference (sk-*) key; users create a workspace API
  // token at cloud.phala.com → Settings → API Keys and expose it via
  // PHALA_CLOUD_API_KEY (env) or `billing.apiKey` in the config file.
  billing: {
    apiKeyEnv: "PHALA_CLOUD_API_KEY",
    consoleUrl: "https://cloud.phala.com",
    // Bearer-authenticated; embeds workspace credits, so OAuth login alone
    // can show the balance without a console API token.
    selfUrl: "https://cloud-api.phala.com/api/v1/private_ai/self",
    // Bearer-authenticated daily usage (same ClickHouse source and response
    // shape as the console /redpill/usage/daily endpoint).
    usageDailyUrl: "https://cloud-api.phala.com/api/v1/private_ai/usage/daily",
    planHints: {
      switchToPlan: "To use a plan: subscribe, then run /login phala and choose Subscription",
      quotaExhausted:
        'To continue before the reset, turn on "Use balance beyond the plan" for this key in the ' +
        "Phala Cloud console (Private AI > API Keys).",
    },
  },
  defaultAcceptedComposeHashes: [...PHALA_DEFAULT_COMPOSE_HASHES],
  fallbackModels: [
    {
      id: "qwen/qwen3.5-27b",
      name: "Phala Qwen3.5 27B",
      reasoning: true,
      input: ["text"],
      cost: { input: 0.3, output: 2.4, cacheRead: 0.03, cacheWrite: 0 },
      contextWindow: 262144,
      maxTokens: 65536,
    },
  ],
  oauth: {
    name: "Phala Cloud",
    login: loginPhalaDeviceFlow,
    // Redpill LLM keys do not expire and have no rotation endpoint; a dead
    // key surfaces as a 401 and the user re-runs /login to mint a new one.
    refreshToken: () => {
      throw new Error("Phala LLM keys cannot be refreshed; run /login phala again");
    },
    getApiKey: (credentials) => credentials.access,
  },
});

export { createProvider } from "./core/index.ts";
export { PROVIDER_VERSION } from "./core/index.ts";