/**
 * RFC 8628 device authorization for Phala Cloud's Redpill LLM key.
 *
 * Pure and host-neutral: the CLI extension adapts its OAuth callbacks and the
 * Pi Roam server flow adapts `CredentialInteraction`. Neither this module nor a
 * caller of it reads CLI credential files or ambient environment variables on
 * behalf of Roam.
 */

export interface PhalaDeviceCodeInfo {
  userCode: string;
  verificationUri: string;
  verificationUriComplete?: string;
  intervalSeconds: number;
  expiresInSeconds: number;
}

export interface PhalaDeviceFlowOptions {
  cloudApiBaseUrl: string;
  signal?: AbortSignal;
  fetch?: typeof fetch;
  onDeviceCode: (info: PhalaDeviceCodeInfo) => void;
  onProgress?: (message: string) => void;
  /** CLI keeps its historical server-body error detail; Roam leaves it false. */
  detailedHttpErrors?: boolean;
  /** Test seam for polling backoff; production uses an abort-aware timer. */
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  now?: () => number;
}

export interface PhalaDeviceCredentials {
  access: string;
  refresh: "";
  expires: number;
  redpill_key_id?: number;
  username?: string;
  workspace_slug?: string;
  workspace_name?: string;
}

interface DeviceCodeResponse {
  device_code?: unknown;
  user_code?: unknown;
  verification_uri?: unknown;
  verification_uri_complete?: unknown;
  expires_in?: unknown;
  interval?: unknown;
}

interface DeviceTokenResponse {
  access_token?: unknown;
  expires_in?: unknown;
  redpill_key_id?: unknown;
}

interface PrivateAiSelfResponse {
  user?: { username?: unknown };
  workspace?: { name?: unknown; slug?: unknown };
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("Login cancelled"));
      return;
    }
    const timer = setTimeout(done, Math.max(0, ms));
    timer.unref?.();
    function onAbort() {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      reject(new Error("Login cancelled"));
    }
    function done() {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function safeHttpUrl(value: string, baseUrl?: string): string | undefined {
  try {
    const url = new URL(value, baseUrl);
    if (url.username || url.password || url.hash) return undefined;
    const loopback = url.protocol === "http:" &&
      (url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "[::1]");
    return url.protocol === "https:" || loopback ? url.toString() : undefined;
  } catch {
    return undefined;
  }
}

async function httpFailure(prefix: string, response: Response, detailed: boolean): Promise<Error> {
  if (!detailed) return new Error(`${prefix} (HTTP ${response.status})`);
  const text = await response.text().catch(() => "");
  // Bound diagnostic text and strip control characters; keys are never in a failed code response.
  const clean = text.replace(/[\p{Cc}\p{Cf}]/gu, " ").slice(0, 1000).trim();
  return new Error(`${prefix}: ${clean || `HTTP ${response.status}`}`);
}

export async function runPhalaDeviceFlow(options: PhalaDeviceFlowOptions): Promise<PhalaDeviceCredentials> {
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const now = options.now ?? Date.now;
  const sleep = options.sleep ?? defaultSleep;
  const cloudApi = options.cloudApiBaseUrl.replace(/\/+$/, "");
  const signal = options.signal;

  const codeRes = await fetchImpl(`${cloudApi}/api/v1/auth/device/code`, {
    method: "POST",
    redirect: "error",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ client_id: "pi", scope: "redpill:api-key" }),
    signal,
  });
  if (!codeRes.ok) throw await httpFailure("Device authorization request failed", codeRes, options.detailedHttpErrors === true);
  const code = (await codeRes.json()) as DeviceCodeResponse;
  if (
    typeof code.device_code !== "string" || !code.device_code ||
    typeof code.user_code !== "string" || !code.user_code ||
    typeof code.verification_uri !== "string"
  ) {
    throw new Error("Device authorization returned an invalid code response");
  }
  const baseVerification = safeHttpUrl(code.verification_uri, `${cloudApi}/`);
  const completeVerification = typeof code.verification_uri_complete === "string"
    ? safeHttpUrl(code.verification_uri_complete, `${cloudApi}/`)
    : undefined;
  if (!baseVerification) throw new Error("Device authorization returned an unsafe verification address");

  const expiresSeconds = typeof code.expires_in === "number" && Number.isFinite(code.expires_in) && code.expires_in > 0
    ? code.expires_in
    : 600;
  const intervalSeconds = typeof code.interval === "number" && Number.isFinite(code.interval) && code.interval > 0
    ? code.interval
    : 5;
  options.onDeviceCode({
    userCode: code.user_code,
    verificationUri: baseVerification,
    ...(completeVerification ? { verificationUriComplete: completeVerification } : {}),
    intervalSeconds,
    expiresInSeconds: expiresSeconds,
  });

  const deadline = now() + expiresSeconds * 1000;
  let token: DeviceTokenResponse | undefined;
  let intervalMs = Math.max(intervalSeconds, 1) * 1000;
  while (now() < deadline) {
    if (signal?.aborted) throw new Error("Login cancelled");
    options.onProgress?.("Waiting for authorization...");
    const tokenRes = await fetchImpl(`${cloudApi}/api/v1/auth/device/token`, {
      method: "POST",
      redirect: "error",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        device_code: code.device_code,
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      }),
      signal,
    });
    if (tokenRes.ok) {
      token = (await tokenRes.json()) as DeviceTokenResponse;
      if (typeof token.access_token !== "string" || !token.access_token) {
        throw new Error("Device authorization did not return an API key");
      }
      break;
    }
    const body = (await tokenRes.json().catch(() => undefined)) as
      | { detail?: { error?: unknown; error_description?: unknown } | string }
      | undefined;
    const detail = body?.detail;
    const errorCode = typeof detail === "object" && detail !== null ? detail.error : undefined;
    if (errorCode === "authorization_pending") {
      await sleep(Math.min(intervalMs, Math.max(0, deadline - now())), signal);
      continue;
    }
    if (errorCode === "slow_down") {
      intervalMs = Math.min(Math.max(intervalMs * 2, 5000), 30000);
      await sleep(Math.min(intervalMs, Math.max(0, deadline - now())), signal);
      continue;
    }
    const description =
      (typeof detail === "object" && detail !== null && typeof detail.error_description === "string"
        ? detail.error_description
        : undefined) ??
      (typeof detail === "string" ? detail : undefined);
    if (options.detailedHttpErrors) {
      const clean = description?.replace(/[\p{Cc}\p{Cf}]/gu, " ").slice(0, 500).trim();
      throw new Error(`Device authorization failed: ${clean || `HTTP ${tokenRes.status}`}`);
    }
    if (description) throw new Error("Device authorization failed. Start sign-in again.");
    throw new Error(`Device authorization failed (HTTP ${tokenRes.status}).`);
  }
  if (!token || typeof token.access_token !== "string") throw new Error("Device authorization expired");

  const credentials: PhalaDeviceCredentials = {
    access: token.access_token,
    refresh: "",
    expires: now() + 100 * 365 * 24 * 60 * 60 * 1000,
  };
  if (typeof token.redpill_key_id === "number") credentials.redpill_key_id = token.redpill_key_id;

  // Display-only metadata; never makes login fail and never includes the key in errors.
  try {
    const selfSignal = signal
      ? AbortSignal.any([signal, AbortSignal.timeout(8000)])
      : AbortSignal.timeout(8000);
    const selfRes = await fetchImpl(`${cloudApi}/api/v1/private_ai/self`, {
      headers: { Authorization: `Bearer ${token.access_token}`, Accept: "application/json" },
      redirect: "error",
      signal: selfSignal,
    });
    if (selfRes.ok) {
      const self = (await selfRes.json()) as PrivateAiSelfResponse;
      if (typeof self.user?.username === "string" && self.user.username) credentials.username = self.user.username;
      if (typeof self.workspace?.slug === "string" && self.workspace.slug) {
        credentials.workspace_slug = self.workspace.slug;
      }
      if (typeof self.workspace?.name === "string" && self.workspace.name) {
        credentials.workspace_name = self.workspace.name;
      }
    } else {
      void selfRes.body?.cancel().catch(() => {});
    }
  } catch {
    // Metadata is optional.
  }
  return credentials;
}
