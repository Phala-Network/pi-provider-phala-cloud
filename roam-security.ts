export const PHALA_GATEWAY_BASE_URL = "https://inference.phala.com/v1";
export const PHALA_CLOUD_API_URL = "https://cloud-api.phala.com";
export const PHALA_ACI_API = "phala-aci-completions";
export const PHALA_PROVIDER_ID = "phala-aci";

export { PHALA_DEFAULT_COMPOSE_HASHES } from "./core/src/phala-stable.ts";

const UUID_PATTERN = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
const SCOPE_RE = new RegExp(`^${UUID_PATTERN}$`);
const AUTH_BASE_URL_RE = new RegExp(
  `^${PHALA_GATEWAY_BASE_URL.replace(/\./g, "\\.")}#phala-v1:(tls|e2ee):(${UUID_PATTERN})$`,
);

export interface PhalaAuthRoute {
  readonly baseUrl: string;
  readonly mode: "tls" | "e2ee";
  readonly e2eeEnabled: boolean;
  readonly scope: string;
}

/**
 * Per-request auth address carrying an explicit mode and per-instance random
 * generation id in its URL fragment. Never sent on the wire: the worker parses
 * it before building requests and always passes the canonical base URL on.
 */
export function phalaAuthBaseUrl(e2eeEnabled: boolean, scope: string): string {
  if (!SCOPE_RE.test(scope)) throw new Error("Invalid Phala route scope");
  return `${PHALA_GATEWAY_BASE_URL}#phala-v1:${e2eeEnabled ? "e2ee" : "tls"}:${scope}`;
}

/**
 * Strict decoder. Missing, plain, normalized or malformed baseUrl values fail
 * closed — neither mode can silently fall back to the other.
 */
export function parsePhalaAuthBaseUrl(value: unknown): PhalaAuthRoute {
  if (typeof value !== "string") throw invalidRouteAddress();
  const match = AUTH_BASE_URL_RE.exec(value);
  if (!match || !match[2]) throw invalidRouteAddress();
  const mode = match[1] === "e2ee" ? "e2ee" : "tls";
  return {
    baseUrl: PHALA_GATEWAY_BASE_URL,
    mode,
    e2eeEnabled: mode === "e2ee",
    scope: match[2],
  };
}

function invalidRouteAddress(): Error {
  return new Error("Phala request route authorization is missing or invalid. No inference request was sent.");
}
