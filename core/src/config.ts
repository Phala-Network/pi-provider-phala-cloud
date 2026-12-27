// Layered configuration for the ACI provider.
//
// Layers, lowest to highest precedence:
//   default  -> home (~/.pi/providers/<id>/config.json)
//            -> project (cwd/.pi/providers/<id>/config.json, gated by
//              project trust)
//            -> env (<PREFIX>_* variables, or brand aliases)
//            -> runtime (programmatic override via createAciProvider(patch))
//
// Each config value records which layer it came from (sources) so the settings
// UI can show provenance. Validation runs after merge so a malformed layer
// never produces a partially-applied config.

import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { DEFAULT_BASE_URL, LOG_PREFIX, PROVIDER_ID, getBaseUrl } from "./constants.ts";
import { profile } from "./profile.ts";
import type { ModelCompatOverride } from "./models.ts";

const THINKING_LEVELS = ["off", "minimal", "low", "medium", "high", "xhigh", "max"] as const;

export type AciConfigSource = "runtime" | "env" | "project" | "home" | "default";

export type ThinkingFormat = "auto" | "openrouter" | "openai" | "qwen" | "off";

export interface AciModelsConfig {
  /** Only register models whose /v1/models entry has is_tee === true. */
  isTeeOnly: boolean;
  /** How to map pi thinking levels onto provider request parameters. */
  thinkingFormat: ThinkingFormat;
  /** Optional model-id allowlist. When set, only these ids are registered. */
  allowlist?: string[];
  /**
   * Per-model compatibility patches over the builtin override table (known
   * upstream quirks). Keyed by catalog model id.
   */
  overrides?: Record<string, ModelCompatOverride>;
}

export interface AciVerifyConfig {
  /** Explicitly opt in to CA-TLS when the first attestation fetch is
   *  transiently unavailable. An invalid proof or pin always blocks. */
  failOpenOnUnpinned: boolean;
  /** Reviewed RTMR3-bound SHA-256 compose hashes accepted for verification.
   *  Omitted uses profile defaults when E2EE is enabled on the default origin;
   *  an explicit empty array clears defaults. */
  acceptedComposeHashes?: string[];
}

export interface AciTlsPinningConfig {
  /** Require the gateway's TLS connection to present the attested SPKI
   *  (fetched from a validated attestation report). Fail closed on mismatch. */
  enabled: boolean;
}

export interface AciE2eeConfig {
  /** Enable application-layer end-to-end encryption (E2EE v2.1+) for supported
   *  endpoints, either layered over TLS pinning or standalone behind relays. */
  enabled: boolean;
}

export interface AciBillingConfig {
  /** Cloud-console API token (sent as X-API-Key). Distinct from the
   *  inference key: created in the console under Settings → API Keys.
   *  Resolvable from the profile's billing env var or the config file. */
  apiKey?: string;
}

export interface AciCloudConfig {
  baseUrl: string;
  models: AciModelsConfig;
  verify: AciVerifyConfig;
  pinning: AciTlsPinningConfig;
  e2ee: AciE2eeConfig;
  /** Optional cloud-console billing (usage/balance display). Only
   *  meaningful when the active profile declares a billing block. */
  billing?: AciBillingConfig;
  /** Default model id to surface first in /model. */
  defaultModel?: string;
}

export type AciCloudConfigPatch = {
  baseUrl?: unknown;
  models?: Partial<{
    isTeeOnly: unknown;
    thinkingFormat: unknown;
    allowlist: unknown;
    overrides: unknown;
  }>;
  verify?: Partial<{
    failOpenOnUnpinned: unknown;
    acceptedComposeHashes: unknown;
  }>;
  pinning?: Partial<{ enabled: unknown }>;
  e2ee?: Partial<{ enabled: unknown }>;
  billing?: Partial<{ apiKey: unknown }>;
  defaultModel?: unknown;
};

export interface AciCloudConfigSources {
  baseUrl: AciConfigSource;
  models: {
    isTeeOnly: AciConfigSource;
    thinkingFormat: AciConfigSource;
    allowlist: AciConfigSource;
    overrides: AciConfigSource;
  };
  verify: {
    failOpenOnUnpinned: AciConfigSource;
    acceptedComposeHashes: AciConfigSource;
  };
  pinning: { enabled: AciConfigSource };
  e2ee: { enabled: AciConfigSource };
  billing: { apiKey: AciConfigSource };
  defaultModel: AciConfigSource;
}

export interface LoadAciCloudConfigOptions {
  cwd: string;
  home: string;
  env?: NodeJS.ProcessEnv;
  includeProject?: boolean;
}

export const PI_CONFIG_DIR_NAME = ".pi";

export class ConfigError extends Error {
  public readonly configPath: string;
  public readonly pointer?: string;

  constructor(message: string, configPath: string, pointer?: string) {
    super(pointer ? `${configPath}${pointer}: ${message}` : `${configPath}: ${message}`);
    this.name = "ConfigError";
    this.configPath = configPath;
    this.pointer = pointer;
  }
}

export const DEFAULT_ACI_CLOUD_CONFIG: AciCloudConfig = {
  baseUrl: DEFAULT_BASE_URL,
  models: {
    isTeeOnly: true,
    thinkingFormat: "auto",
  },
  verify: {
    failOpenOnUnpinned: false,
  },
  pinning: {
    enabled: true,
  },
  e2ee: {
    enabled: false,
  },
};


/** Current-profile default config, with the base URL resolved live from the
 *  profile/env (the neutral default may leave it operator-set). */
function defaultAciCloudConfig(): AciCloudConfig {
  return { ...DEFAULT_ACI_CLOUD_CONFIG, baseUrl: getBaseUrl() || DEFAULT_ACI_CLOUD_CONFIG.baseUrl };
}

let runtimeOverride: AciCloudConfigPatch = {};

export function setRuntimeAciCloudConfigOverride(patch: AciCloudConfigPatch): void {
  runtimeOverride = mergeConfigPatch(runtimeOverride, patch);
}

export function getGlobalAciCloudConfigPath(home: string): string {
  return join(home, PI_CONFIG_DIR_NAME, "providers", PROVIDER_ID, "config.json");
}

export function getProjectAciCloudConfigPath(cwd: string): string {
  return join(cwd, PI_CONFIG_DIR_NAME, "providers", PROVIDER_ID, "config.json");
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function mergeConfigPatch<T extends Record<string, unknown>>(
  base: T,
  patch: Record<string, unknown>,
): T {
  const result: Record<string, unknown> = { ...base };
  for (const [key, value] of Object.entries(patch)) {
    if (value === undefined) continue;
    const current = result[key];
    if (isRecord(current) && isRecord(value)) {
      result[key] = mergeConfigPatch(current, value);
    } else {
      result[key] = value;
    }
  }
  return result as T;
}

function readConfigFile(path: string): Record<string, unknown> {
  if (!existsSync(path)) return {};
  let contents: string;
  try {
    contents = readFileSync(path, "utf8");
  } catch (error) {
    throw new ConfigError(
      `failed to read config: ${error instanceof Error ? error.message : String(error)}`,
      path,
    );
  }
  try {
    const parsed = JSON.parse(contents) as unknown;
    if (isRecord(parsed)) return parsed;
    throw new ConfigError("config file must be a JSON object", path);
  } catch (error) {
    if (error instanceof ConfigError) throw error;
    throw new ConfigError(
      `invalid JSON: ${error instanceof Error ? error.message : String(error)}`,
      path,
    );
  }
}

function readConfigFileQuiet(path: string): Record<string, unknown> {
  try {
    return readConfigFile(path);
  } catch (error) {
    console.error(`${LOG_PREFIX} failed to read config file ${path}:`, error);
    return {};
  }
}

function parseBoolean(value: string | undefined): boolean | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim().toLowerCase();
  if (trimmed === "true" || trimmed === "1") return true;
  if (trimmed === "false" || trimmed === "0") return false;
  return undefined;
}

function envConfigPatch(env: NodeJS.ProcessEnv): AciCloudConfigPatch {
  const patch: AciCloudConfigPatch = {};
  const p = profile();
  const prefix = p.envPrefix;
  const read = (...names: string[]) => {
    for (const name of names) {
      const v = env[name]?.trim();
      if (v) return v;
    }
    return undefined;
  };

  const baseUrl = read(`${prefix}_CLOUD_API_PREFIX`, `${prefix}_BASE_URL`, `${prefix}_CLOUD_BASE_URL`);
  if (baseUrl) patch.baseUrl = baseUrl;

  const isTeeOnly = parseBoolean(read(`${prefix}_IS_TEE_ONLY`, `${prefix}_TEE_ONLY`) ?? undefined);
  if (isTeeOnly !== undefined) patch.models = { ...patch.models, isTeeOnly };

  const thinkingFormat = read(`${prefix}_THINKING_FORMAT`);
  if (thinkingFormat) patch.models = { ...patch.models, thinkingFormat };

  const defaultModel = read(`${prefix}_DEFAULT_MODEL`);
  if (defaultModel) patch.defaultModel = defaultModel;

  const tlsPinning = parseBoolean(read(`${prefix}_TLS_PINNING`) ?? undefined);
  if (tlsPinning !== undefined) patch.pinning = { enabled: tlsPinning };

  const e2ee = parseBoolean(read(`${prefix}_E2EE`) ?? undefined);
  if (e2ee !== undefined) patch.e2ee = { enabled: e2ee };

  const acceptedComposeHashes = read(`${prefix}_ACCEPTED_COMPOSE_HASHES`);
  if (acceptedComposeHashes !== undefined) {
    patch.verify = {
      ...patch.verify,
      acceptedComposeHashes: acceptedComposeHashes.split(",").map((h) => h.trim()).filter(Boolean),
    };
  }

  // Console billing token: the env var name comes from the profile's billing
  // block (e.g. PHALA_CLOUD_API_KEY), not the generic {PREFIX}_* scheme.
  const billingApiKey = p.billing ? read(p.billing.apiKeyEnv) : undefined;
  if (billingApiKey) patch.billing = { apiKey: billingApiKey };

  return patch;
}

function fail(configPath: string, pointer: string, message: string): never {
  throw new ConfigError(message, configPath, pointer);
}

function requireRecord(raw: unknown, configPath: string, pointer: string): Record<string, unknown> {
  if (isRecord(raw)) return raw;
  return fail(
    configPath,
    pointer,
    `expected an object, got ${Array.isArray(raw) ? "array" : typeof raw}`,
  );
}

function requireString(raw: unknown, configPath: string, pointer: string): string {
  if (typeof raw === "string" && raw.length > 0) return raw;
  return fail(configPath, pointer, `expected a non-empty string, got ${JSON.stringify(raw)}`);
}

function requireOptionalString(
  raw: unknown,
  configPath: string,
  pointer: string,
): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === "string" && raw.length > 0) return raw;
  return fail(configPath, pointer, `expected a non-empty string, got ${JSON.stringify(raw)}`);
}

function requireBoolean(raw: unknown, configPath: string, pointer: string): boolean {
  if (typeof raw === "boolean") return raw;
  return fail(configPath, pointer, `expected a boolean, got ${JSON.stringify(raw)}`);
}

function requireThinkingFormat(
  raw: unknown,
  configPath: string,
  pointer: string,
): ThinkingFormat {
  if (
    raw === "auto" ||
    raw === "openrouter" ||
    raw === "openai" ||
    raw === "qwen" ||
    raw === "off"
  ) {
    return raw;
  }
  return fail(
    configPath,
    pointer,
    `expected "auto" | "openrouter" | "openai" | "qwen" | "off", got ${JSON.stringify(raw)}`,
  );
}

function requireStringArray(
  raw: unknown,
  configPath: string,
  pointer: string,
): string[] | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!Array.isArray(raw)) {
    return fail(configPath, pointer, `expected an array, got ${typeof raw}`);
  }
  return raw.map((value, index) => {
    if (typeof value !== "string" || value.length === 0) {
      return fail(
        configPath,
        `${pointer}/${index}`,
        `expected a non-empty string, got ${JSON.stringify(value)}`,
      );
    }
    return value;
  });
}

/** Validate the models.overrides record; unknown model ids are allowed. */
function validateModelOverrides(
  raw: unknown,
  configPath: string,
): Record<string, ModelCompatOverride> | undefined {
  if (raw === undefined || raw === null) return undefined;
  const record = requireRecord(raw, configPath, "/models/overrides");
  const result: Record<string, ModelCompatOverride> = {};
  for (const [modelId, patch] of Object.entries(record)) {
    const pointer = `/models/overrides/${modelId}`;
    const p = requireRecord(patch, configPath, pointer);
    const override: ModelCompatOverride = {};
    if (p.supportsDeveloperRole !== undefined) {
      if (typeof p.supportsDeveloperRole !== "boolean") {
        fail(configPath, `${pointer}/supportsDeveloperRole`, "expected a boolean");
      }
      override.supportsDeveloperRole = p.supportsDeveloperRole;
    }
    if (p.maxTokens !== undefined) {
      if (typeof p.maxTokens !== "number" || !Number.isInteger(p.maxTokens) || p.maxTokens <= 0) {
        fail(configPath, `${pointer}/maxTokens`, "expected a positive integer");
      }
      override.maxTokens = p.maxTokens;
    }
    if (p.thinkingLevelMap !== undefined) {
      const map = requireRecord(p.thinkingLevelMap, configPath, `${pointer}/thinkingLevelMap`);
      const levelMap: NonNullable<ModelCompatOverride["thinkingLevelMap"]> = {};
      for (const [level, value] of Object.entries(map)) {
        if (!(THINKING_LEVELS as readonly string[]).includes(level)) {
          fail(
            configPath,
            `${pointer}/thinkingLevelMap/${level}`,
            `unknown thinking level (expected one of: ${THINKING_LEVELS.join(", ")})`,
          );
        }
        if (value !== null && typeof value !== "string") {
          fail(configPath, `${pointer}/thinkingLevelMap/${level}`, "expected a string or null");
        }
        levelMap[level as keyof typeof levelMap] = value;
      }
      override.thinkingLevelMap = levelMap;
    }
    result[modelId] = override;
  }
  return result;
}

function validateModelsConfig(
  raw: unknown,
  configPath: string,
  pointer: string,
): AciModelsConfig {
  const model = requireRecord(raw, configPath, pointer);
  return {
    isTeeOnly: requireBoolean(model.isTeeOnly, configPath, `${pointer}/isTeeOnly`),
    thinkingFormat: requireThinkingFormat(
      model.thinkingFormat,
      configPath,
      `${pointer}/thinkingFormat`,
    ),
    allowlist: requireStringArray(model.allowlist, configPath, `${pointer}/allowlist`),
    overrides: validateModelOverrides(model.overrides, configPath),
  };
}

function requireComposeHashes(
  raw: unknown,
  configPath: string,
  pointer: string,
): string[] | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!Array.isArray(raw)) {
    return fail(configPath, pointer, `expected an array, got ${typeof raw}`);
  }
  const normalized = raw.map((value, index) => {
    if (typeof value !== "string" || !/^[0-9a-fA-F]{64}$/.test(value.trim())) {
      return fail(
        configPath,
        `${pointer}/${index}`,
        `expected a 64-character hex compose hash, got ${JSON.stringify(value)}`,
      );
    }
    return value.trim().toLowerCase();
  });
  return [...new Set(normalized)];
}

function validateVerifyConfig(
  raw: unknown,
  configPath: string,
  pointer: string,
): AciVerifyConfig {
  const verify = requireRecord(raw, configPath, pointer);
  return {
    failOpenOnUnpinned: requireBoolean(
      verify.failOpenOnUnpinned,
      configPath,
      `${pointer}/failOpenOnUnpinned`,
    ),
    acceptedComposeHashes: requireComposeHashes(
      verify.acceptedComposeHashes,
      configPath,
      `${pointer}/acceptedComposeHashes`,
    ),
  };
}

function validatePinningConfig(
  raw: unknown,
  configPath: string,
  pointer: string,
): AciTlsPinningConfig {
  const pinning = requireRecord(raw, configPath, pointer);
  return {
    enabled: requireBoolean(pinning.enabled, configPath, `${pointer}/enabled`),
  };
}

function validateE2eeConfig(
  raw: unknown,
  configPath: string,
  pointer: string,
): AciE2eeConfig {
  const e2ee = requireRecord(raw, configPath, pointer);
  return {
    enabled: requireBoolean(e2ee.enabled, configPath, `${pointer}/enabled`),
  };
}

function validateBillingConfig(
  raw: unknown,
  configPath: string,
  pointer: string,
): AciBillingConfig | undefined {
  if (raw === undefined || raw === null) return undefined;
  const billing = requireRecord(raw, configPath, pointer);
  return { apiKey: requireOptionalString(billing.apiKey, configPath, `${pointer}/apiKey`) };
}

export function validateAciCloudConfig(
  raw: unknown,
  configPath = "<aci-config>",
): AciCloudConfig {
  const config = requireRecord(raw, configPath, "");
  return {
    baseUrl: requireString(config.baseUrl, configPath, "/baseUrl"),
    models: validateModelsConfig(config.models, configPath, "/models"),
    verify: validateVerifyConfig(config.verify, configPath, "/verify"),
    pinning: validatePinningConfig(config.pinning, configPath, "/pinning"),
    e2ee: validateE2eeConfig(config.e2ee, configPath, "/e2ee"),
    billing: validateBillingConfig(config.billing, configPath, "/billing"),
    defaultModel: requireOptionalString(config.defaultModel, configPath, "/defaultModel"),
  };
}

function hasPath(config: Record<string, unknown>, path: readonly string[]): boolean {
  let current: unknown = config;
  for (const key of path) {
    if (!isRecord(current) || !Object.hasOwn(current, key)) return false;
    current = current[key];
  }
  return true;
}

function sourceForPath(
  layers: Array<{ source: AciConfigSource; config: Record<string, unknown> }>,
  path: readonly string[],
): AciConfigSource {
  for (let i = layers.length - 1; i >= 0; i--) {
    if (hasPath(layers[i].config, path)) return layers[i].source;
  }
  return "default";
}

function buildSources(
  layers: Array<{ source: AciConfigSource; config: Record<string, unknown> }>,
): AciCloudConfigSources {
  return {
    baseUrl: sourceForPath(layers, ["baseUrl"]),
    models: {
      isTeeOnly: sourceForPath(layers, ["models", "isTeeOnly"]),
      thinkingFormat: sourceForPath(layers, ["models", "thinkingFormat"]),
      allowlist: sourceForPath(layers, ["models", "allowlist"]),
      overrides: sourceForPath(layers, ["models", "overrides"]),
    },
    verify: {
      failOpenOnUnpinned: sourceForPath(layers, ["verify", "failOpenOnUnpinned"]),
      acceptedComposeHashes: sourceForPath(layers, ["verify", "acceptedComposeHashes"]),
    },
    pinning: { enabled: sourceForPath(layers, ["pinning", "enabled"]) },
    e2ee: { enabled: sourceForPath(layers, ["e2ee", "enabled"]) },
    billing: { apiKey: sourceForPath(layers, ["billing", "apiKey"]) },
    defaultModel: sourceForPath(layers, ["defaultModel"]),
  };
}

function loadLayers(
  options: LoadAciCloudConfigOptions,
): Array<{ source: AciConfigSource; config: Record<string, unknown> }> {
  const layers: Array<{ source: AciConfigSource; config: Record<string, unknown> }> = [
    { source: "home", config: readConfigFile(getGlobalAciCloudConfigPath(options.home)) },
  ];
  if (options.includeProject !== false) {
    layers.push({
      source: "project",
      config: readConfigFile(getProjectAciCloudConfigPath(options.cwd)),
    });
  }
  layers.push(
    {
      source: "env",
      config: envConfigPatch(options.env ?? process.env) as Record<string, unknown>,
    },
    { source: "runtime", config: runtimeOverride as Record<string, unknown> },
  );
  return layers;
}

export function loadAciCloudConfig(
  options: LoadAciCloudConfigOptions,
  overrides?: AciCloudConfigPatch,
): AciCloudConfig {
  let merged = clone(defaultAciCloudConfig()) as unknown as Record<string, unknown>;
  for (const layer of loadLayers(options)) {
    merged = mergeConfigPatch(merged, layer.config);
  }
  if (overrides) {
    merged = mergeConfigPatch(merged, overrides as Record<string, unknown>);
  }
  return validateAciCloudConfig(merged);
}

export function loadAciCloudConfigSources(
  options: LoadAciCloudConfigOptions,
): AciCloudConfigSources {
  return buildSources(loadLayers(options));
}

export function loadProjectAciCloudConfig(cwd: string): AciCloudConfig {
  return validateAciCloudConfig(
    mergeConfigPatch(
      clone(defaultAciCloudConfig()) as unknown as Record<string, unknown>,
      readConfigFileQuiet(getProjectAciCloudConfigPath(cwd)),
    ),
  );
}

export function loadHomeAciCloudConfig(home: string): AciCloudConfig {
  return validateAciCloudConfig(
    mergeConfigPatch(
      clone(defaultAciCloudConfig()) as unknown as Record<string, unknown>,
      readConfigFileQuiet(getGlobalAciCloudConfigPath(home)),
    ),
  );
}

export function saveProjectAciCloudConfig(cwd: string, config: AciCloudConfig): void {
  saveAciCloudConfigFile(getProjectAciCloudConfigPath(cwd), config);
}

export function saveHomeAciCloudConfig(home: string, config: AciCloudConfig): void {
  saveAciCloudConfigFile(getGlobalAciCloudConfigPath(home), config);
}

function saveAciCloudConfigFile(path: string, config: AciCloudConfig): void {
  mkdirSync(dirname(path), { recursive: true });
  // Atomic write: temp file + rename in the same directory, so a crash or
  // ENOSPC mid-write cannot leave a torn JSON that silently resets settings
  // to defaults on the next read (previously plain writeFileSync).
  const tempPath = `${path}.tmp`;
  try {
    writeFileSync(tempPath, `${JSON.stringify(validateAciCloudConfig(config, path), null, 2)}\n`, "utf8");
    renameSync(tempPath, path);
  } catch (error) {
    try {
      unlinkSync(tempPath);
    } catch {
      // Cleanup is best-effort; the original file (if any) is left untouched.
    }
    throw new ConfigError(
      `failed to write config: ${error instanceof Error ? error.message : String(error)}`,
      path,
    );
  }
}
