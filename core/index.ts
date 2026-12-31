/**
 * Private AI Gateway (ACI) provider extension
 *
 * Wires an attested private-ai-gateway into pi as an OpenAI-compatible provider
 * with per-response verifiability and attested TLS (SPKI) pinning. This is the
 * vendor-neutral core; branded distributions (pi-provider-redpill,
 * pi-provider-phala-cloud) call createProvider() with their own profile.
 *
 * Usage:
 *   pi install npm:@phala/pi-provider-aci
 *   # Set ACI_LLM_API_KEY (+ ACI_BASE_URL) then /model aci/<model-id>
 *
 * Source layout:
 *   src/constants.ts     — module-level consts + env-driven endpoints
 *   src/config.ts        — layered config (default/home/project/env/runtime)
 *   src/project-trust.ts — project-scope config trust gate
 *   src/inference-router.ts — provider-local verified transport and failover
 *   src/model-catalog.ts — demand-driven model discovery + last-good catalog
 *   src/settings-ui.ts   — SettingsList helpers for the settings command
 */

import type { Credential, RefreshModelsContext } from "@earendil-works/pi-ai";
import {
  type ExtensionAPI,
  type ExtensionCommandContext,
  type ExtensionFactory,
  getAgentDir,
  readStoredCredential,
} from "@earendil-works/pi-coding-agent";
import type { TuiMouseEvent } from "@earendil-works/pi-tui";
import { readFile, writeFile } from "node:fs/promises";
import os from "node:os";
import { isAbsolute, join } from "node:path";

import {
  type AciCloudConfig,
  type AciCloudConfigPatch,
  type AciConfigSource,
  loadHomeAciCloudConfig,
  loadAciCloudConfig,
  loadAciCloudConfigSources,
  loadProjectAciCloudConfig,
  saveHomeAciCloudConfig,
  saveProjectAciCloudConfig,
} from "./src/config.ts";
import {
  API_KEY_ENV,
  PROVIDER_ID,
  PROVIDER_VERSION,
  applyProviderProfile,
} from "./src/constants.ts";
import { profile, type AciOAuthConfig, type ProviderProfile } from "./src/profile.ts";
import {
  type AciServerModel,
  fallbackModels,
  mapAciServerModel,
} from "./src/models.ts";
import {
  billingDashboardUrl,
  fetchBillingSnapshot,
  fetchSelfAccount,
  fetchSelfUsage,
  type KeyPlan,
} from "./src/billing.ts";
import { openExternalUrl } from "./src/open-url.ts";
import { isAciProjectConfigApproved } from "./src/project-trust.ts";
import {
  formatVerifiedAttestation,
  fetchReceipt,
  fetchSession,
  summarizeReceipt,
  summarizeSession,
} from "./src/aci-connection.ts";
import {
  EVIDENCE_ENTRY_TYPE,
  EVIDENCE_FORMAT,
  buildEvidenceBundle,
  materializeExchanges,
  mergeEvidenceRecords,
  parseChatEvidenceBundle,
  recordsFromSessionEntries,
  summarizeEvidenceVerification,
  turnsFromSessionEntries,
  verifyChatEvidence,
} from "./src/chat-evidence.ts";
import {
  EvidenceStore,
  clearActiveEvidenceStore,
  setActiveEvidenceStore,
} from "./src/evidence-store.ts";
import { PhalaInferenceRouter, type InferenceRoutingConfig } from "./src/inference-router.ts";
import { streamWithAciTransport } from "./src/inference-stream.ts";
import { PhalaModelCatalog } from "./src/model-catalog.ts";
import { typesafeSystemOneClassifier } from "./src/system-one.ts";
import {
  type AciConfigScope,
  type BillingLineStatus,
  PhalaSettingsPanel,
  type RouteBadgeStatus,
  type SettingsFeedback,
  type SettingsPanelItem,
  THINKING_FORMAT_OPTIONS,
  THINKING_FORMAT_VALUES,
  formatOnOff,
  formatRefreshActionValue,
  formatRetryDelay,
  formatScopeDescription,
  formatScopePath,
  loginFundingNotice,
  type CatalogStatus,
} from "./src/settings-ui.ts";

// Do not publish the built-in OpenAI API ID: Pi's standalone dispatcher
// could otherwise encode a Phala request without the provider-local gate.
const ACI_CHAT_API = "phala-aci-completions";

interface AciRuntimeState {
  cwd: string;
  config: AciCloudConfig;
  projectTrusted: boolean;
  rawModels: AciServerModel[];
  connection: PhalaInferenceRouter;
  evidenceStore: EvidenceStore;
  catalog: PhalaModelCatalog;
  piRefreshDepth: number;
  registry?: ExtensionCommandContext["modelRegistry"];
  notify?: (message: string, level: "info" | "error") => void;
  overrides?: AciCloudConfigPatch;
}

function resolveApiKey(): string {
  // Prefer the credential stored by /login (auth.json) to match pi's own
  // auth resolution; fall back to the env var.
  try {
    const stored = readStoredCredential(PROVIDER_ID);
    if (stored?.type === "oauth") {
      // An expired OAuth token must not be sent to the gateway as a live
      // bearer (it fails as a silent 401 that degrades to UNPINNED).
      if (typeof stored.access === "string" && stored.access) {
        const expires = stored.expires;
        if (typeof expires !== "number" || !Number.isFinite(expires) || expires > Date.now()) {
          return stored.access;
        }
      }
    } else if (stored?.type === "api_key" && typeof stored.key === "string" && stored.key) {
      return stored.key;
    }
  } catch {
    // auth.json unreadable; fall through to env.
  }
  return process.env[API_KEY_ENV]?.trim() || "";
}

/** Human-facing label of the active brand profile. */
function getLabel(): string {
  return profile().label;
}

function mapModelsForConfig(raw: AciServerModel[], config: AciCloudConfig): ReturnType<typeof fallbackModels> {
  const mapped = raw
    .map((m) => mapAciServerModel(m, config))
    .filter((m): m is ReturnType<typeof fallbackModels>[number] => m !== null);
  return mapped.length > 0 ? mapped : fallbackModels(config);
}

function modelsFromState(state: AciRuntimeState): ReturnType<typeof fallbackModels> {
  return mapModelsForConfig(state.rawModels, state.config);
}

function publishedModelsFromRaw(raw: AciServerModel[], config: AciCloudConfig): ReturnType<typeof fallbackModels> {
  return mapModelsForConfig(raw, config).map((model) => (
    (model.type ?? "chat") === "chat" ? { ...model, api: ACI_CHAT_API } : model
  ));
}

function publishedModels(state: AciRuntimeState): ReturnType<typeof fallbackModels> {
  return publishedModelsFromRaw(state.rawModels, state.config);
}

// Pi 1.10 composes a new provider on every refresh. Its $ENV resolver throws
// for an absent key even though its own check() reports "not configured".
// Adapt only this registration's API-key method during cache restoration,
// before Pi resolves network auth. Keep Pi's login and stored/runtime keys.
function allowMissingCatalogKey(state: AciRuntimeState): void {
  const provider = state.registry?.getProvider(PROVIDER_ID);
  const method = provider?.auth.apiKey;
  if (!provider || !method?.check) return;
  provider.auth.apiKey = {
    ...method,
    async resolve(input) {
      if (!input.credential && !(await method.check?.(input))) return undefined;
      return method.resolve(input);
    },
  };
}

function sameOrigin(a: string, b: string): boolean {
  try {
    return Boolean(a && b) && new URL(a).origin === new URL(b).origin;
  } catch {
    return false;
  }
}

export function resolveAcceptedComposeHashes(config: AciCloudConfig): readonly string[] | undefined {
  if (config.verify.acceptedComposeHashes !== undefined) {
    return config.verify.acceptedComposeHashes;
  }
  const activeProfile = profile();
  if (
    config.e2ee.enabled &&
    activeProfile.defaultAcceptedComposeHashes?.length &&
    sameOrigin(config.baseUrl, activeProfile.defaultBaseUrl)
  ) {
    return activeProfile.defaultAcceptedComposeHashes;
  }
  return undefined;
}

function routingConfig(config: AciCloudConfig, apiKey: string): InferenceRoutingConfig {
  // Backup routing is an operator opt-in, never inferred from model metadata or
  // project configuration. Credentials are explicit for each trusted origin.
  const prefix = profile().envPrefix;
  const baseUrl = process.env[`${prefix}_BACKUP_BASE_URL`]?.trim();
  const backupKey = process.env[`${prefix}_BACKUP_LLM_API_KEY`]?.trim();
  const models = new Set(process.env[`${prefix}_BACKUP_MODEL_IDS`]?.split(",").map((id) => id.trim()).filter(Boolean));
  const backupHashes = process.env[`${prefix}_BACKUP_ACCEPTED_COMPOSE_HASHES`]
    ?.split(",")
    .map((hash) => hash.trim())
    .filter(Boolean);
  const acceptedComposeHashes = resolveAcceptedComposeHashes(config);
  return {
    primary: {
      baseUrl: config.baseUrl,
      apiKey,
      ...(acceptedComposeHashes ? { acceptedComposeHashes } : {}),
    },
    backup: baseUrl && backupKey && models.size > 0
      ? {
          baseUrl,
          apiKey: backupKey,
          models,
          ...(backupHashes?.length ? { acceptedComposeHashes: backupHashes } : {}),
        }
      : undefined,
    pinningEnabled: config.pinning.enabled,
    e2eeEnabled: config.e2ee.enabled,
    requireVerified: config.models.isTeeOnly,
    failOpenOnUnpinned: config.verify.failOpenOnUnpinned,
  };
}

function updateCatalogScope(pi: ExtensionAPI, state: AciRuntimeState, apiKey: string): void {
  const raw = state.catalog.configure(state.config.baseUrl, apiKey);
  if (raw !== state.rawModels) {
    state.rawModels = raw;
    registerAciProvider(pi, state);
  }
}

function syncProviderUse(pi: ExtensionAPI, state: AciRuntimeState, model?: { provider: string; id: string }): void {
  const active = model?.provider === PROVIDER_ID;
  if (!active) {
    state.connection.setActive(false);
    state.catalog.setActive(false);
  }
  const apiKey = resolveApiKey();
  state.connection.configure(routingConfig(state.config, apiKey));
  updateCatalogScope(pi, state, apiKey);
  if (active) {
    state.connection.setActive(true, model.id);
    state.catalog.setActive(true);
  }
}

/** Where the active API key comes from and whether it is usable. */
function resolveAuthStatus(): { ok: boolean; source: string } {
  try {
    const stored = readStoredCredential(PROVIDER_ID);
    if (stored?.type === "oauth" && typeof stored.access === "string" && stored.access) {
      const expires = stored.expires;
      if (typeof expires === "number" && Number.isFinite(expires) && expires <= Date.now()) {
        return { ok: false, source: "stored OAuth (expired)" };
      }
      return { ok: true, source: stored.username ? `OAuth: ${stored.username}` : "stored OAuth" };
    }
    if (stored?.type === "api_key" && typeof stored.key === "string" && stored.key) {
      return { ok: true, source: "stored API key" };
    }
  } catch {
    // auth.json unreadable; fall through to env.
  }
  if (process.env[API_KEY_ENV]?.trim()) return { ok: true, source: `${API_KEY_ENV} env` };
  return { ok: false, source: "none" };
}

function resolveCatalogApiKey(credential?: Credential): string {
  if (credential?.type === "oauth") {
    if (typeof credential.access === "string" && credential.access) {
      const expires = credential.expires;
      if (typeof expires !== "number" || !Number.isFinite(expires) || expires > Date.now()) {
        return credential.access;
      }
    }
  } else if (credential?.type === "api_key") {
    if (typeof credential.key === "string" && credential.key.trim()) {
      return credential.key.trim();
    }
  }
  // Pi has already read its credential store, which may not be auth.json.
  // Only the extension's own environment fallback is absent from cache phases.
  return process.env[API_KEY_ENV]?.trim() || "";
}

/** Live snapshot of auth + catalog state for the settings summary. */
function buildCatalogStatus(state: AciRuntimeState): CatalogStatus {
  const models = modelsFromState(state);
  const chatCount = models.filter((m) => (m.type ?? "chat") === "chat").length;
  const classifierCount = models.filter((m) => m.type === "classifier").length;
  const auth = resolveAuthStatus();
  const catalogStatus = state.catalog.status;
  return {
    authenticated: auth.ok,
    authSource: auth.source,
    chatCount,
    classifierCount,
    fallback: state.rawModels.length === 0,
    checkedAt: catalogStatus.checkedAt,
    refreshing: catalogStatus.refreshing,
    lastError: catalogStatus.lastError,
    nextRetryAt: catalogStatus.nextRetryAt,
  };
}

/** Tell the user what a new key pays with. The lookup never fails the login. */
function withFundingNotice(oauth: AciOAuthConfig, state: AciRuntimeState): AciOAuthConfig {
  if (!profile().billing?.selfUrl) return oauth;
  return {
    ...oauth,
    async login(callbacks) {
      const credentials = await oauth.login(callbacks);
      const describe = async (): Promise<string> => {
        let plan: KeyPlan | undefined;
        try {
          plan = (await fetchSelfAccount(oauth.getApiKey(credentials), { noCache: true })).plan;
        } catch {
          // Reported as unknown.
        }
        return loginFundingNotice(plan);
      };
      const { notify } = state;
      if (notify) {
        // Pi closes the login dialog on return, so its progress line would
        // vanish. Notify the session instead, without delaying the login.
        void describe().then((message) => notify(message, "info")).catch(() => {});
      } else {
        // `pi auth login` has no session UI; it prints progress.
        callbacks.onProgress?.(await describe());
      }
      return credentials;
    },
  };
}

function registerAciProvider(pi: ExtensionAPI, state: AciRuntimeState): void {
  const config = state.config;
  const oauth = profile().oauth;
  const classifier = typesafeSystemOneClassifier();
  const transportFor = (id: string) => {
    // /login can update the saved proof credential without a model selection.
    // Per-call inference credentials belong to the codec, not shared routing.
    state.connection.configure(routingConfig(state.config, resolveApiKey()));
    return state.connection.fetchForModel(id);
  };
  pi.registerProvider(PROVIDER_ID, {
    baseUrl: config.baseUrl,
    // Own both the gateway and its auth source. Never inherit a key from a
    // same-named models.json entry pointing at a different gateway.
    apiKey: `$${API_KEY_ENV}`,
    api: ACI_CHAT_API,
    authHeader: true,
    models: publishedModels(state),
    // Without a session registry, defer discovery on a clean install until
    // session_start. API-key and OAuth login are available from registration.
    refreshModels: !state.registry && !resolveApiKey() ? undefined : async (context: RefreshModelsContext) => {
      if (context.signal.aborted) return publishedModels(state);
      state.piRefreshDepth++;
      try {
        // Always use state.config.baseUrl (ignore context.baseUrl) so catalog,
        // attestation, and inference share the exact same trusted gateway origin.
        const apiKey = resolveCatalogApiKey(context.credential);
        let nextRaw = state.catalog.configure(state.config.baseUrl, apiKey);
        if (context.allowNetwork && !context.signal.aborted) {
          try {
            await state.catalog.refresh({
              explicit: true,
              force: Boolean(context.force),
              signal: context.signal,
            });
          } catch {
            // Silent fallback: keep last-good/fallback catalog in /model without surfacing noisy outage warnings.
          }
          nextRaw = state.catalog.raw;
        }
        if (context.signal.aborted) return publishedModels(state);
        const nextModels = publishedModelsFromRaw(nextRaw, state.config);
        const published = await context.publish({
          update: () => {
            if (!context.allowNetwork && !apiKey) allowMissingCatalogKey(state);
            state.rawModels = nextRaw;
          },
        });
        return published ? nextModels : publishedModels(state);
      } finally {
        state.piRefreshDepth--;
      }
    },
    streamSimple(model, context, options) {
      const transport = transportFor(model.id);
      return streamWithAciTransport({ ...model, baseUrl: state.config.baseUrl }, context, options, transport, {
        notifyError: (message) => state.notify?.(message, "error"),
        planQuotaHint: profile().billing?.planHints?.quotaExhausted,
        configuredMaxTokens: state.config.models.overrides?.[model.id]?.maxTokens,
      });
    },
    classifiers: {
      "typesafe-system-one": {
        classify(model, context, options) {
          const fetch = transportFor(model.id);
          return classifier.classify({ ...model, baseUrl: state.config.baseUrl }, context, {
            ...options, fetch, maxRetries: 0,
          });
        },
      },
    },
    ...(oauth ? { oauth: withFundingNotice(oauth, state) } : {}),
  });
}

function reloadEffectiveConfig(
  state: AciRuntimeState,
  cwd: string,
  projectTrusted: boolean,
): AciCloudConfig {
  const config = loadAciCloudConfig(
    { cwd, home: os.homedir(), includeProject: projectTrusted },
    state.overrides,
  );
  state.cwd = cwd;
  state.config = config;
  state.projectTrusted = projectTrusted;
  return config;
}

function resolveRouteBadge(state: AciRuntimeState): RouteBadgeStatus {
  if (state.connection.verifiedPrimary) {
    return state.connection.verifiedPrimary.tlsPinned ? "pinned" : "e2ee";
  }
  if (state.connection.verifiedBackup) return "backup";
  const status = state.connection.state.status;
  if (status === "unpinned") return "unpinned";
  if (status === "disabled") return "plain";
  if (status === "blocked" && state.connection.lastError) return "blocked";
  return "standby";
}

async function openSettingsMenu(
  pi: ExtensionAPI,
  ctx: ExtensionCommandContext,
  state: AciRuntimeState,
): Promise<void> {
  const projectTrusted = isAciProjectConfigApproved(ctx);
  const homeDraft = loadHomeAciCloudConfig(os.homedir());
  const drafts: Record<AciConfigScope, AciCloudConfig> = {
    project: projectTrusted ? loadProjectAciCloudConfig(ctx.cwd) : homeDraft,
    home: homeDraft,
  };
  let scope: AciConfigScope = projectTrusted ? "project" : "home";
  let dirty = false;
  let sources = loadAciCloudConfigSources({
    cwd: ctx.cwd,
    home: os.homedir(),
    includeProject: projectTrusted,
  });

  // Billing/usage display (profile-gated): the console API token comes from
  // the effective config (billing.apiKey) or the profile's billing env var.
  const billingProfile = profile().billing;
  const billingToken = state.config.billing?.apiKey;
  // The Bearer private_ai endpoints accept the inference key. They supply the
  // balance and usage when there is no console token, so OAuth login alone
  // shows both.
  const inferenceKey = billingProfile?.selfUrl ? resolveApiKey() : "";
  // What the key pays with belongs to the key, so it is read even with a token.
  let keyPlan: "loading" | KeyPlan | undefined = "loading";
  let billingStatus: BillingLineStatus | undefined = billingProfile
    ? {
        tokenPresent: Boolean(billingToken),
        apiKeyEnv: billingProfile.apiKeyEnv,
        loading: Boolean(billingToken) || Boolean(inferenceKey),
        failed: [],
      }
    : undefined;
  let feedback: SettingsFeedback | undefined;

  await ctx.ui.custom<void>((tui, theme, _keybindings, done) => {
    let closed = false;
    const requestRender = () => {
      if (!closed) tui.requestRender();
    };
    const closePanel = () => {
      if (closed) return;
      closed = true;
      done();
    };
    const setFeedback = (tone: SettingsFeedback["tone"], text: string) => {
      feedback = { tone, text };
      requestRender();
    };

    // Opening Phala settings is explicit catalog demand, not proof demand.
    updateCatalogScope(pi, state, resolveApiKey());
    void state.catalog.refresh({ explicit: true }).finally(requestRender);

    // Fetch today's usage + balance once per open (60s client cache matches
    // the server-side cache on the usage endpoint; no polling).
    if (billingProfile && billingToken) {
      void fetchBillingSnapshot(billingToken, { consoleUrl: billingProfile.consoleUrl })
        .then((snapshot) => {
          billingStatus = {
            tokenPresent: true,
            apiKeyEnv: billingProfile.apiKeyEnv,
            loading: false,
            usage: snapshot.usage,
            balance: snapshot.balance,
            failed: snapshot.failed,
          };
          requestRender();
        })
        .catch(() => {
          billingStatus = {
            tokenPresent: true,
            apiKeyEnv: billingProfile.apiKeyEnv,
            loading: false,
            failed: ["usage", "balance"],
          };
          requestRender();
        });
    }

    const account = inferenceKey ? fetchSelfAccount(inferenceKey) : undefined;
    void account?.then(({ plan }) => plan, () => undefined).then((plan) => {
      keyPlan = plan;
      requestRender();
    });

    if (billingProfile && account && !billingToken) {
      void Promise.allSettled([account, fetchSelfUsage(inferenceKey)])
        .then(([accountRes, usageRes]) => {
          // A console token configured mid-open wins over the OAuth path.
          if (billingStatus?.tokenPresent) return;
          const failed: string[] = [];
          const credits = accountRes.status === "fulfilled" ? accountRes.value.credits : undefined;
          if (!credits) failed.push("balance");
          if (usageRes.status === "rejected") failed.push("usage");
          billingStatus = {
            tokenPresent: false,
            apiKeyEnv: billingProfile.apiKeyEnv,
            loading: false,
            failed,
            usage: usageRes.status === "fulfilled" ? usageRes.value : undefined,
            oauthBalance: credits && {
              balance: credits.balance,
              grantedBalance: credits.grantedBalance,
            },
          };
          requestRender();
        });
    }

    const overrideNote = (source: AciConfigSource): string | undefined => {
      if (source === "env") {
        return "Overridden by an environment variable in this session; saved value applies when unset.";
      }
      if (source === "runtime") {
        return "Overridden by a runtime configuration in this session.";
      }
      return undefined;
    };

    const save = (settingLabel: string) => {
      if (scope === "project" && !projectTrusted) {
        setFeedback("warning", "Project config cannot be saved until the project is trusted.");
        return;
      }
      try {
        if (scope === "project") saveProjectAciCloudConfig(ctx.cwd, drafts[scope]);
        else saveHomeAciCloudConfig(os.homedir(), drafts[scope]);
        const effectiveTrusted = scope === "project" ? true : projectTrusted;
        reloadEffectiveConfig(state, ctx.cwd, effectiveTrusted);
        sources = loadAciCloudConfigSources({
          cwd: ctx.cwd,
          home: os.homedir(),
          includeProject: effectiveTrusted,
        });
        syncProviderUse(pi, state, ctx.model);
        registerAciProvider(pi, state);
        dirty = true;
        setFeedback("success", `Saved ${settingLabel} to ${formatScopePath(scope, ctx.cwd)}`);
      } catch (error: unknown) {
        const message = (error as Error).message;
        setFeedback("error", message);
        ctx.ui.notify(message, "error");
      }
    };

    const triggerCatalogRefresh = () => {
      const apiKey = resolveApiKey();
      if (!apiKey) {
        setFeedback("warning", `${API_KEY_ENV} not set (run /login ${PROVIDER_ID} first)`);
        return;
      }
      const status = state.catalog.status;
      if (status.refreshing) {
        setFeedback("info", "Catalog refresh is already in progress…");
        return;
      }
      const now = Date.now();
      if (status.lastError && status.nextRetryAt !== undefined && status.nextRetryAt > now) {
        setFeedback("warning", `Refresh in cooldown (retry in ${formatRetryDelay(status.nextRetryAt, now)})`);
        return;
      }
      updateCatalogScope(pi, state, apiKey);
      setFeedback("info", "Refreshing model catalog…");
      void state.catalog.refresh({ explicit: true, force: true }).then(
        () => {
          const updated = buildCatalogStatus(state);
          if (updated.lastError) {
            setFeedback("warning", `Catalog refresh failed: ${updated.lastError}`);
          } else {
            const plural = updated.chatCount === 1 ? "model" : "models";
            setFeedback("success", `Catalog refreshed (${updated.chatCount} chat ${plural})`);
          }
        },
        (error: unknown) => {
          setFeedback("error", `Catalog refresh failed: ${(error as Error).message}`);
        },
      );
    };

    const onOffTone = (value: string, warnWhenOn = false, warnWhenOff = false) => {
      if (value === "on") return warnWhenOn ? "warning" as const : "success" as const;
      return warnWhenOff ? "warning" as const : "dim" as const;
    };

    const items: SettingsPanelItem[] = [
      {
        id: "scope",
        section: "Config & Models",
        label: "Config scope",
        description: () => projectTrusted
          ? formatScopeDescription(scope, ctx.cwd)
          : "Project config disabled until the project is trusted; editing home config only",
        getValue: () => scope,
        valueTone: () => "accent",
        values: () => (projectTrusted ? ["project", "home"] : ["home"]),
        onSelectValue: (newValue) => {
          scope = newValue as AciConfigScope;
          setFeedback("info", `Editing ${scope} config (${formatScopePath(scope, ctx.cwd)})`);
        },
      },
      {
        id: "isTeeOnly",
        section: "Config & Models",
        label: "TEE-only models",
        description: () =>
          "Only register TEE models (is_tee === true) and enforce verified TEE routing (provider.aci_verified)",
        warningNote: () => overrideNote(sources.models.isTeeOnly),
        getValue: () => formatOnOff(drafts[scope].models.isTeeOnly),
        valueTone: (v) => onOffTone(v),
        values: () => ["on", "off"],
        onSelectValue: (newValue) => {
          drafts[scope].models.isTeeOnly = newValue === "on";
          save("TEE-only models");
        },
      },
      {
        id: "thinkingFormat",
        section: "Config & Models",
        label: "Thinking format",
        description: () =>
          "How Pi thinking levels map to provider parameters (Enter for list, ←/→ to cycle)",
        warningNote: () => overrideNote(sources.models.thinkingFormat),
        getValue: () => drafts[scope].models.thinkingFormat,
        valueSuffix: " ▸",
        valueTone: (v) => (v === "off" ? "dim" : "muted"),
        values: () => THINKING_FORMAT_VALUES,
        submenu: {
          title: "Thinking format",
          subtitle: "Choose how Pi thinking levels map to Phala gateway parameters",
          options: () => THINKING_FORMAT_OPTIONS,
        },
        onSelectValue: (newValue) => {
          drafts[scope].models.thinkingFormat = newValue as AciCloudConfig["models"]["thinkingFormat"];
          save("Thinking format");
        },
      },
      {
        id: "pinning",
        section: "Security & Transport",
        label: "Attested TLS pinning",
        description: () =>
          "Require the gateway TLS connection to present the attested SPKI (fails closed on mismatch)",
        warningNote: () => overrideNote(sources.pinning.enabled),
        getValue: () => formatOnOff(drafts[scope].pinning.enabled),
        valueTone: (v) => onOffTone(v, false, !drafts[scope].e2ee.enabled),
        values: () => ["on", "off"],
        onSelectValue: (newValue) => {
          drafts[scope].pinning.enabled = newValue === "on";
          save("Attested TLS pinning");
        },
      },
      {
        id: "e2ee",
        section: "Security & Transport",
        label: "End-to-end encryption",
        description: () => drafts[scope].e2ee.enabled && !drafts[scope].pinning.enabled
          ? "Relay mode: E2EE v2.1 encrypts chat over HTTPS with compose-hash pinning (/systemone disabled without TLS pinning)"
          : "Encrypt chat payloads end-to-end (E2EE v2.1) with compose-hash pinning; supports relays without TLS pinning",
        warningNote: () => overrideNote(sources.e2ee.enabled),
        getValue: () => formatOnOff(drafts[scope].e2ee.enabled),
        valueTone: (v) => onOffTone(v),
        values: () => ["on", "off"],
        onSelectValue: (newValue) => {
          drafts[scope].e2ee.enabled = newValue === "on";
          save("End-to-end encryption");
        },
      },
      {
        id: "failOpenOnUnpinned",
        section: "Security & Transport",
        label: "Fail open when unpinned",
        description: () =>
          "Off (default): require a verified connection. On: allow ordinary HTTPS only on a transient cold-start proof failure, never on a failed trust check.",
        warningNote: () => overrideNote(sources.verify.failOpenOnUnpinned),
        getValue: () => formatOnOff(drafts[scope].verify.failOpenOnUnpinned),
        valueTone: (v) => onOffTone(v, true),
        values: () => ["on", "off"],
        onSelectValue: (newValue) => {
          drafts[scope].verify.failOpenOnUnpinned = newValue === "on";
          save("Fail open when unpinned");
        },
      },
      {
        id: "refreshCatalog",
        section: "Actions",
        label: "Refresh model catalog",
        description: () =>
          "Force-refresh /v1/models now (bypasses the 30m cache window; respects retry cooldown). Shortcut: r",
        getValue: () => formatRefreshActionValue(buildCatalogStatus(state)),
        valueTone: (v) => {
          if (v === "refreshing…") return "accent";
          if (v.startsWith("retry in ")) return "warning";
          return "mdLink";
        },
        onAction: triggerCatalogRefresh,
      },
    ];

    if (billingProfile) {
      items.push({
        id: "billing",
        section: "Actions",
        label: "Billing dashboard",
        description: () => `Open the ${getLabel()} billing page in your browser`,
        getValue: () => "open ↗",
        valueTone: () => "mdLink",
        onAction: () => {
          const url = billingDashboardUrl(billingProfile.consoleUrl);
          openExternalUrl(url);
          setFeedback("success", `Opened ${url}`);
          ctx.ui.notify(`Opened ${url}`, "info");
        },
      });
    }

    const panel = new PhalaSettingsPanel({
      theme,
      getRouteBadge: () => resolveRouteBadge(state),
      getCatalogStatus: () => buildCatalogStatus(state),
      getConfig: () => drafts[scope],
      getBillingStatus: () => billingStatus,
      getKeyPlan: () => ({ show: Boolean(inferenceKey), status: keyPlan }),
      getFeedback: () => feedback,
      items,
      onRefreshShortcut: triggerCatalogRefresh,
      onClose: closePanel,
    });

    return {
      capturesViewportInput: true,
      items: panel.items,
      render(width: number) {
        return panel.render(width);
      },
      handleInput(data: string) {
        panel.handleInput(data);
        requestRender();
      },
      handleMouse(event: TuiMouseEvent) {
        const result = panel.handleMouse(event);
        if (result?.render) requestRender();
        return result;
      },
      invalidate() {
        panel.invalidate();
      },
    };
  });

  if (dirty) await ctx.reload();
}

/** On-request audit: fetch and show the latest (or a given) receipt. Raw
 *  document display — no signature verification (prevention is pinning). */
async function runReceiptCommand(
  ctx: ExtensionCommandContext,
  state: AciRuntimeState,
  args: string,
): Promise<void> {
  const previous = state.connection.lastReceipt;
  const receiptId = args.trim() || previous?.id;
  const endpoint = previous?.id === receiptId ? previous?.endpoint : undefined;
  const apiKey = endpoint?.apiKey || resolveApiKey();
  if (!apiKey) {
    ctx.ui.notify(`${API_KEY_ENV} not set`, "error");
    return;
  }
  if (!receiptId) {
    ctx.ui.notify("No receipt id given and no x-receipt-id seen yet; send a message first or pass an id", "error");
    return;
  }
  const receipt = await fetchReceipt(apiKey, receiptId, { baseUrl: endpoint?.baseUrl ?? state.config.baseUrl });
  if (!receipt) {
    ctx.ui.notify(`Receipt ${receiptId} not found or fetch failed`, "error");
    return;
  }
  ctx.ui.notify(summarizeReceipt(receipt).join("\n"), "info");
}

/** On-request audit: fetch and show an attested session document (raw). */
async function runSessionCommand(
  ctx: ExtensionCommandContext,
  state: AciRuntimeState,
  args: string,
): Promise<void> {
  const apiKey = resolveApiKey();
  if (!apiKey) {
    ctx.ui.notify(`${API_KEY_ENV} not set`, "error");
    return;
  }
  const sessionId = args.trim();
  if (!sessionId) {
    ctx.ui.notify("Usage: /aci-session <session-id>", "error");
    return;
  }
  const session = await fetchSession(apiKey, sessionId, { baseUrl: state.config.baseUrl });
  if (!session) {
    ctx.ui.notify(`Session ${sessionId} not found or fetch failed`, "error");
    return;
  }
  ctx.ui.notify(summarizeSession(session).join("\n"), "info");
}

async function runAttestationCommand(
  ctx: ExtensionCommandContext,
  state: AciRuntimeState,
): Promise<void> {
  const apiKey = resolveApiKey();
  if (!apiKey) {
    ctx.ui.notify(`${API_KEY_ENV} not set`, "error");
    return;
  }
  const primary = state.connection.verifiedPrimary;
  const backup = state.connection.verifiedBackup;
  const detail = state.connection.lastError;
  if (primary || backup) {
    const lines = [
      ...(primary ? ["Primary:", ...formatVerifiedAttestation(primary)] : []),
      ...(backup ? ["Verified backup (eligible models only):", ...formatVerifiedAttestation(backup)] : []),
      ...(detail ? [`Latest primary refresh: ${detail}`] : []),
    ];
    ctx.ui.notify(lines.join("\n"), "info");
    return;
  }
  ctx.ui.notify(detail ? `Phala attestation: ${detail}` : "No verified Phala route yet. Select a Phala model to establish one.", detail ? "warning" : "info");
}

function sessionBranch(ctx: ExtensionCommandContext): unknown[] {
  try {
    const branch = ctx.sessionManager.getBranch();
    if (Array.isArray(branch)) return branch;
  } catch {
    // Fall through to the full entry list.
  }
  try {
    const entries = ctx.sessionManager.getEntries();
    if (Array.isArray(entries)) return entries;
  } catch {
    // Evidence collection is best-effort when the session cannot be read.
  }
  return [];
}

function persistRecordedExchanges(
  pi: ExtensionAPI,
  state: AciRuntimeState,
  ctx: { sessionManager: ExtensionCommandContext["sessionManager"] },
): void {
  let existing: Set<string>;
  try {
    existing = new Set(recordsFromSessionEntries(ctx.sessionManager.getEntries()).map((record) => record.receiptId));
  } catch {
    existing = new Set();
  }
  for (const record of state.connection.recordedExchanges) {
    if (existing.has(record.receiptId)) continue;
    try {
      pi.appendEntry(EVIDENCE_ENTRY_TYPE, record);
      existing.add(record.receiptId);
    } catch {
      // Persistence is best-effort; export can still use in-memory records.
    }
  }
}

function evidenceFilePath(cwd: string, args: string, sessionId?: string): string {
  const trimmed = args.trim();
  if (trimmed) return isAbsolute(trimmed) ? trimmed : join(cwd, trimmed);
  const slug = (sessionId ?? "session").replace(/[^a-zA-Z0-9._-]+/g, "").slice(0, 12) || "session";
  return join(cwd, `aci-chat-evidence-${slug}.json`);
}

async function runEvidenceExportCommand(
  pi: ExtensionAPI,
  ctx: ExtensionCommandContext,
  state: AciRuntimeState,
  args: string,
): Promise<void> {
  persistRecordedExchanges(pi, state, ctx);
  const entries = sessionBranch(ctx);
  const records = mergeEvidenceRecords(
    recordsFromSessionEntries(entries),
    [...state.connection.recordedExchanges],
  );
  const messages = turnsFromSessionEntries(entries);
  const sessionId = ctx.sessionManager.getSessionId();
  const receiptIds = records.map((record) => record.receiptId);

  let bundle = await state.evidenceStore.exportBundle({
    ...(receiptIds.length > 0 ? { receiptIds } : {}),
    conversationSessionId: sessionId,
    messages,
  });

  // Fallback for older session entries that predate eager local capture.
  const capturedIds = new Set(bundle.exchanges.map((ex) => ex.receiptId));
  const missingRecords = records.filter((rec) => !capturedIds.has(rec.receiptId));
  if (missingRecords.length > 0) {
    const apiKey = resolveApiKey();
    if (apiKey) {
      const materialized = await materializeExchanges(missingRecords, apiKey);
      bundle = await buildEvidenceBundle({
        messages,
        exchanges: [...bundle.exchanges, ...materialized.exchanges],
        attestations: bundle.attestations,
        sessions: { ...bundle.sessions, ...materialized.sessions },
        sessionId,
      });
    }
  }

  if (bundle.exchanges.length === 0) {
    ctx.ui.notify("No receipt-bearing Phala turns in this conversation yet; send a message first", "error");
    return;
  }

  const path = evidenceFilePath(ctx.cwd, args, sessionId);
  const body = `${JSON.stringify(bundle, null, 2)}\n`;
  try {
    await writeFile(path, body, { encoding: "utf8" });
  } catch (error: unknown) {
    ctx.ui.notify(`Could not write evidence file: ${(error as Error).message}`, "error");
    return;
  }

  const fetched = bundle.exchanges.filter((exchange) => exchange.receipt).length;
  const missing = bundle.exchanges.length - fetched;
  const attCount = Object.keys(bundle.attestations).length;
  const attCollateral = Object.values(bundle.attestations).filter((a) => a.collateral).length;
  const sessionCount = Object.keys(bundle.sessions).length;
  const lines = [
    `Wrote ${path} (digest-only, no prompt/reply plaintext)`,
    `Exchanges: ${bundle.exchanges.length} (receipts: ${fetched}); attestations: ${attCount} (collateral: ${attCollateral}); sessions: ${sessionCount}`,
    ...(bundle.conversation.hash ? [`Conversation hash (${messages.length} turns): ${bundle.conversation.hash}`] : []),
  ];
  if (missing > 0) {
    lines.push(`${missing} receipt(s) were not captured; offline verification will report incomplete/failed for them`);
  }
  ctx.ui.notify(lines.join("\n"), missing > 0 ? "warning" : "info");
}

async function runEvidenceVerifyCommand(
  ctx: ExtensionCommandContext,
  args: string,
): Promise<void> {
  const sessionId = ctx.sessionManager.getSessionId();
  const path = evidenceFilePath(ctx.cwd, args, sessionId);
  let raw: string;
  try {
    raw = await readFile(path, "utf8");
  } catch {
    ctx.ui.notify(`Evidence file not found: ${path}`, "error");
    return;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    ctx.ui.notify(`Evidence file is not valid JSON: ${path}`, "error");
    return;
  }
  if (!parseChatEvidenceBundle(parsed)) {
    ctx.ui.notify(`File is not an ${EVIDENCE_FORMAT} digest-only bundle`, "error");
    return;
  }
  const history = turnsFromSessionEntries(sessionBranch(ctx));
  const result = await verifyChatEvidence(parsed, history.length > 0 ? { history } : {});
  const level = result.status === "pass" ? "info" : result.status === "incomplete" ? "warning" : "error";
  ctx.ui.notify(summarizeEvidenceVerification(result).join("\n"), level);
}

export interface CreateProviderOptions {
  /** Optional caller-managed EvidenceStore (for multi-tenant / SDK isolation). */
  evidenceStore?: EvidenceStore;
}

/**
 * Create the provider extension for the given brand profile (and optional
 * runtime config patch). The neutral default profile ("aci") is used when no
 * profile is supplied; branded shells pass their own identity.
 */
export function createProvider(
  profileOverride?: Partial<ProviderProfile>,
  overrides?: AciCloudConfigPatch,
  providerOptions?: CreateProviderOptions,
): ExtensionFactory {
  applyProviderProfile(profileOverride);
  return async (pi: ExtensionAPI) => {
    const cwd = process.cwd();
    const config = loadAciCloudConfig(
      { cwd, home: os.homedir(), includeProject: false },
      overrides,
    );
    const apiKey = resolveApiKey();
    const ownsEvidenceStore = !providerOptions?.evidenceStore;
    const evidenceStore = providerOptions?.evidenceStore ?? new EvidenceStore({
      storeDir: join(getAgentDir(), "evidence", PROVIDER_ID),
    });
    setActiveEvidenceStore(evidenceStore);
    const connection = new PhalaInferenceRouter({ evidenceStore });
    const catalog = new PhalaModelCatalog(join(getAgentDir(), "cache", "aci-models", PROVIDER_ID), (raw) => {
      if (state.piRefreshDepth > 0) return;
      state.rawModels = raw;
      registerAciProvider(pi, state);
    });
    const state: AciRuntimeState = {
      cwd,
      config,
      projectTrusted: false,
      rawModels: catalog.configure(config.baseUrl, apiKey),
      connection,
      evidenceStore,
      catalog,
      piRefreshDepth: 0,
      overrides,
    };
    connection.configure(routingConfig(config, apiKey));
    registerAciProvider(pi, state);

    pi.on("session_start", (_event, ctx) => {
      state.registry = ctx.modelRegistry;
      state.notify = ctx.hasUI ? (message, level) => ctx.ui.notify(message, level) : undefined;
      state.connection.clearRecordedExchanges();
      try {
        state.connection.setConversationSessionId(ctx.sessionManager?.getSessionId?.());
      } catch {
        state.connection.setConversationSessionId(undefined);
      }
      const projectTrusted = isAciProjectConfigApproved(ctx);
      reloadEffectiveConfig(state, ctx.cwd, projectTrusted);
      syncProviderUse(pi, state, ctx.model);
      registerAciProvider(pi, state);
    });
    pi.on("model_select", (event) => {
      syncProviderUse(pi, state, event.model);
    });
    pi.on("agent_end", (_event, ctx) => {
      persistRecordedExchanges(pi, state, ctx);
    });
    pi.on("session_shutdown", () => {
      state.catalog.dispose();
      state.connection.close();
      clearActiveEvidenceStore(state.evidenceStore);
      if (ownsEvidenceStore) state.evidenceStore.close();
    });

    const settingsCommand = `${PROVIDER_ID}-settings`;
    pi.registerCommand(settingsCommand, {
      description: `Configure ${getLabel()} (models, thinking, TLS pinning, E2EE, billing)`,
      handler: async (_args, ctx) => {
        if (ctx.mode !== "tui") {
          ctx.ui.notify(`${settingsCommand} requires TUI mode`, "error");
          return;
        }
        await openSettingsMenu(pi, ctx, state);
      },
    });

    pi.registerCommand("attestation", {
      description: "Show the cached/current attestation report status",
      handler: async (_args, ctx) => {
        await runAttestationCommand(ctx, state);
      },
    });

    pi.registerCommand("aci-receipt", {
      description: "Show the latest (or a given) receipt as an audit trail (no verification)",
      handler: async (args, ctx) => {
        await runReceiptCommand(ctx, state, args ?? "");
      },
    });

    pi.registerCommand("aci-session", {
      description: "Show an attested session document (audit trail)",
      handler: async (args, ctx) => {
        await runSessionCommand(ctx, state, args ?? "");
      },
    });

    pi.registerCommand("aci-evidence", {
      description: "Export receipts and attested identity bound to this chat history",
      handler: async (args, ctx) => {
        await runEvidenceExportCommand(pi, ctx, state, args ?? "");
      },
    });

    pi.registerCommand("aci-evidence-verify", {
      description: "Verify an exported chat-evidence bundle against this chat history",
      handler: async (args, ctx) => {
        await runEvidenceVerifyCommand(ctx, args ?? "");
      },
    });
  };
}

export default createProvider();

export { PROVIDER_ID, PROVIDER_VERSION };
export { profile as getProviderProfile } from "./src/profile.ts";
export { loadAciCloudConfig } from "./src/config.ts";
export { discoverAciModels, mapAciServerModel, inferThinkingFormat } from "./src/models.ts";
export {
  billingDashboardUrl,
  clearBillingCache,
  clearSelfCreditsCache,
  clearSelfUsageCache,
  fetchBillingSnapshot,
  fetchSelfAccount,
  fetchSelfCredits,
  fetchSelfUsage,
  formatCount,
  formatUsd,
  todayWindow,
  type BillingBalance,
  type BillingSnapshot,
  type DailyUsageSummary,
  type KeyPlan,
  type SelfAccount,
  type SelfCredits,
} from "./src/billing.ts";
export { openExternalUrl } from "./src/open-url.ts";
// On-demand audit helpers for consumers. Live prevention is pinning; exported
// chat evidence is verified later with verifyChatEvidence.
export {
  fetchReceipt,
  fetchSession,
  summarizeReceipt,
  summarizeSession,
} from "./src/aci-connection.ts";
export {
  DEFAULT_RETENTION_MS,
  EVIDENCE_ENTRY_TYPE,
  EVIDENCE_FORMAT,
  buildEvidenceBundle,
  hashConversation,
  hashRequestBody,
  materializeExchanges,
  parseChatEvidenceBundle,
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
} from "./src/chat-evidence.ts";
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
} from "./src/evidence-store.ts";
export {
  PhalaInferenceRouter,
  PhalaRequestBlocked,
  type InferenceEndpoint,
  type InferenceRoutingConfig,
  type VerifiedRouteInfo,
} from "./src/inference-router.ts";
export {
  type AttestationReport,
  type ReportVerification,
  type WorkloadKeyset,
  verifyReportBinding,
} from "@phala/aci-verifier";
