// Settings UI helpers for the <provider-id>-settings command. Pure formatting
// and theme adapters; the interactive SettingsList wiring lives in index.ts.

import os from "node:os";
import { relative } from "node:path";
import type { Theme } from "@earendil-works/pi-coding-agent";
import type { SettingsListTheme } from "@earendil-works/pi-tui";

import {
  type AciCloudConfig,
  getGlobalAciCloudConfigPath,
  getProjectAciCloudConfigPath,
} from "./config.ts";
import { formatCount, formatUsd, type KeyPlan } from "./billing.ts";
import { PROVIDER_VERSION } from "./constants.ts";
import { profile } from "./profile.ts";

export type AciConfigScope = "project" | "home";

export const THINKING_FORMAT_VALUES = ["auto", "openrouter", "openai", "qwen", "off"] as const;
export const BOOLEAN_VALUES = ["true", "false"] as const;

export function buildSettingsTheme(theme: Theme): SettingsListTheme {
  return {
    label: (text: string, selected: boolean) => (selected ? theme.fg("accent", text) : text),
    value: (text: string, selected: boolean) =>
      selected ? theme.bold(theme.fg("accent", text)) : theme.fg("muted", text),
    description: (text: string) => theme.fg("dim", text),
    cursor: theme.fg("accent", "> "),
    hint: (text: string) => theme.fg("dim", text),
  };
}

export function homeRelative(filePath: string, home = os.homedir()): string {
  const normalizedHome = home.replace(/[\\/]+$/, "");
  if (filePath === normalizedHome) return "~";
  const slashPrefix = `${normalizedHome}/`;
  if (filePath.startsWith(slashPrefix)) return `~/${filePath.slice(slashPrefix.length)}`;
  const backslashPrefix = `${normalizedHome}\\`;
  if (filePath.startsWith(backslashPrefix)) return `~\\${filePath.slice(backslashPrefix.length)}`;
  return filePath;
}

export function formatScopeDescription(
  scope: AciConfigScope,
  cwd: string,
  home = os.homedir(),
): string {
  const filePath =
    scope === "project" ? getProjectAciCloudConfigPath(cwd) : getGlobalAciCloudConfigPath(home);
  const displayPath = scope === "home" ? homeRelative(filePath, home) : relative(cwd, filePath);
  return `Writes to the ${scope} config file: ${displayPath}`;
}

export function formatBoolean(value: boolean): string {
  return value ? "true" : "false";
}

export function settingsTitle(): string {
  return `${profile().label} settings (provider v${PROVIDER_VERSION})`;
}

export function modelRegistrationSummary(config: AciCloudConfig): string {
  const tee = config.models.isTeeOnly ? "TEE-only" : "all models";
  const allow = config.models.allowlist?.length
    ? `, allowlist: ${config.models.allowlist.length}`
    : "";
  return `Models: ${tee}${allow} | thinking: ${config.models.thinkingFormat}`;
}

export function verifySummary(config: AciCloudConfig): string {
  const compose = config.verify.acceptedComposeHashes?.length
    ? `, compose-pins: ${config.verify.acceptedComposeHashes.length}`
    : "";
  return `Pin: ${config.pinning.enabled ? "required" : "disabled"}, ` +
    `E2EE: ${config.e2ee.enabled ? "enabled" : "disabled"}, ` +
    `fail-open-unpinned ${formatBoolean(config.verify.failOpenOnUnpinned)}${compose}`;
}

/** Live auth + catalog snapshot shown in the settings summary line. */
export interface CatalogStatus {
  /** A usable API key resolves right now. */
  authenticated: boolean;
  /** Human-readable credential source ("none" when unauthenticated). */
  authSource: string;
  /** Registered chat models. */
  chatCount: number;
  /** Registered classifier (decision) models. */
  classifierCount: number;
  /** True when the profile fallback catalog is shown instead of the live one. */
  fallback: boolean;
  /** Timestamp (ms) of the last successful catalog fetch or 304 validation. */
  checkedAt?: number;
  /** True while a catalog refresh request is currently in flight. */
  refreshing?: boolean;
  /** Latest refresh error message when the last attempt failed. */
  lastError?: string;
  /** Timestamp (ms) when the next retry is allowed after a failure cooldown. */
  nextRetryAt?: number;
  /** Optional clock override for deterministic formatting in tests. */
  now?: number;
}

/** Local "MM-DD HH:MM". */
function localDateTime(d: Date): string {
  const pad = (v: number) => String(v).padStart(2, "0");
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatCatalogTimestamp(timestamp: number, now = Date.now()): string {
  const ageMs = Math.max(0, now - timestamp);
  let relative: string;
  if (ageMs < 60_000) {
    relative = "just now";
  } else if (ageMs < 60 * 60_000) {
    relative = `${Math.floor(ageMs / 60_000)}m ago`;
  } else if (ageMs < 24 * 60 * 60_000) {
    relative = `${Math.floor(ageMs / (60 * 60_000))}h ago`;
  } else {
    relative = `${Math.floor(ageMs / (24 * 60 * 60_000))}d ago`;
  }

  const d = new Date(timestamp);
  const n = new Date(now);
  const sameDay =
    d.getFullYear() === n.getFullYear() &&
    d.getMonth() === n.getMonth() &&
    d.getDate() === n.getDate();
  const clock = sameDay ? localDateTime(d).slice(6) : localDateTime(d);
  return `${relative}, ${clock}`;
}

export function formatRetryDelay(nextRetryAt: number, now = Date.now()): string {
  const remainingMs = Math.max(0, nextRetryAt - now);
  if (remainingMs < 60_000) {
    return `${Math.max(1, Math.ceil(remainingMs / 1000))}s`;
  }
  return `${Math.ceil(remainingMs / 60_000)}m`;
}

export function catalogSummaryLines(status: CatalogStatus): string[] {
  const plural = (n: number) => `model${n === 1 ? "" : "s"}`;
  const catalog = status.fallback
    ? `fallback (${status.chatCount} ${plural(status.chatCount)})`
    : `${status.chatCount} chat ${plural(status.chatCount)}`;
  const decisions =
    status.classifierCount > 0
      ? `${status.classifierCount} decision ${plural(status.classifierCount)}`
      : "no decision models";
  const now = status.now ?? Date.now();
  let note: string;
  if (status.refreshing) {
    note = status.checkedAt !== undefined
      ? `refreshing… (last ${formatCatalogTimestamp(status.checkedAt, now)})`
      : "refreshing…";
  } else {
    note = status.checkedAt !== undefined
      ? `refreshed ${formatCatalogTimestamp(status.checkedAt, now)}`
      : "not yet refreshed";
    if (status.lastError) {
      note += status.nextRetryAt !== undefined && status.nextRetryAt > now
        ? `; last failed (retry in ${formatRetryDelay(status.nextRetryAt, now)})`
        : "; last failed";
    }
  }
  const auth = status.authenticated ? status.authSource : `none (${status.authSource})`;
  return [
    `Catalog: ${catalog}, ${decisions}`,
    `Catalog sync: ${note}`,
    `Auth: ${auth}`,
  ];
}

export function catalogSummary(status: CatalogStatus): string {
  return catalogSummaryLines(status).join(" | ");
}

/** Live billing/usage snapshot shown in the settings summary. */
export interface BillingLineStatus {
  /** A console API token resolved from config/env. */
  tokenPresent: boolean;
  /** Env var name for the token (used in the not-configured hint). */
  apiKeyEnv: string;
  /** Fetch in flight. */
  loading: boolean;
  usage?: { totalRequests: number; totalTokens: number; totalCost: string };
  balance?: { balance: string; grantedBalance?: string };
  /** Balance read via the Bearer self endpoint (inference-key auth) when no
   *  console token is configured. Usage still requires the console token. */
  oauthBalance?: { balance: string; grantedBalance?: string };
  /** Endpoint names that failed (partial data may still be shown). */
  failed: string[];
}

function isZeroDecimal(raw: string | undefined): boolean {
  return raw === undefined || /^-?0+(\.0+)?$/.test(raw);
}

export function billingSummary(status: BillingLineStatus): string {
  if (status.loading) return "Billing: loading usage & balance…";
  const balance = status.balance ?? status.oauthBalance;
  if (!status.usage && !balance) {
    if (status.tokenPresent) {
      return `Billing: unavailable (${status.failed.join(", ") || "request failed"})`;
    }
    // No console token and the Bearer (inference-key) path produced nothing.
    return `Billing: set ${status.apiKeyEnv} (console Settings → API Keys) to see usage & balance`;
  }
  const parts: string[] = [];
  if (status.usage) {
    parts.push(
      `today ${formatCount(status.usage.totalRequests)} req, ` +
        `${formatCount(status.usage.totalTokens)} tok, ${formatUsd(status.usage.totalCost)}`,
    );
  }
  if (balance) {
    // Granted credits cannot pay for inference; show them as an aside, not
    // summed into the spendable balance.
    const granted = isZeroDecimal(balance.grantedBalance)
      ? ""
      : ` (+${formatUsd(balance.grantedBalance)} granted)`;
    parts.push(`balance ${formatUsd(balance.balance)}${granted}`);
  }
  const degraded = status.failed.length > 0 ? ` | unavailable: ${status.failed.join(", ")}` : "";
  return `Billing: ${parts.join(" | ")}${degraded}`;
}

/** What the key pays with, without figures that go stale. */
export function keyFundingLabel(plan: KeyPlan | undefined): string {
  if (plan?.funding === "credits") return "balance";
  if (plan?.funding === "subscription") return plan.planName ? `${plan.planName} plan` : "plan";
  return "unknown";
}

function overflowLabel(plan: KeyPlan): string {
  if (plan.overflowToCredits === undefined) return "beyond plan: unknown";
  return `beyond plan: ${plan.overflowToCredits ? "balance" : "stops"}`;
}

/** Settings lines for the inference key's funding. `undefined` = lookup failed. */
export function keyPlanLines(status: "loading" | KeyPlan | undefined): string[] {
  if (status === "loading") return ["Key pays with: loading…"];
  const parts = [`Key pays with: ${keyFundingLabel(status)}`];
  if (status?.funding === "credits") {
    const hint = profile().billing?.planHints?.switchToPlan;
    return hint ? [parts[0], hint] : parts;
  }
  if (status?.funding === "subscription") {
    if (status.inactive) {
      parts.push("not active, requests are refused");
    } else {
      const used = status.usedPercent === undefined ? "usage unknown" : `${status.usedPercent}% used`;
      const reset = status.resetsAt === undefined ? "" : `, resets ${localDateTime(new Date(status.resetsAt))}`;
      parts.push(used + reset, overflowLabel(status));
    }
  }
  return [parts.join(" | ")];
}

/** One-time notice after login. */
export function loginFundingNotice(plan: KeyPlan | undefined): string {
  const { label, providerId } = profile();
  const parts = [`Logged in to ${label}. This key pays with: ${keyFundingLabel(plan)}`];
  if (plan?.funding === "subscription") {
    parts.push(plan.inactive ? "not active, requests are refused" : overflowLabel(plan));
  }
  return `${parts.join(" | ")}. See /${providerId}-settings for the current state.`;
}
