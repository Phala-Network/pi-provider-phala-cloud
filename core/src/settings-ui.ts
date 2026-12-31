// Settings UI helpers and interactive TUI panel for the <provider-id>-settings
// command. Uses only theme.fg / theme.bold and @earendil-works/pi-tui primitives.

import os from "node:os";
import { relative } from "node:path";
import type { Theme } from "@earendil-works/pi-coding-agent";
import {
  type Component,
  Key,
  type SelectItem,
  SelectList,
  type SelectListTheme,
  type SettingsListTheme,
  type TuiMouseEvent,
  type TuiMouseEventResult,
  getKeybindings,
  matchesKey,
  truncateToWidth,
  visibleWidth,
  wrapTextWithAnsi,
} from "@earendil-works/pi-tui";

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

export const THINKING_FORMAT_OPTIONS: readonly SelectItem[] = [
  {
    value: "auto",
    label: "auto",
    description: "Derive from /v1/models metadata (recommended)",
  },
  {
    value: "openrouter",
    label: "openrouter",
    description: "Send canonical reasoning: { effort } object",
  },
  {
    value: "openai",
    label: "openai",
    description: "Send OpenAI reasoning_effort parameter",
  },
  {
    value: "qwen",
    label: "qwen",
    description: "Send Qwen enable_thinking boolean flag",
  },
  {
    value: "off",
    label: "off",
    description: "Disable reasoning parameters",
  },
];

export function buildSettingsTheme(theme: Theme): SettingsListTheme {
  return {
    label: (text: string, selected: boolean) => (selected ? theme.fg("accent", text) : text),
    value: (text: string, selected: boolean) => {
      if (selected) return theme.bold(theme.fg("accent", text));
      const trimmed = text.trim();
      if (trimmed === "on") return theme.fg("success", text);
      if (trimmed === "off") return theme.fg("dim", text);
      if (trimmed === "refreshing…") return theme.fg("accent", text);
      if (trimmed.startsWith("retry in ")) return theme.fg("warning", text);
      if (trimmed.endsWith("↗") || trimmed.endsWith("↻")) return theme.fg("mdLink", text);
      return theme.fg("muted", text);
    },
    description: (text: string) => theme.fg("dim", text),
    cursor: theme.fg("accent", "→ "),
    hint: (text: string) => theme.fg("dim", text),
  };
}

export function buildSelectTheme(theme: Theme): SelectListTheme {
  return {
    selectedPrefix: (text: string) => theme.fg("accent", text),
    selectedText: (text: string) => theme.bold(theme.fg("accent", text)),
    description: (text: string) => theme.fg("muted", text),
    scrollInfo: (text: string) => theme.fg("muted", text),
    noMatch: (text: string) => theme.fg("muted", text),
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

export function formatScopePath(
  scope: AciConfigScope,
  cwd: string,
  home = os.homedir(),
): string {
  const filePath =
    scope === "project" ? getProjectAciCloudConfigPath(cwd) : getGlobalAciCloudConfigPath(home);
  return scope === "home" ? homeRelative(filePath, home) : relative(cwd, filePath);
}

export function formatScopeDescription(
  scope: AciConfigScope,
  cwd: string,
  home = os.homedir(),
): string {
  return `Writes to the ${scope} config file: ${formatScopePath(scope, cwd, home)}`;
}

export function formatBoolean(value: boolean): string {
  return value ? "true" : "false";
}

export function formatOnOff(value: boolean): string {
  return value ? "on" : "off";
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
  let relativeAge: string;
  if (ageMs < 60_000) {
    relativeAge = "just now";
  } else if (ageMs < 60 * 60_000) {
    relativeAge = `${Math.floor(ageMs / 60_000)}m ago`;
  } else if (ageMs < 24 * 60 * 60_000) {
    relativeAge = `${Math.floor(ageMs / (60 * 60_000))}h ago`;
  } else {
    relativeAge = `${Math.floor(ageMs / (24 * 60 * 60_000))}d ago`;
  }

  const d = new Date(timestamp);
  const n = new Date(now);
  const sameDay =
    d.getFullYear() === n.getFullYear() &&
    d.getMonth() === n.getMonth() &&
    d.getDate() === n.getDate();
  const clock = sameDay ? localDateTime(d).slice(6) : localDateTime(d);
  return `${relativeAge}, ${clock}`;
}

export function formatRetryDelay(nextRetryAt: number, now = Date.now()): string {
  const remainingMs = Math.max(0, nextRetryAt - now);
  if (remainingMs < 60_000) {
    return `${Math.max(1, Math.ceil(remainingMs / 1000))}s`;
  }
  return `${Math.ceil(remainingMs / 60_000)}m`;
}

export function formatRefreshActionValue(status: CatalogStatus): string {
  const now = status.now ?? Date.now();
  if (status.refreshing) return "refreshing…";
  if (status.lastError && status.nextRetryAt !== undefined && status.nextRetryAt > now) {
    return `retry in ${formatRetryDelay(status.nextRetryAt, now)}`;
  }
  return "refresh ↻";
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

// ---------------------------------------------------------------------------
// Interactive TUI Settings Panel
// ---------------------------------------------------------------------------

export type RouteBadgeStatus =
  | "pinned"
  | "e2ee"
  | "backup"
  | "unpinned"
  | "blocked"
  | "plain"
  | "standby";

export interface SettingsFeedback {
  tone: "info" | "success" | "warning" | "error";
  text: string;
}

export interface SettingsPanelItem {
  id: string;
  section: string;
  label: string;
  description: () => string;
  /** Optional warning note shown under the description (e.g. env override). */
  warningNote?: () => string | undefined;
  /** Current value string shown on the right column. */
  getValue: () => string;
  /** Optional suffix indicator shown after the value (e.g. " ▸" for submenu). */
  valueSuffix?: string;
  /** Semantic tone for the value when unselected. */
  valueTone?: (value: string) => "success" | "warning" | "error" | "accent" | "muted" | "dim" | "mdLink";
  /** Values to cycle with Enter/Space or Left/Right. */
  values?: () => readonly string[];
  /** Triggered when a value changes via cycling or submenu selection. */
  onSelectValue?: (newValue: string) => void;
  /** Triggered when an action item is activated. */
  onAction?: () => void;
  /** Optional submenu shown when activating this item with Enter/Space. */
  submenu?: {
    title: string;
    subtitle?: string;
    options: () => readonly SelectItem[];
  };
}

export interface SettingsPanelOptions {
  theme: Theme;
  getRouteBadge: () => RouteBadgeStatus;
  getCatalogStatus: () => CatalogStatus;
  getConfig: () => AciCloudConfig;
  getBillingStatus: () => BillingLineStatus | undefined;
  getKeyPlan: () => { show: boolean; status: "loading" | KeyPlan | undefined };
  getFeedback: () => SettingsFeedback | undefined;
  items: SettingsPanelItem[];
  onRefreshShortcut?: () => void;
  onClose: () => void;
}

export function formatRouteBadge(status: RouteBadgeStatus, theme: Theme): string {
  switch (status) {
    case "pinned":
      return theme.fg("success", "● pinned");
    case "e2ee":
      return theme.fg("success", "● e2ee");
    case "backup":
      return theme.fg("warning", "● backup");
    case "unpinned":
      return theme.fg("warning", "▲ unpinned");
    case "blocked":
      return theme.fg("error", "✕ blocked");
    case "plain":
      return theme.fg("muted", "○ plain HTTPS");
    case "standby":
      return theme.fg("dim", "○ standby");
  }
}

function styledFeedback(feedback: SettingsFeedback, theme: Theme): string {
  switch (feedback.tone) {
    case "success":
      return theme.fg("success", `✓ ${feedback.text}`);
    case "warning":
      return theme.fg("warning", `⚠ ${feedback.text}`);
    case "error":
      return theme.fg("error", `✕ ${feedback.text}`);
    case "info":
      return theme.fg("accent", `↻ ${feedback.text}`);
  }
}

function styledKeyPlanLines(status: "loading" | KeyPlan | undefined, theme: Theme): string[] {
  const raw = keyPlanLines(status);
  return raw.map((line, index) => {
    if (index > 0) return theme.fg("dim", line);
    const prefix = "Key pays with: ";
    if (!line.startsWith(prefix)) return theme.fg("muted", line);
    const rest = line.slice(prefix.length);
    let styledRest: string;
    if (status === "loading") {
      styledRest = theme.fg("dim", rest);
    } else if (status === undefined) {
      styledRest = theme.fg("warning", rest);
    } else if (status.funding === "subscription" && status.inactive) {
      styledRest = theme.fg("error", rest);
    } else {
      styledRest = rest;
    }
    return `${theme.fg("muted", prefix)}${styledRest}`;
  });
}

function styledBillingValue(status: BillingLineStatus, theme: Theme): string {
  const raw = billingSummary(status);
  const prefix = "Billing: ";
  const rest = raw.startsWith(prefix) ? raw.slice(prefix.length) : raw;
  if (status.loading) return theme.fg("dim", rest);
  if (!status.usage && !status.balance && !status.oauthBalance) {
    return theme.fg(status.tokenPresent ? "warning" : "dim", rest);
  }
  const unavailableIdx = rest.indexOf(" | unavailable:");
  if (unavailableIdx !== -1) {
    return `${rest.slice(0, unavailableIdx)}${theme.fg("warning", rest.slice(unavailableIdx))}`;
  }
  return rest;
}

export class PhalaSettingsPanel implements Component {
  readonly capturesViewportInput = true;
  private selectedIndex = 0;
  private mousePressedIndex: number | undefined;
  private itemRowMap = new Map<number, number>();
  private submenu: {
    item: SettingsPanelItem;
    list: SelectList;
    listStartRow: number;
  } | null = null;
  private readonly opts: SettingsPanelOptions;

  constructor(opts: SettingsPanelOptions) {
    this.opts = opts;
  }

  get items(): SettingsPanelItem[] {
    return this.opts.items;
  }

  getSelectedIndex(): number {
    return this.selectedIndex;
  }

  isSubmenuOpen(): boolean {
    return this.submenu !== null;
  }

  invalidate(): void {
    this.submenu?.list.invalidate();
  }

  render(width: number): string[] {
    const safeWidth = Math.max(20, width);
    const { theme } = this.opts;
    const divider = theme.fg("border", "─".repeat(safeWidth));
    const subtleDivider = theme.fg("borderMuted", "─".repeat(safeWidth));

    const lines: string[] = [];
    lines.push(divider);

    // Header: title on left, live route status badge on right
    const titleText = `  ${theme.fg("accent", theme.bold(settingsTitle()))}`;
    const badgeText = `${formatRouteBadge(this.opts.getRouteBadge(), theme)}  `;
    const titleWidth = visibleWidth(titleText);
    const badgeWidth = visibleWidth(badgeText);
    if (titleWidth + badgeWidth + 2 <= safeWidth) {
      const gap = " ".repeat(safeWidth - titleWidth - badgeWidth);
      lines.push(titleText + gap + badgeText);
    } else {
      lines.push(truncateToWidth(titleText, safeWidth));
      lines.push(truncateToWidth(`  ${badgeText.trim()}`, safeWidth));
    }

    lines.push(subtleDivider);

    // Status block (15-char label column aligns cleanly with "Key pays with: ")
    const catalogStatus = this.opts.getCatalogStatus();
    const config = this.opts.getConfig();
    const labelWidth = 15;
    const statusRow = (label: string, value: string) =>
      truncateToWidth(
        `  ${theme.fg("muted", label.padEnd(labelWidth))}${value}`,
        safeWidth,
      );

    const authDisplay = catalogStatus.authenticated
      ? catalogStatus.authSource
      : catalogStatus.authSource === "none"
        ? theme.fg("warning", `not signed in (run /login ${profile().providerId})`)
        : theme.fg("warning", catalogStatus.authSource);
    lines.push(statusRow("Auth", authDisplay));

    const plural = (n: number) => `model${n === 1 ? "" : "s"}`;
    const catalogCounts = catalogStatus.fallback
      ? `${theme.fg("warning", `fallback (${catalogStatus.chatCount} ${plural(catalogStatus.chatCount)})`)}`
      : `${catalogStatus.chatCount} chat ${plural(catalogStatus.chatCount)}`;
    const decisionCounts = catalogStatus.classifierCount > 0
      ? `, ${catalogStatus.classifierCount} decision ${plural(catalogStatus.classifierCount)}`
      : "";
    lines.push(statusRow("Catalog", `${catalogCounts}${decisionCounts}`));

    const now = catalogStatus.now ?? Date.now();
    let syncText: string;
    if (catalogStatus.refreshing) {
      const last = catalogStatus.checkedAt !== undefined
        ? ` (last ${formatCatalogTimestamp(catalogStatus.checkedAt, now)})`
        : "";
      syncText = theme.fg("accent", `refreshing…${last}`);
    } else {
      const base = catalogStatus.checkedAt !== undefined
        ? theme.fg("muted", `refreshed ${formatCatalogTimestamp(catalogStatus.checkedAt, now)}`)
        : theme.fg("dim", "not yet refreshed");
      if (catalogStatus.lastError) {
        const failPart = catalogStatus.nextRetryAt !== undefined && catalogStatus.nextRetryAt > now
          ? `; last failed (retry in ${formatRetryDelay(catalogStatus.nextRetryAt, now)})`
          : "; last failed";
        syncText = `${base}${theme.fg("warning", failPart)}`;
      } else {
        syncText = base;
      }
    }
    lines.push(statusRow("Catalog sync", syncText));

    const policyNotes: string[] = [];
    if (config.models.allowlist?.length) {
      policyNotes.push(`allowlist: ${config.models.allowlist.length}`);
    }
    if (config.verify.acceptedComposeHashes?.length) {
      policyNotes.push(`compose-pins: ${config.verify.acceptedComposeHashes.length}`);
    }
    if (policyNotes.length > 0) {
      lines.push(statusRow("Policy", theme.fg("muted", policyNotes.join(" · "))));
    }

    const billing = this.opts.getBillingStatus();
    if (billing) {
      lines.push(statusRow("Billing", styledBillingValue(billing, theme)));
    }

    const keyPlan = this.opts.getKeyPlan();
    if (keyPlan.show) {
      for (const line of styledKeyPlanLines(keyPlan.status, theme)) {
        lines.push(truncateToWidth(`  ${line}`, safeWidth));
      }
    }

    lines.push(subtleDivider);

    this.itemRowMap.clear();

    if (this.submenu) {
      const { item, list } = this.submenu;
      lines.push(truncateToWidth(`  ${theme.fg("accent", theme.bold(item.submenu?.title ?? item.label))}`, safeWidth));
      if (item.submenu?.subtitle) {
        lines.push(truncateToWidth(`  ${theme.fg("muted", item.submenu.subtitle)}`, safeWidth));
      }
      lines.push("");
      this.submenu.listStartRow = lines.length;
      const listLines = list.render(Math.max(10, safeWidth - 2));
      for (const l of listLines) {
        lines.push(truncateToWidth(`  ${l}`, safeWidth));
      }
      lines.push("");
      lines.push(truncateToWidth(`  ${theme.fg("dim", "↑/↓ move · Enter select · Esc back")}`, safeWidth));
      lines.push(divider);
      return lines;
    }

    // Main grouped settings list
    const items = this.opts.items;
    const maxLabelWidth = Math.min(30, Math.max(...items.map((item) => visibleWidth(item.label))));
    let currentSection = "";

    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      if (item.section !== currentSection) {
        if (currentSection !== "") lines.push("");
        currentSection = item.section;
        lines.push(truncateToWidth(`  ${theme.fg("muted", theme.bold(currentSection))}`, safeWidth));
      }

      const isSelected = i === this.selectedIndex;
      const prefix = isSelected ? `  ${theme.fg("accent", "→ ")}` : "    ";
      const labelPadded = item.label + " ".repeat(Math.max(0, maxLabelWidth - visibleWidth(item.label)));
      const labelText = isSelected ? theme.fg("accent", labelPadded) : labelPadded;
      const rawValue = item.getValue();
      const displayValue = item.valueSuffix ? `${rawValue}${item.valueSuffix}` : rawValue;
      const usedWidth = visibleWidth(prefix) + maxLabelWidth + 2;
      const valueMaxWidth = Math.max(4, safeWidth - usedWidth - 2);
      const clippedValue = truncateToWidth(displayValue, valueMaxWidth, "");

      let valueText: string;
      if (isSelected) {
        valueText = theme.bold(theme.fg("accent", clippedValue));
      } else {
        const tone = item.valueTone?.(rawValue) ?? "muted";
        valueText = theme.fg(tone, clippedValue);
      }

      this.itemRowMap.set(lines.length, i);
      lines.push(truncateToWidth(`${prefix}${labelText}  ${valueText}`, safeWidth));
    }

    // Selected item description + optional warning note
    const selectedItem = items[this.selectedIndex];
    if (selectedItem) {
      const desc = selectedItem.description();
      const warn = selectedItem.warningNote?.();
      if (desc || warn) lines.push("");
      if (desc) {
        for (const line of wrapTextWithAnsi(desc, Math.max(10, safeWidth - 4))) {
          lines.push(theme.fg("dim", `  ${line}`));
        }
      }
      if (warn) {
        for (const line of wrapTextWithAnsi(warn, Math.max(10, safeWidth - 4))) {
          lines.push(theme.fg("warning", `  ${line}`));
        }
      }
    }

    // Inline feedback line (when present)
    const feedback = this.opts.getFeedback();
    if (feedback) {
      lines.push("");
      lines.push(truncateToWidth(`  ${styledFeedback(feedback, theme)}`, safeWidth));
    }

    // Footer keybinding hint
    lines.push("");
    const refreshHint = this.opts.onRefreshShortcut ? " · r refresh" : "";
    lines.push(
      truncateToWidth(
        `  ${theme.fg("dim", `↑/↓ move · Enter/Space/←/→ change${refreshHint} · Esc/q close`)}`,
        safeWidth,
      ),
    );
    lines.push(divider);
    return lines;
  }

  handleInput(data: string): void {
    if (this.submenu) {
      this.submenu.list.handleInput(data);
      return;
    }

    const kb = getKeybindings();
    const count = this.opts.items.length;
    if (count === 0) {
      if (kb.matches(data, "tui.select.cancel") || data === "q") this.opts.onClose();
      return;
    }

    if (kb.matches(data, "tui.select.up") || data === "k") {
      this.selectedIndex = this.selectedIndex === 0 ? count - 1 : this.selectedIndex - 1;
      return;
    }
    if (kb.matches(data, "tui.select.down") || data === "j") {
      this.selectedIndex = this.selectedIndex === count - 1 ? 0 : this.selectedIndex + 1;
      return;
    }
    if (matchesKey(data, Key.home) || kb.matches(data, "tui.select.pageUp")) {
      this.selectedIndex = 0;
      return;
    }
    if (matchesKey(data, Key.end) || kb.matches(data, "tui.select.pageDown")) {
      this.selectedIndex = count - 1;
      return;
    }
    if (matchesKey(data, Key.right) || data === "l") {
      this.stepSelected(1);
      return;
    }
    if (matchesKey(data, Key.left) || data === "h") {
      this.stepSelected(-1);
      return;
    }
    if (kb.matches(data, "tui.select.confirm") || data === " ") {
      this.activateSelected();
      return;
    }
    if (data === "r" && this.opts.onRefreshShortcut) {
      this.opts.onRefreshShortcut();
      return;
    }
    if (kb.matches(data, "tui.select.cancel") || data === "q") {
      this.opts.onClose();
    }
  }

  handleMouse(event: TuiMouseEvent): TuiMouseEventResult | undefined {
    if (this.submenu) {
      const localY = event.y - this.submenu.listStartRow;
      if (localY < 0) return undefined;
      const result = this.submenu.list.handleMouse?.({
        ...event,
        x: Math.max(0, event.x - 2),
        y: localY,
      });
      return result ? { ...result, focus: true } : undefined;
    }

    const count = this.opts.items.length;
    if (count === 0) return undefined;

    if (event.type === "wheel" && event.wheelDelta) {
      const delta = event.wheelDelta < 0 ? -1 : 1;
      const prev = this.selectedIndex;
      this.selectedIndex = Math.max(0, Math.min(count - 1, this.selectedIndex + delta));
      return { handled: true, render: this.selectedIndex !== prev };
    }

    if (event.button !== "left" || (event.type !== "press" && event.type !== "click")) {
      return undefined;
    }

    const itemIndex = this.itemRowMap.get(event.y);
    if (itemIndex === undefined) return undefined;

    if (event.type === "press") {
      this.mousePressedIndex = itemIndex;
      this.selectedIndex = itemIndex;
      return { handled: true, focus: true, render: true };
    }

    if (event.type === "click") {
      this.selectedIndex = this.mousePressedIndex ?? itemIndex;
      this.mousePressedIndex = undefined;
      this.activateSelected();
      return { handled: true, render: true };
    }

    return undefined;
  }

  private stepSelected(delta: 1 | -1): void {
    const item = this.opts.items[this.selectedIndex];
    if (!item?.values || !item.onSelectValue) return;
    const values = item.values();
    if (values.length <= 1) return;
    const current = item.getValue();
    const index = values.indexOf(current);
    const nextIndex = index === -1 ? 0 : (index + delta + values.length) % values.length;
    item.onSelectValue(values[nextIndex]);
  }

  private activateSelected(): void {
    const item = this.opts.items[this.selectedIndex];
    if (!item) return;

    if (item.submenu) {
      const options = [...item.submenu.options()];
      const list = new SelectList(
        options,
        Math.min(options.length, 10),
        buildSelectTheme(this.opts.theme),
        { minPrimaryColumnWidth: 12, maxPrimaryColumnWidth: 20 },
      );
      const current = item.getValue();
      const idx = options.findIndex((o) => o.value === current);
      if (idx !== -1) list.setSelectedIndex(idx);
      list.onSelect = (selected) => {
        this.submenu = null;
        item.onSelectValue?.(selected.value);
      };
      list.onCancel = () => {
        this.submenu = null;
      };
      this.submenu = { item, list, listStartRow: 0 };
      return;
    }

    if (item.values && item.onSelectValue) {
      this.stepSelected(1);
      return;
    }

    item.onAction?.();
  }
}
