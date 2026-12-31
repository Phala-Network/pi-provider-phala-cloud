import assert from "node:assert/strict";
import test from "node:test";

import {
  PhalaSettingsPanel,
  THINKING_FORMAT_OPTIONS,
  THINKING_FORMAT_VALUES,
  catalogSummaryLines,
  formatCatalogTimestamp,
  formatRefreshActionValue,
  formatScopeDescription,
} from "../core/src/settings-ui.ts";

const pad = (n) => String(n).padStart(2, "0");
const localHHMM = (ts) => {
  const d = new Date(ts);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
};
const localMMDDHHMM = (ts) => {
  const d = new Date(ts);
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${localHHMM(ts)}`;
};

test("formatCatalogTimestamp formats relative age and local clock across same-day and cross-day", () => {
  const now = new Date(2026, 11, 17, 17, 30, 0).getTime();

  const twentySecAgo = now - 20_000;
  assert.equal(formatCatalogTimestamp(twentySecAgo, now), `just now, ${localHHMM(twentySecAgo)}`);

  const fiveMinAgo = now - 5 * 60_000;
  assert.equal(formatCatalogTimestamp(fiveMinAgo, now), `5m ago, ${localHHMM(fiveMinAgo)}`);

  const threeHoursAgo = now - 3 * 60 * 60_000;
  assert.equal(formatCatalogTimestamp(threeHoursAgo, now), `3h ago, ${localHHMM(threeHoursAgo)}`);

  const twoDaysAgo = new Date(2026, 11, 15, 9, 5, 0).getTime();
  assert.equal(formatCatalogTimestamp(twoDaysAgo, now), `2d ago, ${localMMDDHHMM(twoDaysAgo)}`);
});

test("catalogSummaryLines renders counts, sync status, cooldown, and auth on separate <=80-col lines", () => {
  const now = new Date(2026, 11, 17, 17, 30, 0).getTime();
  const threeMinAgo = now - 3 * 60_000;
  const twoDaysAgo = new Date(2026, 11, 15, 9, 5, 0).getTime();

  const assertFits80 = (lines) => {
    for (const line of lines) {
      assert.ok(line.length <= 80, `Line exceeds 80 columns (${line.length}): ${line}`);
    }
  };

  const live = catalogSummaryLines({
    authenticated: true,
    authSource: "OAuth: alice",
    chatCount: 24,
    classifierCount: 2,
    fallback: false,
    checkedAt: threeMinAgo,
    now,
  });
  assert.deepEqual(live, [
    "Catalog: 24 chat models, 2 decision models",
    `Catalog sync: refreshed 3m ago, ${localHHMM(threeMinAgo)}`,
    "Auth: OAuth: alice",
  ]);
  assertFits80(live);

  const refreshingWithPrior = catalogSummaryLines({
    authenticated: true,
    authSource: "OAuth: alice",
    chatCount: 24,
    classifierCount: 0,
    fallback: false,
    refreshing: true,
    checkedAt: threeMinAgo,
    now,
  });
  assert.deepEqual(refreshingWithPrior, [
    "Catalog: 24 chat models, no decision models",
    `Catalog sync: refreshing… (last 3m ago, ${localHHMM(threeMinAgo)})`,
    "Auth: OAuth: alice",
  ]);
  assertFits80(refreshingWithPrior);

  const refreshingCold = catalogSummaryLines({
    authenticated: true,
    authSource: "PHALA_LLM_API_KEY env",
    chatCount: 1,
    classifierCount: 0,
    fallback: true,
    refreshing: true,
    now,
  });
  assert.deepEqual(refreshingCold, [
    "Catalog: fallback (1 model), no decision models",
    "Catalog sync: refreshing…",
    "Auth: PHALA_LLM_API_KEY env",
  ]);
  assertFits80(refreshingCold);

  const failedWithSecondsCooldown = catalogSummaryLines({
    authenticated: true,
    authSource: "OAuth: alice",
    chatCount: 24,
    classifierCount: 1,
    fallback: false,
    checkedAt: twoDaysAgo,
    lastError: "Model catalog returned HTTP 503",
    nextRetryAt: now + 45_000,
    now,
  });
  assert.deepEqual(failedWithSecondsCooldown, [
    "Catalog: 24 chat models, 1 decision model",
    `Catalog sync: refreshed 2d ago, ${localMMDDHHMM(twoDaysAgo)}; last failed (retry in 45s)`,
    "Auth: OAuth: alice",
  ]);
  assertFits80(failedWithSecondsCooldown);

  const failedWithMinutesCooldown = catalogSummaryLines({
    authenticated: false,
    authSource: "none",
    chatCount: 1,
    classifierCount: 0,
    fallback: true,
    lastError: "Model catalog returned HTTP 503",
    nextRetryAt: now + 2 * 60_000,
    now,
  });
  assert.deepEqual(failedWithMinutesCooldown, [
    "Catalog: fallback (1 model), no decision models",
    "Catalog sync: not yet refreshed; last failed (retry in 2m)",
    "Auth: none (none)",
  ]);
  assertFits80(failedWithMinutesCooldown);

  const failedNoCooldown = catalogSummaryLines({
    authenticated: false,
    authSource: "none",
    chatCount: 1,
    classifierCount: 0,
    fallback: true,
    lastError: "Model catalog returned HTTP 503",
    now,
  });
  assert.deepEqual(failedNoCooldown, [
    "Catalog: fallback (1 model), no decision models",
    "Catalog sync: not yet refreshed; last failed",
    "Auth: none (none)",
  ]);
  assertFits80(failedNoCooldown);
});

test("formatRefreshActionValue reflects refreshing, cooldown, and ready states", () => {
  const now = 1_700_000_000_000;
  const base = {
    authenticated: true,
    authSource: "OAuth: alice",
    chatCount: 10,
    classifierCount: 0,
    fallback: false,
    now,
  };
  assert.equal(formatRefreshActionValue(base), "refresh ↻");
  assert.equal(formatRefreshActionValue({ ...base, refreshing: true }), "refreshing…");
  assert.equal(
    formatRefreshActionValue({ ...base, lastError: "HTTP 503", nextRetryAt: now + 30_000 }),
    "retry in 30s",
  );
  assert.equal(
    formatRefreshActionValue({ ...base, lastError: "HTTP 503", nextRetryAt: now - 1_000 }),
    "refresh ↻",
  );
});

test("PhalaSettingsPanel renders grouped sections, supports keyboard/submenu/mouse, and updates scope description", () => {
  const theme = { fg: (_color, text) => text, bold: (text) => text };
  let scope = "project";
  let isTeeOnly = true;
  let thinking = "auto";
  let refreshCount = 0;
  let closed = false;
  let feedback;

  const panel = new PhalaSettingsPanel({
    theme,
    getRouteBadge: () => "pinned",
    getCatalogStatus: () => ({
      authenticated: true,
      authSource: "OAuth: alice",
      chatCount: 12,
      classifierCount: 1,
      fallback: false,
      checkedAt: Date.now() - 60_000,
    }),
    getConfig: () => ({
      baseUrl: "https://inference.phala.com/v1",
      models: { isTeeOnly, thinkingFormat: thinking, allowlist: ["a", "b"] },
      verify: { failOpenOnUnpinned: false },
      pinning: { enabled: true },
      e2ee: { enabled: false },
      billing: {},
    }),
    getBillingStatus: () => ({
      tokenPresent: true,
      apiKeyEnv: "PHALA_CLOUD_API_KEY",
      loading: false,
      usage: { totalRequests: 3, totalTokens: 500, totalCost: "0.12" },
      balance: { balance: "15.0" },
      failed: [],
    }),
    getKeyPlan: () => ({ show: false, status: undefined }),
    getFeedback: () => feedback,
    items: [
      {
        id: "scope",
        section: "Config & Models",
        label: "Config scope",
        description: () => formatScopeDescription(scope, "/tmp/demo", "/home/alice"),
        getValue: () => scope,
        values: () => ["project", "home"],
        onSelectValue: (v) => {
          scope = v;
          feedback = { tone: "info", text: `Switched to ${v}` };
        },
      },
      {
        id: "isTeeOnly",
        section: "Config & Models",
        label: "TEE-only models",
        description: () => "Only register TEE models",
        warningNote: () => "Overridden by an environment variable in this session.",
        getValue: () => (isTeeOnly ? "on" : "off"),
        values: () => ["on", "off"],
        onSelectValue: (v) => {
          isTeeOnly = v === "on";
        },
      },
      {
        id: "thinkingFormat",
        section: "Config & Models",
        label: "Thinking format",
        description: () => "Thinking format mapping",
        getValue: () => thinking,
        valueSuffix: " ▸",
        values: () => THINKING_FORMAT_VALUES,
        submenu: {
          title: "Thinking format",
          subtitle: "Choose mapping",
          options: () => THINKING_FORMAT_OPTIONS,
        },
        onSelectValue: (v) => {
          thinking = v;
        },
      },
      {
        id: "refresh",
        section: "Actions",
        label: "Refresh model catalog",
        description: () => "Force refresh",
        getValue: () => "refresh ↻",
        onAction: () => {
          refreshCount++;
        },
      },
    ],
    onRefreshShortcut: () => {
      refreshCount++;
    },
    onClose: () => {
      closed = true;
    },
  });

  // Initial render: borders, route badge, policy allowlist, grouped sections, project scope description
  const initialLines = panel.render(80);
  const initialText = initialLines.join("\n");
  assert.match(initialText, /● pinned/);
  assert.match(initialText, /allowlist: 2/);
  assert.match(initialText, /Config & Models/);
  assert.match(initialText, /Actions/);
  assert.match(initialText, /Writes to the project config file:/);

  // Right arrow switches scope and dynamically updates its description + feedback
  panel.handleInput("\x1b[C");
  assert.equal(scope, "home");
  const afterScopeText = panel.render(80).join("\n");
  assert.match(afterScopeText, /Writes to the home config file:/);
  assert.match(afterScopeText, /↻ Switched to home/);

  // Move down to TEE-only models -> warning note shown; Space toggles off
  panel.handleInput("j");
  assert.equal(panel.getSelectedIndex(), 1);
  assert.match(panel.render(80).join("\n"), /Overridden by an environment variable/);
  panel.handleInput(" ");
  assert.equal(isTeeOnly, false);

  // Move down to Thinking format -> Left/Right steps value directly without opening submenu
  panel.handleInput("j");
  assert.equal(panel.getSelectedIndex(), 2);
  panel.handleInput("\x1b[C");
  assert.equal(thinking, "openrouter");
  assert.equal(panel.isSubmenuOpen(), false);

  // Enter opens submenu; Esc closes submenu without closing the whole panel
  panel.handleInput("\r");
  assert.equal(panel.isSubmenuOpen(), true);
  assert.match(panel.render(80).join("\n"), /Choose mapping/);
  panel.handleInput("\x1b");
  assert.equal(panel.isSubmenuOpen(), false);
  assert.equal(closed, false);

  // Re-open submenu, move down to openai, Enter selects it
  panel.handleInput("\r");
  panel.handleInput("\x1b[B");
  panel.handleInput("\r");
  assert.equal(panel.isSubmenuOpen(), false);
  assert.equal(thinking, "openai");

  // Mouse wheel moves selection and click activates Refresh action
  const rendered = panel.render(80);
  const refreshRow = rendered.findIndex((line) => line.includes("Refresh model catalog"));
  assert.ok(refreshRow > 0);
  panel.handleMouse({ type: "press", button: "left", x: 5, y: refreshRow });
  panel.handleMouse({ type: "click", button: "left", x: 5, y: refreshRow });
  assert.equal(refreshCount, 1);

  // Shortcut 'r' also triggers refresh
  panel.handleInput("r");
  assert.equal(refreshCount, 2);

  // 'q' closes panel
  panel.handleInput("q");
  assert.equal(closed, true);
});
