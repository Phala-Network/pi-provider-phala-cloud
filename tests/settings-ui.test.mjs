import assert from "node:assert/strict";
import test from "node:test";

import { catalogSummaryLines, formatCatalogTimestamp } from "../core/src/settings-ui.ts";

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
