import assert from "node:assert/strict";
import test from "node:test";

import { catalogSummary, formatCatalogTimestamp } from "../core/src/settings-ui.ts";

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

test("catalogSummary renders refresh timestamp, in-progress, error, and fallback states", () => {
  const now = new Date(2026, 11, 17, 17, 30, 0).getTime();
  const threeMinAgo = now - 3 * 60_000;

  assert.equal(
    catalogSummary({
      authenticated: true,
      authSource: "OAuth: alice",
      chatCount: 24,
      classifierCount: 2,
      fallback: false,
      checkedAt: threeMinAgo,
      now,
    }),
    `Catalog: 24 chat models, 2 decision models (refreshed 3m ago, ${localHHMM(threeMinAgo)}) | auth: OAuth: alice`,
  );

  assert.equal(
    catalogSummary({
      authenticated: true,
      authSource: "OAuth: alice",
      chatCount: 24,
      classifierCount: 0,
      fallback: false,
      refreshing: true,
      checkedAt: threeMinAgo,
      now,
    }),
    `Catalog: 24 chat models, no decision models (refreshing… last 3m ago, ${localHHMM(threeMinAgo)}) | auth: OAuth: alice`,
  );

  assert.equal(
    catalogSummary({
      authenticated: true,
      authSource: "PHALA_LLM_API_KEY env",
      chatCount: 1,
      classifierCount: 0,
      fallback: true,
      refreshing: true,
      now,
    }),
    "Catalog: fallback (1 model), no decision models (refreshing…) | auth: PHALA_LLM_API_KEY env",
  );

  assert.equal(
    catalogSummary({
      authenticated: true,
      authSource: "OAuth: alice",
      chatCount: 24,
      classifierCount: 1,
      fallback: false,
      checkedAt: threeMinAgo,
      lastError: "Model catalog returned HTTP 503",
      now,
    }),
    `Catalog: 24 chat models, 1 decision model (refreshed 3m ago, ${localHHMM(threeMinAgo)}; last refresh failed) | auth: OAuth: alice`,
  );

  assert.equal(
    catalogSummary({
      authenticated: false,
      authSource: "none",
      chatCount: 1,
      classifierCount: 0,
      fallback: true,
      lastError: "Model catalog returned HTTP 503",
      now,
    }),
    "Catalog: fallback (1 model), no decision models (not yet refreshed; last refresh failed) | auth: none (none)",
  );

  assert.equal(
    catalogSummary({
      authenticated: false,
      authSource: "none",
      chatCount: 1,
      classifierCount: 0,
      fallback: true,
      now,
    }),
    "Catalog: fallback (1 model), no decision models (not yet refreshed) | auth: none (none)",
  );
});
