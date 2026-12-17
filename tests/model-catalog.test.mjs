import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { PhalaModelCatalog } from "../core/src/model-catalog.ts";
import { discoverAciModels } from "../core/src/models.ts";

const MINUTE = 60_000;
const BASE = "https://example.test/inference/v1";
const KEY = "test-only-catalog-account-key";
const model = (id) => ({ id, is_tee: true });
const catalogResponse = (data, headers) => Response.json({ data }, { headers });

function harness(t, fetch) {
  const dir = mkdtempSync(join(tmpdir(), "phala-models-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return {
    dir,
    create(onChange = () => {}, options) {
      const catalog = new PhalaModelCatalog(dir, onChange, { fetch, ...options });
      t.after(() => catalog.dispose());
      return catalog;
    },
  };
}

test("unused catalog performs no network work; demand uses exact HTTPS GET and seeds later sessions", async (t) => {
  const changes = [];
  const requests = [];
  const { create } = harness(t, async (url, init) => {
    requests.push({ url, init });
    return catalogResponse([model("phala/model-a")]);
  });
  const catalog = create((raw) => changes.push(raw));
  const cold = catalog.configure(BASE, KEY);
  assert.deepEqual(cold, []);
  assert.equal(catalog.configure(BASE, KEY), cold, "repeated cold configuration does not imply a catalog change");
  await catalog.refresh();
  assert.equal(requests.length, 0);

  catalog.setActive(true);
  await catalog.refresh();
  assert.equal(requests.length, 1);
  const [{ url, init }] = requests;
  assert.equal(String(url), `${BASE}/models`);
  assert.equal(init.method, "GET");
  assert.equal(init.redirect, "error");
  assert.equal(new Headers(init.headers).get("authorization"), `Bearer ${KEY}`);
  assert.deepEqual(changes, [[model("phala/model-a")]]);

  const nextSession = create();
  assert.deepEqual(nextSession.configure(`${BASE}/`, KEY), [model("phala/model-a")]);
  nextSession.setActive(true);
  await nextSession.refresh();
  nextSession.setActive(false);
  await nextSession.refresh({ explicit: true });
  assert.equal(requests.length, 1, "a fresh disk seed needs no revalidation, including in settings");
});

function fakeClock() {
  let now = Date.UTC(2026, 0, 1);
  let nextId = 0;
  const timers = new Map();
  return {
    options: {
      now: () => now,
      random: () => 1,
      setTimer(fn, delay) {
        const id = ++nextId;
        timers.set(id, { fn, at: now + delay });
        return id;
      },
      clearTimer: (id) => timers.delete(id),
    },
    async advance(ms) {
      const end = now + ms;
      for (;;) {
        const next = [...timers].sort(([, a], [, b]) => a.at - b.at)[0];
        if (!next || next[1].at > end) break;
        const [id, { fn, at }] = next;
        now = at;
        timers.delete(id);
        fn();
        await new Promise((resolve) => setImmediate(resolve));
      }
      now = end;
    },
  };
}

test("disk seeds expire and are isolated by account and endpoint; same identity stays in memory", async (t) => {
  const clock = fakeClock();
  const { create, dir } = harness(t, async () => catalogResponse([model("phala/private")]));
  const catalog = create(undefined, clock.options);
  catalog.configure(BASE, KEY);
  await catalog.refresh({ explicit: true });

  const [name, ...extra] = readdirSync(dir);
  assert.deepEqual(extra, []);
  assert.ok(!name.includes(KEY));
  assert.ok(!readFileSync(join(dir, name), "utf8").includes(KEY));
  const other = create(undefined, clock.options);
  assert.deepEqual(other.configure(BASE, `${KEY}-other`), []);
  assert.deepEqual(other.configure(`${BASE}/different`, KEY), []);
  assert.deepEqual(other.configure("https://other.example.test/v1", KEY), []);
  assert.deepEqual(other.configure(BASE, KEY), [model("phala/private")]);

  await clock.advance(8 * 24 * 60 * MINUTE);
  assert.deepEqual(create(undefined, clock.options).configure(BASE, KEY), []);
  rmSync(join(dir, name));
  assert.deepEqual(catalog.configure(`${BASE}/`, KEY), [model("phala/private")]);
});

test("stale seeds are usable immediately and revalidate only with the upstream ETag", async (t) => {
  const validators = [];
  const clock = fakeClock();
  const { create } = harness(t, async (_url, { headers }) => {
    validators.push(new Headers(headers).get("if-none-match"));
    if (validators.length === 2) return new Response(null, { status: 304 });
    return catalogResponse([model("phala/seed")], validators.length === 1 ? { etag: 'W/"catalog-1"' } : {});
  });
  const first = create(undefined, clock.options);
  first.configure(BASE, KEY);
  await first.refresh({ explicit: true });
  await clock.advance(31 * MINUTE);

  const changes = [];
  const catalog = create((raw) => changes.push(raw), clock.options);
  assert.deepEqual(catalog.configure(BASE, KEY), [model("phala/seed")]);
  catalog.setActive(true);
  await catalog.refresh();
  assert.deepEqual(validators, [null, 'W/"catalog-1"']);
  assert.deepEqual(changes, []);

  // A 304 updates durable freshness, without changing the registered models.
  const nextSession = create(undefined, clock.options);
  assert.deepEqual(nextSession.configure(BASE, KEY), [model("phala/seed")]);
  nextSession.setActive(true);
  await nextSession.refresh();
  assert.equal(validators.length, 2);
  await clock.advance(31 * MINUTE);
  await catalog.refresh();
  await clock.advance(31 * MINUTE);
  await catalog.refresh();
  assert.deepEqual(validators, [null, 'W/"catalog-1"', 'W/"catalog-1"', null]);
  assert.deepEqual(changes, []);
});

test("transient Retry-After holds across deactivation and never retries when inactive", async (t) => {
  const clock = fakeClock();
  let requests = 0;
  const { create } = harness(t, async () => {
    requests++;
    if (requests === 1) return new Response(null, { status: 503, headers: { "Retry-After": "120" } });
    if (requests === 2) {
      const later = new Date(clock.options.now() + 2 * MINUTE).toUTCString();
      return new Response(null, { status: 429, headers: { "Retry-After": later } });
    }
    return catalogResponse([model("phala/recovered")]);
  });
  const catalog = create(undefined, clock.options);
  catalog.configure(BASE, KEY);
  await catalog.refresh({ explicit: true });
  await clock.advance(119_999);
  assert.equal(requests, 1);
  await catalog.refresh({ explicit: true });
  assert.equal(requests, 1, "explicit refresh cannot bypass cooldown");
  catalog.setActive(true);
  await clock.advance(1);
  await catalog.refresh();
  assert.equal(requests, 2);

  catalog.setActive(false);
  await clock.advance(2 * MINUTE);
  assert.equal(requests, 2, "deselecting cancels background retries");
  await catalog.refresh();
  assert.equal(requests, 2);
  catalog.setActive(true);
  await catalog.refresh();
  assert.deepEqual(catalog.configure(BASE, KEY), [model("phala/recovered")]);
  assert.equal(requests, 3);
});

test("empty and invalid responses preserve the last good catalog", async (t) => {
  const clock = fakeClock();
  let network = 0;
  const invalid = [null, [], { id: 1 }, { id: " " }, { id: "embed", output_modalities: ["embeddings"] }];
  const { create } = harness(t, async () => {
    switch (++network) {
      case 1: return catalogResponse([model("phala/good"), { id: "phala/good" }, ...invalid]);
      case 2: return catalogResponse([]);
      case 3: return catalogResponse(invalid);
      case 4: return new Response("{not json");
      default: assert.fail("unexpected request");
    }
  });
  const changes = [];
  const catalog = create((raw) => changes.push(raw), clock.options);
  catalog.configure(BASE, KEY);
  for (let i = 0; i < 4; i++) {
    await catalog.refresh({ explicit: true });
    assert.deepEqual(catalog.configure(BASE, KEY), [model("phala/good")]);
    await clock.advance(31 * MINUTE);
  }
  assert.equal(network, 4);
  assert.deepEqual(changes, [[model("phala/good")]]);
  assert.deepEqual(create(undefined, clock.options).configure(BASE, KEY), [model("phala/good")]);
});

test("a hung HTTPS request is aborted at the deadline and can retry while selected", async (t) => {
  const clock = fakeClock();
  const signals = [];
  const { create } = harness(t, async (_url, { signal }) => {
    signals.push(signal);
    if (signals.length === 1) {
      return new Promise((_, reject) => {
        signal.addEventListener("abort", () => reject(signal.reason), { once: true });
      });
    }
    return catalogResponse([model("phala/recovered")]);
  });
  const catalog = create(undefined, clock.options);
  catalog.configure(BASE, KEY);
  catalog.setActive(true);
  const initial = catalog.refresh();
  await Promise.resolve();
  await clock.advance(4_999);
  assert.equal(signals[0].aborted, false);
  await clock.advance(1);
  await initial;
  assert.equal(signals[0].aborted, true);
  await clock.advance(30_000);
  await catalog.refresh();
  assert.equal(signals.length, 2);
  assert.deepEqual(catalog.configure(BASE, KEY), [model("phala/recovered")]);
});

test("configuration changes and disposal abort requests and reject late publications", async (t) => {
  const pending = [];
  const changes = [];
  const { create } = harness(t, (_url, { signal }) => new Promise((resolve) => pending.push({ signal, resolve })));
  const catalog = create((raw) => changes.push(raw));
  catalog.configure(BASE, KEY);
  catalog.setActive(true);
  const old = catalog.refresh();
  await Promise.resolve();
  assert.equal(pending.length, 1);
  assert.deepEqual(catalog.configure(BASE, `${KEY}-new`), []);
  assert.equal(pending[0].signal.aborted, true);
  const current = catalog.refresh();
  pending[0].resolve(catalogResponse([model("phala/old-identity")]));
  await old;
  assert.equal(pending.length, 2);
  assert.deepEqual(changes, []);
  catalog.dispose();
  assert.equal(pending[1].signal.aborted, true);
  pending[1].resolve(catalogResponse([model("phala/after-shutdown")]));
  await current;
  assert.deepEqual(changes, []);
});

test("one-shot discovery uses the effective endpoint, is silent on failure, and never sends credentials over HTTP", async (t) => {
  const config = { baseUrl: BASE, models: { isTeeOnly: true, thinkingFormat: "auto" } };
  const urls = [];
  const stderr = t.mock.method(console, "error", () => {});
  const raw = [model("phala/live"), { id: "phala/embed", output_modalities: ["embeddings"] }];
  t.mock.method(globalThis, "fetch", async (url) => {
    urls.push(String(url));
    return urls.length === 1 ? catalogResponse(raw) : new Response(null, { status: 503 });
  });
  const discovered = await discoverAciModels(KEY, config);
  assert.deepEqual(discovered.models.map((entry) => entry.id), ["phala/live"]);
  assert.deepEqual(discovered.raw, raw);
  assert.deepEqual(await discoverAciModels(KEY, config, { baseUrl: "https://override.test" }), { models: [], raw: [] });
  assert.deepEqual(await discoverAciModels(KEY, config, { baseUrl: "http://insecure.test/v1" }), { models: [], raw: [] });
  assert.deepEqual(urls, [`${BASE}/models`, "https://override.test/v1/models"]);
  assert.equal(stderr.mock.callCount(), 0);
});

test("force refresh bypasses freshness window with ETag while still respecting cooldown", async (t) => {
  const clock = fakeClock();
  const validators = [];
  let mode = "ok-1";
  const { create } = harness(t, async (_url, { headers }) => {
    validators.push(new Headers(headers).get("if-none-match"));
    if (mode === "ok-1") return catalogResponse([model("phala/v1")], { etag: 'W/"e1"' });
    if (mode === "304") return new Response(null, { status: 304, headers: { etag: 'W/"e1"' } });
    if (mode === "503") return new Response(null, { status: 503, headers: { "Retry-After": "60" } });
    return catalogResponse([model("phala/v2")], { etag: 'W/"e2"' });
  });
  const catalog = create(undefined, clock.options);
  catalog.configure(BASE, KEY);
  await catalog.refresh({ explicit: true });
  assert.equal(validators.length, 1);

  // Within 30m: normal explicit refresh skips network; force: true revalidates via ETag.
  await clock.advance(5 * MINUTE);
  await catalog.refresh({ explicit: true });
  assert.equal(validators.length, 1);
  mode = "304";
  await catalog.refresh({ explicit: true, force: true });
  assert.deepEqual(validators, [null, 'W/"e1"']);
  assert.equal(catalog.status.checkedAt, clock.options.now());

  // Force refresh hits 503 with Retry-After: 60s -> subsequent force refresh cannot bypass cooldown.
  mode = "503";
  await catalog.refresh({ explicit: true, force: true });
  assert.equal(validators.length, 3);
  assert.ok(catalog.status.lastError);
  await clock.advance(30_000);
  await catalog.refresh({ explicit: true, force: true });
  assert.equal(validators.length, 3, "force cannot bypass Retry-After cooldown");

  await clock.advance(30_000);
  mode = "ok-2";
  await catalog.refresh({ explicit: true, force: true });
  assert.equal(validators.length, 4);
  assert.equal(catalog.status.lastError, undefined);
  assert.deepEqual(catalog.raw, [model("phala/v2")]);
});

async function assertCancelledForceRefresh(t, age) {
  const clock = fakeClock();
  let resolveRequest;
  let requestSignal;
  let requests = 0;
  const { create } = harness(t, (_url, { signal }) => {
    requests++;
    if (requests === 1) return Promise.resolve(catalogResponse([model("phala/seed")]));
    requestSignal = signal;
    return new Promise((resolve) => { resolveRequest = resolve; });
  });
  const catalog = create(undefined, clock.options);
  catalog.configure(BASE, KEY);
  await catalog.refresh({ explicit: true });
  assert.ok(catalog.status.checkedAt);

  catalog.setActive(true);
  await clock.advance(age);
  const caller = new AbortController();
  const forced = catalog.refresh({ explicit: true, force: true, signal: caller.signal });
  await Promise.resolve();
  assert.ok(requestSignal);
  caller.abort();
  await forced;

  assert.equal(requestSignal.aborted, true, "the forced fetch loses its only demand");
  resolveRequest(catalogResponse([model("phala/should-not-publish")]));
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(catalog.raw, [model("phala/seed")]);
}

test("a fresh active catalog does not keep a cancelled forced refresh alive", (t) =>
  assertCancelledForceRefresh(t, 0));

test("an idle active catalog does not acquire background demand just by aging", (t) =>
  assertCancelledForceRefresh(t, 31 * MINUTE));

test("aborting an explicit waiter preserves a stale active background refresh", async (t) => {
  const pending = [];
  const { create } = harness(t, (_url, { signal }) => new Promise((resolve) => pending.push({ signal, resolve })));
  const catalog = create();
  catalog.configure(BASE, KEY);
  catalog.setActive(true);
  await Promise.resolve();
  assert.equal(pending.length, 1);

  const caller = new AbortController();
  const joined = catalog.refresh({ explicit: true, force: true, signal: caller.signal });
  caller.abort();
  await joined;
  assert.equal(pending[0].signal.aborted, false);

  pending[0].resolve(catalogResponse([model("phala/background")]));
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(catalog.raw, [model("phala/background")]);
});

test("refresh honors caller signal cancellation without cancelling other concurrent waiters", async (t) => {
  const pending = [];
  const { create } = harness(t, (_url, { signal }) => new Promise((resolve) => pending.push({ signal, resolve })));
  const catalog = create();
  catalog.configure(BASE, KEY);

  const preAborted = new AbortController();
  preAborted.abort();
  await catalog.refresh({ explicit: true, signal: preAborted.signal });
  assert.equal(pending.length, 0);

  const first = new AbortController();
  const second = new AbortController();
  const p1 = catalog.refresh({ explicit: true, signal: first.signal });
  const p2 = catalog.refresh({ explicit: true, signal: second.signal });
  await Promise.resolve();
  assert.equal(pending.length, 1);

  first.abort();
  await p1;
  assert.equal(pending[0].signal.aborted, false, "second waiter still awaits the shared request");

  second.abort();
  await p2;
  assert.equal(pending[0].signal.aborted, true, "last inactive waiter aborting cancels underlying fetch");
});

test("catalog.status tracks checkedAt, refreshing, lastError, and disk hydration", async (t) => {
  const clock = fakeClock();
  let resolveRequest;
  let failNext = false;
  const { create } = harness(t, () => {
    if (failNext) return Promise.resolve(new Response(null, { status: 503 }));
    return new Promise((resolve) => {
      resolveRequest = () => resolve(catalogResponse([model("phala/live")]));
    });
  });
  const catalog = create(undefined, clock.options);
  assert.deepEqual(catalog.status, { refreshing: false });

  catalog.configure(BASE, KEY);
  assert.deepEqual(catalog.status, { checkedAt: undefined, refreshing: false });

  const inflight = catalog.refresh({ explicit: true });
  await Promise.resolve();
  assert.equal(catalog.status.refreshing, true);
  resolveRequest();
  await inflight;
  const firstCheckedAt = clock.options.now();
  assert.equal(catalog.status.refreshing, false);
  assert.equal(catalog.status.checkedAt, firstCheckedAt);
  assert.equal(catalog.status.lastError, undefined);

  // Hydrated session preserves disk checkedAt.
  const hydrated = create(undefined, clock.options);
  hydrated.configure(BASE, KEY);
  assert.equal(hydrated.status.checkedAt, firstCheckedAt);
  assert.equal(hydrated.status.refreshing, false);

  // Failure records lastError while keeping last-good checkedAt.
  await clock.advance(31 * MINUTE);
  failNext = true;
  await catalog.refresh({ explicit: true });
  assert.equal(catalog.status.checkedAt, firstCheckedAt);
  assert.match(catalog.status.lastError ?? "", /503/);
  assert.ok((catalog.status.nextRetryAt ?? 0) > clock.options.now());
});

test("deactivation does not abort an in-flight refresh shared with an explicit caller", async (t) => {
  const pending = [];
  const { create } = harness(t, (_url, { signal }) => new Promise((resolve) => pending.push({ signal, resolve })));
  const catalog = create();
  catalog.configure(BASE, KEY);
  catalog.setActive(true);
  await Promise.resolve();
  assert.equal(pending.length, 1);

  const caller = new AbortController();
  const joined = catalog.refresh({ explicit: true, signal: caller.signal });
  catalog.setActive(false);

  assert.equal(pending[0].signal.aborted, false);
  assert.equal(caller.signal.aborted, false);

  pending[0].resolve(catalogResponse([model("phala/shared")]));
  await joined;
  assert.deepEqual(catalog.raw, [model("phala/shared")]);
  assert.equal(catalog.status.nextRetryAt, undefined);
});
