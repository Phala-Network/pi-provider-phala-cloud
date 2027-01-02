import "@earendil-works/pi-roam/v1";

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { afterEach, beforeEach, describe, it } from "node:test";
import {
  BACKGROUND_CONTEXT,
  constant,
  defineFacet,
  invalid,
} from "@earendil-works/pi-roam/v1";
import { flowOf } from "@earendil-works/pi-roam/v1/auth";
import { kindServer } from "@earendil-works/pi-roam/v1/testing";
import { ModelDefinitions } from "@earendil-works/pi-roam/v1/server/providers";
import {
  CredentialFlows,
  CredentialSignIns,
} from "@earendil-works/pi-roam/v1/server/auth";
import { Secrets } from "@earendil-works/pi-roam/v1/server/secrets";
import { PhalaAciModels } from "../contract.ts";
import { createPhalaCredentialFlow, checkedApiKey } from "../roam-server-auth.ts";
import { runPhalaDeviceFlow } from "../login-device.ts";
import {
  mapPhalaChatModels,
  mapPhalaChatModel,
} from "../roam-server-models.ts";
import {
  PHALA_GATEWAY_BASE_URL,
  parsePhalaAuthBaseUrl,
  phalaAuthBaseUrl,
} from "../roam-security.ts";
import { PhalaAccountState } from "../roam-server-store.ts";
import phalaServer from "../server.ts";
import { phalaAciPlugin } from "../plugin.ts";

const ROOT = process.cwd();
const context = BACKGROUND_CONTEXT;

function jsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function rawModel(id, overrides = {}) {
  return {
    id,
    name: `Model ${id}`,
    is_tee: true,
    context_length: 131072,
    max_output_length: 32768,
    pricing: { prompt: "0.0000003", completion: "0.0000012" },
    input_modalities: ["text"],
    output_modalities: ["text"],
    supported_parameters: ["reasoning", "max_tokens"],
    reasoning: { mandatory: false, supported_efforts: ["none", "low", "medium", "high"] },
    ...overrides,
  };
}

describe("shared Phala device flow and Roam credential flow", () => {
  it("runs RFC 8628 polling with slow_down backoff and returns an unexpired LLM key plus display metadata", async () => {
    const sleeps = [];
    const requests = [];
    const codes = [];
    let poll = 0;
    const fetchMock = async (url, init) => {
      requests.push({ url: String(url), init });
      if (String(url).endsWith("/device/code")) {
        return jsonResponse({
          device_code: "device-code-secret",
          user_code: "ABCD-EFGH",
          verification_uri: "https://cloud.phala.com/device",
          verification_uri_complete: "https://cloud.phala.com/device?code=ABCD-EFGH",
          expires_in: 120,
          interval: 2,
        });
      }
      if (String(url).endsWith("/device/token")) {
        poll++;
        if (poll === 1) return jsonResponse({ detail: { error: "authorization_pending" } }, 400);
        if (poll === 2) return jsonResponse({ detail: { error: "slow_down" } }, 400);
        return jsonResponse({ access_token: "sk-synthetic-device-key-123456", redpill_key_id: 42 });
      }
      if (String(url).endsWith("/private_ai/self")) {
        assert.equal(init.headers.Authorization, "Bearer sk-synthetic-device-key-123456");
        return jsonResponse({ user: { username: "alice" }, workspace: { name: "Support", slug: "support" } });
      }
      throw new Error(`unexpected URL ${url}`);
    };

    const result = await runPhalaDeviceFlow({
      cloudApiBaseUrl: "https://cloud-api.phala.com/",
      fetch: fetchMock,
      sleep: async (ms) => { sleeps.push(ms); },
      onDeviceCode: (info) => codes.push(info),
    });

    assert.deepEqual(sleeps, [2000, 5000]);
    assert.deepEqual(codes, [{
      userCode: "ABCD-EFGH",
      verificationUri: "https://cloud.phala.com/device",
      verificationUriComplete: "https://cloud.phala.com/device?code=ABCD-EFGH",
      intervalSeconds: 2,
      expiresInSeconds: 120,
    }]);
    assert.equal(result.access, "sk-synthetic-device-key-123456");
    assert.equal(result.refresh, "");
    assert.ok(result.expires > Date.now());
    assert.equal(result.redpill_key_id, 42);
    assert.equal(result.username, "alice");
    assert.equal(result.workspace_name, "Support");
    assert.equal(requests.length, 5);
    assert.equal(JSON.parse(requests[0].init.body).scope, "redpill:api-key");
  });

  it("rejects unsafe verification URLs, honours abort, and never reflects token response bodies", async () => {
    await assert.rejects(
      runPhalaDeviceFlow({
        cloudApiBaseUrl: "https://cloud-api.phala.com",
        fetch: async () => jsonResponse({
          device_code: "d",
          user_code: "u",
          verification_uri: "javascript:alert(1)",
          expires_in: 60,
          interval: 1,
        }),
        onDeviceCode: () => assert.fail("unsafe code must not be shown"),
      }),
      /unsafe verification address/,
    );

    const ac = new AbortController();
    ac.abort();
    await assert.rejects(
      runPhalaDeviceFlow({
        cloudApiBaseUrl: "https://cloud-api.phala.com",
        signal: ac.signal,
        fetch: async (_url, init) => {
          init.signal.throwIfAborted();
          return jsonResponse({});
        },
        onDeviceCode: () => {},
      }),
    );

    let calls = 0;
    await assert.rejects(
      runPhalaDeviceFlow({
        cloudApiBaseUrl: "https://cloud-api.phala.com",
        fetch: async (url) => {
          calls++;
          if (calls === 1) return jsonResponse({
            device_code: "d",
            user_code: "u",
            verification_uri: "https://cloud.phala.com/device",
            expires_in: 60,
            interval: 1,
          });
          return jsonResponse({ detail: { error: "access_denied", error_description: "echo sk-secret-leak" } }, 400);
        },
        sleep: async () => {},
        onDeviceCode: () => {},
      }).then(() => { throw new Error("expected failure"); }, (error) => {
        assert.doesNotMatch(error.message, /sk-secret-leak/);
        throw error;
      }),
      /Device authorization failed/,
    );
  });

  it("offers device and API-key methods with sanitized canonical credentials", async () => {
    const flow = createPhalaCredentialFlow();
    assert.equal(flow.flow, "phala.aci.models");
    assert.deepEqual(flow.methods.map(({ method: id }) => id), ["oauth", "api_key"]);
    assert.equal(flow.failures, "own");

    const keyResult = await flow.run(
      {
        signal: new AbortController().signal,
        prompt: async (prompt) => {
          assert.equal(prompt.type, "secret");
          return " sk-pasted-key-abcdef ";
        },
        notify: () => {},
      },
      { method: "api_key", thing: null },
      context,
    );
    assert.deepEqual(keyResult, { type: "api_key", key: "sk-pasted-key-abcdef" });
    assert.throws(() => checkedApiKey("bad\nkey"), /Invalid Phala API key/);
  });
});

describe("Roam security route encoding and model definitions", () => {
  it("encodes explicit tls/e2ee modes and rejects plain or tampered addresses", () => {
    const id = randomUUID();
    const tls = phalaAuthBaseUrl(false, id);
    const e2ee = phalaAuthBaseUrl(true, id);
    assert.equal(parsePhalaAuthBaseUrl(tls).mode, "tls");
    assert.equal(parsePhalaAuthBaseUrl(e2ee).mode, "e2ee");
    assert.equal(parsePhalaAuthBaseUrl(e2ee).e2eeEnabled, true);
    assert.equal(parsePhalaAuthBaseUrl(e2ee).baseUrl, PHALA_GATEWAY_BASE_URL);

    for (const bad of [
      undefined,
      "",
      PHALA_GATEWAY_BASE_URL,
      `${PHALA_GATEWAY_BASE_URL}/`,
      `${PHALA_GATEWAY_BASE_URL}#phala-v1:tls:${id}/`,
      `${PHALA_GATEWAY_BASE_URL}#phala-v1:plain:${id}`,
      `${PHALA_GATEWAY_BASE_URL}#phala-v1:e2ee:short`,
      `${PHALA_GATEWAY_BASE_URL}#phala-v1:tls:${id}:extra`,
      `https://other.example/v1#phala-v1:tls:${id}`,
    ]) {
      assert.throws(
        () => parsePhalaAuthBaseUrl(bad),
        (error) => {
          assert.match(error.message, /security route is missing or invalid|route authorization is missing or invalid/);
          if (typeof bad === "string" && bad.length > 12) assert.equal(error.message.includes(bad), false);
          return true;
        },
      );
    }
  });

  it("maps only TEE chat models with the custom API and canonical openrouter thinking mapping", () => {
    const models = mapPhalaChatModels([
      rawModel("deepseek/deepseek-flash-latest"),
      rawModel("public/not-tee", { is_tee: false }),
      rawModel("embed/model", { output_modalities: ["embeddings"] }),
    ]);
    assert.equal(models.length, 1);
    const model = models[0];
    assert.equal(model.id, "deepseek/deepseek-flash-latest");
    assert.equal(model.api, "phala-aci-completions");
    assert.equal(model.provider, "phala-aci");
    assert.equal(model.baseUrl, PHALA_GATEWAY_BASE_URL);
    assert.equal(model.compat.thinkingFormat, "openrouter");
    assert.equal(model.compat.supportsDeveloperRole, false);
    assert.equal(model.thinkingLevelMap.off, "none");
    assert.equal(model.thinkingLevelMap.low, "low");
    assert.equal(model.thinkingLevelMap.high, "high");

    const mandatory = mapPhalaChatModel(rawModel("mandatory/model", {
      reasoning: { mandatory: true, supported_efforts: ["low", "high"] },
    }));
    assert.equal(mandatory.thinkingLevelMap.off, null);
    assert.equal(JSON.stringify(model).includes("undefined"), false);
  });
});

// Minimal in-memory Secrets and Auth holders so kindServer runs the real kind
// object, SQLite tables and thing values without touching any real vault.
function makeDependencyFacets(secretRows, attemptRows) {
  const secretsFacet = defineFacet((host) => {
    host.serve(Secrets, (_params, self) => ({
      put: async ({ thing, value }, ctx) => {
        const token = randomUUID();
        secretRows.set(token, { thing: String(thing), value: new Uint8Array(value) });
        return token;
      },
      get: async ({ thing, token }) => {
        const row = secretRows.get(token);
        if (!row || row.thing !== String(thing)) throw new Error("secret item-missing");
        return new Uint8Array(row.value);
      },
      replace: async ({ thing, token, value }) => {
        const row = secretRows.get(token);
        if (!row || row.thing !== String(thing)) throw new Error("secret item-missing");
        row.value = new Uint8Array(value);
        return null;
      },
      remove: async ({ token }) => {
        secretRows.delete(token);
        return null;
      },
      keepOnly: async ({ thing, tokens }) => {
        const keep = new Set(tokens ?? []);
        for (const [token, row] of secretRows) {
          if (row.thing === String(thing) && !keep.has(token)) secretRows.delete(token);
        }
        return null;
      },
      seal: () => { throw new Error("seal not used in tests"); },
      unseal: () => { throw new Error("unseal not used in tests"); },
      stageRecoveryKey: () => { throw new Error("not used"); },
      unstageRecoveryKey: () => { throw new Error("not used"); },
    }));
  });

  const authFacet = defineFacet((host) => {
    host.serve(CredentialFlows, {
      compose: (table) => {
        const map = new Map();
        for (const { value, plugin } of table) {
          for (const flow of value) if (!map.has(flow.flow)) map.set(flow.flow, { value: flow, plugin });
        }
        return map;
      },
    });
    host.serve(CredentialSignIns, ({ person }, self) => {
      const key = String(person);
      const bucket = () => {
        if (!attemptRows.has(key)) attemptRows.set(key, new Map());
        return attemptRows.get(key);
      };
      return {
        attempt: constant(null),
        start: async () => randomUUID(),
        answer: async () => null,
        cancel: async ({ attempt }) => { bucket().delete(String(attempt)); return null; },
        hold: async ({ flow, credential }) => {
          const attempt = randomUUID();
          bucket().set(attempt, { flow, thing: null, credential });
          return attempt;
        },
        adopt: async ({ attempt, flow, thing }, ctx) => {
          const entry = bucket().get(String(attempt));
          if (!entry || (flow !== undefined && entry.flow !== flow) ||
              (thing !== undefined && (thing ?? null) !== entry.thing)) {
            throw invalid("args", "test: unknown attempt");
          }
          bucket().delete(String(attempt));
          return { flow: entry.flow, thing: entry.thing, credential: entry.credential };
        },
      };
    });
  });

  const providersFacet = defineFacet((host) => {
    host.serve(ModelDefinitions, {
      compose: (table) => {
        const map = new Map();
        for (const { value, plugin } of table) {
          for (const source of value) if (!map.has(source.kind)) map.set(source.kind, { value: source, plugin });
        }
        return map;
      },
    });
  });

  return [
    { name: "pi.secrets", facet: secretsFacet },
    { name: "pi.auth", facet: authFacet },
    { name: "pi.providers", facet: providersFacet },
  ];
}

async function waitFor(check, label, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = await check();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  assert.fail(`timed out waiting for ${label}`);
}

describe("PhalaAciModels kindServer with isolated Secrets, catalog and E2EE", () => {
  let k;
  let secretRows;
  let attemptRows;
  let oldFetch;
  let catalogRequests;
  let catalogByKey;
  let failCatalog;

  beforeEach(async () => {
    secretRows = new Map();
    attemptRows = new Map();
    catalogRequests = [];
    failCatalog = false;
    catalogByKey = new Map([
      ["sk-key-alpha-000001", [rawModel("alpha/tee-model"), rawModel("alpha/public-only", { is_tee: false })]],
      ["sk-key-beta-000002", [rawModel("beta/tee-model")]],
    ]);
    oldFetch = globalThis.fetch;
    globalThis.fetch = async (input, init) => {
      const url = String(input);
      if (!url.endsWith("/v1/models")) throw new Error(`unexpected network in test: ${url}`);
      const auth = new Headers(init?.headers).get("authorization") ?? "";
      const key = auth.replace(/^Bearer\s+/i, "");
      catalogRequests.push(key);
      if (failCatalog) return jsonResponse({ error: `echo ${key}` }, 503);
      return jsonResponse({ data: catalogByKey.get(key) ?? [] }, 200, { etag: `"${key.length}-${catalogRequests.length}"` });
    };
    k = await kindServer(
      { name: phalaAciPlugin.name, root: ROOT, server: phalaServer },
      PhalaAciModels,
      context,
      makeDependencyFacets(secretRows, attemptRows),
    );
  });

  afterEach(async () => {
    globalThis.fetch = oldFetch;
    await k.close();
  });

  async function makeSignedIn(person, key, name) {
    const attempt = await holdAttempt(person.person, { type: "api_key", key });
    const made = await k.things.make({
      kind: PhalaAciModels.name,
      name,
      workspace: k.pi,
      input: { attempt },
      by: { kind: "person", person: person.person },
    }, context);
    return typeof made === "string" ? made : made.thing;
  }

  async function holdAttempt(person, credential) {
    return k.host.root(async (ctx) => {
      const holder = await ctx.get(CredentialSignIns, { person });
      return holder.hold({ flow: flowOf(PhalaAciModels), credential }, ctx);
    }, context);
  }

  async function localAccount(thing) {
    return k.host.root((ctx) => ctx.get(PhalaAccountState, { thing }), context);
  }

  async function authOf(thing, e2ee) {
    return k.host.root(async (ctx) => {
      const account = await ctx.get(PhalaAccountState, { thing });
      return account.requestAuth({ e2ee }, ctx);
    }, context);
  }

  async function refreshOf(thing) {
    return k.host.root(async (ctx) => {
      const account = await ctx.get(PhalaAccountState, { thing });
      return account.refresh({}, ctx);
    }, context);
  }

  it("keeps two instances isolated, switches account without stale keys, survives reload and signs out cleanly", async () => {
    const ann = await k.person("Ann");
    const reader = await k.person("Reader");
    const thingA = await makeSignedIn(ann, "sk-key-alpha-000001", "Alpha account");
    const thingB = await makeSignedIn(ann, "sk-key-beta-000002", "Beta account");

    const authA0 = await authOf(thingA, false);
    const authB0 = await authOf(thingB, false);
    assert.equal(authA0.auth.apiKey, "sk-key-alpha-000001");
    assert.equal(authB0.auth.apiKey, "sk-key-beta-000002");
    const routeA0 = parsePhalaAuthBaseUrl(authA0.auth.baseUrl);
    const routeB0 = parsePhalaAuthBaseUrl(authB0.auth.baseUrl);
    assert.equal(routeA0.e2eeEnabled, false);
    assert.notEqual(routeA0.scope, routeB0.scope);

    // Viewer sees models and status, but cannot authorize, refresh or use Admin methods.
    await k.role(k.pi, thingA, { kind: "person", person: reader.person }, "viewer");
    await k.holding(reader, k.pi, thingA, async (ref) => {
      assert.equal(ref.authorize, undefined);
      assert.equal(ref.refreshModels, undefined);
      assert.equal(ref.setE2ee, undefined);
      assert.equal(ref.signOut, undefined);
    });

    await refreshOf(thingA);
    await refreshOf(thingB);

    // ModelDefinitions contribution returns pi-ai definitions for offered models only.
    await k.host.root(async (ctx) => {
      const registry = await k.host.registry(ModelDefinitions, ctx);
      const source = registry.value.get(PhalaAciModels.name).value;
      const definition = await source.definition(thingA, "alpha/tee-model", ctx);
      assert.equal(definition.id, "alpha/tee-model");
      assert.equal(definition.api, "phala-aci-completions");
      assert.equal(definition.compat.thinkingFormat, "openrouter");
      assert.equal(definition.thinkingLevelMap.off, "none");
      assert.equal(await source.definition(thingA, "beta/tee-model", ctx), undefined);
      assert.equal(await source.definition(thingA, "alpha/public-only", ctx), undefined);
    }, context);

    // E2EE is explicit in auth.baseUrl, with a fresh route generation on change/replacement.
    await k.holding(ann, k.pi, thingA, async (ref, ctx) => {
      await ref.setE2ee({ enabled: true }, ctx);
    });
    const authAE2ee = await authOf(thingA, true);
    assert.equal(parsePhalaAuthBaseUrl(authAE2ee.auth.baseUrl).mode, "e2ee");

    // Replace A's account with B's key on thingA: key, scope and catalog do not cross over.
    const switchAttempt = await holdAttempt(ann.person, { type: "api_key", key: "sk-key-beta-000002" });
    await k.holding(ann, k.pi, thingA, async (ref, ctx) => {
      await ref.signInAgain({ attempt: switchAttempt }, ctx);
    });
    const authA1 = await authOf(thingA, false);
    assert.equal(authA1.auth.apiKey, "sk-key-beta-000002");
    assert.notEqual(parsePhalaAuthBaseUrl(authA1.auth.baseUrl).scope, routeA0.scope);
    assert.equal((await authOf(thingB, false)).auth.apiKey, "sk-key-beta-000002");
    // Same key on two things still gets different route scopes (no router sharing).
    assert.notEqual(parsePhalaAuthBaseUrl(authA1.auth.baseUrl).scope, routeB0.scope);
    assert.ok(![...secretRows.values()].some((row) => new TextDecoder().decode(row.value).includes("sk-key-alpha-000001")));

    await refreshOf(thingA);
    await k.holding(ann, k.pi, thingA, async (ref) => {
      const watch = await ref.models.watch(context);
      const ids = watch.value.rows.map(({ model }) => model);
      await watch.stop();
      assert.deepEqual(ids, ["beta/tee-model"]);
    });

    // Reload keeps the thing value and persisted catalog, and starts a fresh route scope.
    await k.holding(ann, k.pi, thingA, async (ref, ctx) => {
      await ref.setE2ee({ enabled: true }, ctx);
    });
    const beforeReloadScope = parsePhalaAuthBaseUrl((await authOf(thingA, true)).auth.baseUrl).scope;
    await k.reload();
    const authAfterReload = await authOf(thingA, true);
    assert.equal(parsePhalaAuthBaseUrl(authAfterReload.auth.baseUrl).mode, "e2ee");
    assert.notEqual(parsePhalaAuthBaseUrl(authAfterReload.auth.baseUrl).scope, beforeReloadScope);
    await k.holding(ann, k.pi, thingA, async (ref) => {
      assert.equal(ref.e2ee.value, true);
    });
    await k.host.root(async (ctx) => {
      const account = await ctx.get(PhalaAccountState, { thing: thingA });
      const restored = await account.definition({ model: "beta/tee-model" }, ctx);
      assert.equal(restored.id, "beta/tee-model");
    }, context);

    // Concurrent replacements are serialized: the last committed row's Secret
    // is never removed by an earlier sign-in's keepOnly cleanup.
    for (let round = 0; round < 4; round++) {
      const key1 = `sk-race-one-${round}-abcdef`;
      const key2 = `sk-race-two-${round}-abcdef`;
      const [a1, a2] = await Promise.all([
        holdAttempt(ann.person, { type: "api_key", key: key1 }),
        holdAttempt(ann.person, { type: "api_key", key: key2 }),
      ]);
      await k.host.root(async (ctx) => {
        const account = await ctx.get(PhalaAccountState, { thing: thingA });
        await Promise.all([
          account.replaceCredential({ person: ann.person, attempt: a1 }, ctx),
          account.replaceCredential({ person: ann.person, attempt: a2 }, ctx),
        ]);
      }, context);
      const auth = await authOf(thingA, false);
      assert.ok([key1, key2].includes(auth.auth.apiKey));
      const remaining = [...secretRows.values()].filter((row) => row.thing === String(thingA));
      assert.equal(remaining.length, 1);
      assert.ok(new TextDecoder().decode(remaining[0].value).includes(auth.auth.apiKey));
    }

    // Sign out removes all Secrets for this thing and refuses further auth; thingB is untouched.
    await k.holding(ann, k.pi, thingA, async (ref, ctx) => {
      await ref.signOut({}, ctx);
    });
    assert.equal([...secretRows.values()].filter((row) => row.thing === String(thingA)).length, 0);
    await assert.rejects(authOf(thingA, false));
    await k.holding(ann, k.pi, thingA, async (ref) => {
      assert.equal(ref.info.value.status, "signInAgain");
      const watch = await ref.models.watch(context);
      assert.equal(watch.value.rows.length, 0);
      await watch.stop();
    });
    assert.equal((await authOf(thingB, false)).auth.apiKey, "sk-key-beta-000002");
  });

  it("keeps last-good models on failed refresh and never puts reflected keys into error text", async () => {
    const ann = await k.person("Ann");
    const thing = await makeSignedIn(ann, "sk-key-alpha-000001", "Alpha");
    await refreshOf(thing);
    failCatalog = true;
    let error;
    try {
      await refreshOf(thing);
      assert.fail("refresh should fail");
    } catch (caught) {
      error = caught;
    }
    assert.doesNotMatch(String(error?.message), /sk-key-alpha-000001/);
    await k.host.root(async (ctx) => {
      const account = await ctx.get(PhalaAccountState, { thing });
      const definition = await account.definition({ model: "alpha/tee-model" }, ctx);
      assert.equal(definition.id, "alpha/tee-model");
    }, context);
  });
});
