import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createModels, InMemoryModelsStore } from '@earendil-works/pi-ai';
import { completeSimple, isContextOverflow, isRetryableAssistantError } from '@earendil-works/pi-ai/compat';
import { streamWithAciTransport } from '../core/src/inference-stream.ts';

// This test supplies a Pi host below. Resolve the extension's two host exports
// from that boundary instead of loading an unrelated standalone Pi CLI.
const extension = new URL('../core/index.ts', import.meta.url).href;
const host = registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === '@earendil-works/pi-coding-agent' && context.parentURL === extension) {
      return { url: new URL('./fixtures/pi-host.mjs', import.meta.url).href, shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
});
const { createProvider } = await import(extension).finally(() => host.deregister());

const baseUrl = 'https://stub-gateway.example/v1';
const model = {
  id: 'broken-proof', name: 'Broken proof', provider: 'phala-test',
  baseUrl, api: 'openai-completions', reasoning: false, input: ['text'],
  cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 }, contextWindow: 8192, maxTokens: 512,
};

function fakePi() {
  const handlers = new Map();
  let provider;
  return {
    get provider() { return provider; },
    registerProvider(providerOrId, config) {
      provider = typeof providerOrId === 'string' ? config : providerOrId;
    },
    registerCommand() {},
    on(event, handler) { handlers.set(event, handler); },
    async emit(event, data, selected) {
      await handlers.get(event)?.(data, { cwd: process.cwd(), model: selected, isProjectTrusted: () => false });
    },
  };
}

function fixtureAgent(t) {
  const dir = mkdtempSync(join(tmpdir(), 'phala-pi-test-'));
  const originalAgentDir = process.env.PI_CODING_AGENT_DIR;
  const originalKey = process.env.PHALA_TEST_LLM_API_KEY;
  process.env.PI_CODING_AGENT_DIR = dir;
  process.env.PHALA_TEST_LLM_API_KEY = 'fixture-llm-key';
  t.after(() => {
    if (originalAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = originalAgentDir;
    if (originalKey === undefined) delete process.env.PHALA_TEST_LLM_API_KEY;
    else process.env.PHALA_TEST_LLM_API_KEY = originalKey;
    rmSync(dir, { recursive: true, force: true });
  });
}

test('an unused provider makes no requests; catalog refresh and chat admission are independent', async (t) => {
  fixtureAgent(t);

  const net = t.mock.method(globalThis, 'fetch', async (input, init) => {
    const request = new Request(input, init);
    switch (new URL(request.url).pathname) {
      case '/v1/aci/attestation': return new Response(null, { status: 503 });
      case '/v1/models': return Response.json({ data: [{ id: model.id, is_tee: true }] });
      case '/unrelated': return new Response('untouched');
      default: throw new Error('Unexpected request: ' + request.url);
    }
  });
  const errors = t.mock.method(console, 'error', () => {});
  const pi = fakePi();
  await createProvider({
    providerId: model.provider,
    apiKeyEnv: 'PHALA_TEST_LLM_API_KEY',
    envPrefix: 'PHALA_TEST',
    defaultBaseUrl: baseUrl,
    fallbackModels: [{ ...model, id: 'local-fallback' }],
    oauth: {
      name: 'Phala Test OAuth',
      login: async () => ({ refresh: '', access: 'oauth-token-1', expires: Date.now() + 60_000 }),
      refreshToken: async (c) => c,
      getApiKey: (c) => c.access,
    },
  })(pi);
  assert.deepEqual(pi.provider.getModels().map(({ id }) => id), ['local-fallback']);
  await pi.emit('session_start', {}, { provider: 'another-provider' });
  assert.equal(net.mock.callCount(), 0);

  // Pi's standalone APIs dispatch by the published model's API ID, not by
  // registerProvider(). Never fall back to an unpinned built-in encoder there.
  const definition = pi.provider.getModels()[0];
  const standalone = { ...model, ...definition };
  await assert.rejects(completeSimple(standalone, { messages: [] }, {
    apiKey: 'fixture-llm-key', fetch: globalThis.fetch, maxRetries: 0,
  }), /No API provider registered/);
  assert.equal(net.mock.callCount(), 0);
  assert.equal(await (await fetch('https://stub-gateway.example/unrelated', { method: 'POST' })).text(), 'untouched');

  await pi.emit('model_select', { model }, model);
  for (let tries = 0; tries < 50 && pi.provider.getModels()[0]?.id !== model.id; tries++) {
    await new Promise(setImmediate);
  }
  assert.deepEqual(pi.provider.getModels().map(({ id }) => id), [model.id]);
  const stream = pi.provider.streamSimple({ ...model, api: 'phala-aci-completions' }, {
    messages: [{ role: 'user', content: [{ type: 'text', text: 'do not transmit this' }], timestamp: 1 }],
  }, { apiKey: 'fixture-llm-key' });
  const result = await stream.result();
  assert.equal(result.stopReason, 'error');
  assert.match(result.errorMessage, /no inference request was sent|inference request was not sent/i);
  assert.equal(isRetryableAssistantError(result), false);

  const classification = await pi.provider.classify({
    ...model, type: 'classifier', api: 'typesafe-system-one',
  }, {
    state: { text: 'do not transmit this either' },
    questions: { test: { type: 'bool', instructions: 'classify', criteria: { true: 'yes', false: 'no' } } },
  }, { apiKey: 'fixture-llm-key', maxRetries: 3 });
  assert.equal(classification.stopReason, 'error');
  assert.match(classification.errorMessage, /no inference request was sent|inference request was not sent/i);

  assert.deepEqual(net.mock.calls.slice(1).map(({ arguments: args }) => (
    new URL(new Request(...args).url).pathname
  )).sort(), ['/v1/aci/attestation', '/v1/models']);
  // Credentials can change while a session stays on the same model.
  const beforeRotation = net.mock.callCount();
  process.env.PHALA_TEST_LLM_API_KEY = 'rotated-llm-key';
  const next = pi.provider.streamSimple({ ...model, api: 'phala-aci-completions' }, { messages: [] }, {
    apiKey: 'request-only-key',
  });
  assert.match((await next.result()).errorMessage, /no inference request was sent/i);
  assert.deepEqual(net.mock.calls.slice(beforeRotation).map(({ arguments: args }) => {
    const request = new Request(...args);
    return [new URL(request.url).pathname, request.headers.get('authorization')];
  }), [['/v1/aci/attestation', 'Bearer rotated-llm-key']]);
  assert.equal(errors.mock.callCount(), 0);
  await pi.emit('session_shutdown', {}, model);
});

test('concurrent Phala calls keep their own inference credentials', async (t) => {
  fixtureAgent(t);
  const sent = [];
  t.mock.method(globalThis, 'fetch', async (input, init) => {
    const request = new Request(input, init);
    sent.push([new URL(request.url).pathname, request.headers.get('authorization')]);
    return Response.json({ error: { message: 'fixture response' } }, { status: 403 });
  });
  const pi = fakePi();
  await createProvider({
    providerId: model.provider,
    apiKeyEnv: 'PHALA_TEST_LLM_API_KEY',
    envPrefix: 'PHALA_TEST',
    defaultBaseUrl: baseUrl,
  }, { pinning: { enabled: false } })(pi);
  t.after(() => pi.emit('session_shutdown', {}, model));

  const chat = pi.provider.streamSimple({ ...model, api: 'phala-aci-completions' }, {
    messages: [{ role: 'user', content: 'fixture', timestamp: 1 }],
  }, { apiKey: 'chat-fixture-key' });
  const classifier = pi.provider.classify({
    ...model, type: 'classifier', api: 'typesafe-system-one',
  }, {
    state: { text: 'fixture' },
    questions: { test: { type: 'bool', instructions: 'classify', criteria: { true: 'yes', false: 'no' } } },
  }, { apiKey: 'classifier-fixture-key' });
  await Promise.all([chat.result(), classifier]);
  assert.deepEqual(sent.sort(), [
    ['/v1/chat/completions', 'Bearer chat-fixture-key'],
    ['/v1/systemone', 'Bearer classifier-fixture-key'],
  ]);
});

test('a dispatched Phala request is not retried by the SDK or Pi', async () => {
  const message = "This model's maximum context length is 8192 tokens.";
  assert.equal(isContextOverflow({ stopReason: 'error', errorMessage: message }), true);
  for (const [failure, reply] of [
    ['transport', () => { throw new TypeError('fetch failed'); }],
    ['context limit', () => Response.json({ error: { message, code: 'context_length_exceeded' } }, { status: 400 })],
  ]) {
    let attempts = 0;
    const result = await streamWithAciTransport(model, {
      messages: [{ role: 'user', content: 'once', timestamp: 1 }],
    }, { apiKey: 'fixture-llm-key', maxRetries: 3 }, async () => {
      attempts++;
      return reply();
    }).result();
    assert.equal(attempts, 1, failure);
    assert.equal(result.stopReason, 'error', failure);
    assert.equal(isContextOverflow(result, model.contextWindow), false, failure);
    assert.equal(isRetryableAssistantError(result), false, failure);
    assert.match(result.errorMessage, /not automatically resubmitted/, failure);
  }
});

function memoryCredentialStore(initial) {
  const map = new Map(Object.entries(initial ?? {}));
  return {
    async read(providerId) { return map.get(providerId); },
    async list() { return [...map.entries()].map(([providerId, cred]) => ({ providerId, type: cred.type })); },
    async modify(providerId, fn) {
      const next = await fn(map.get(providerId));
      if (next === undefined) map.delete(providerId);
      else map.set(providerId, next);
      return next;
    },
    async delete(providerId) { map.delete(providerId); },
  };
}

test('Pi Models.refresh resolves credentials cleanly: zero errors when unconfigured, refreshes when configured, and falls back silently on outage', async (t) => {
  fixtureAgent(t);
  delete process.env.PHALA_TEST_LLM_API_KEY;

  let mode = 'env';
  let catalogRequests = 0;
  let registerCount = 0;
  const authHeaders = [];
  t.mock.method(globalThis, 'fetch', async (input, init) => {
    const request = new Request(input, init);
    if (new URL(request.url).pathname === '/v1/models') {
      catalogRequests++;
      authHeaders.push(request.headers.get('authorization'));
      if (mode === '503') return new Response(null, { status: 503 });
      return Response.json({ data: [{ id: `phala/fresh-${mode}`, is_tee: true }] });
    }
    throw new Error('Unexpected request: ' + request.url);
  });

  const pi = fakePi();
  const origRegister = pi.registerProvider.bind(pi);
  pi.registerProvider = (providerOrId, config) => {
    registerCount++;
    origRegister(providerOrId, config);
  };

  await createProvider({
    providerId: model.provider,
    apiKeyEnv: 'PHALA_TEST_LLM_API_KEY',
    envPrefix: 'PHALA_TEST',
    defaultBaseUrl: baseUrl,
    fallbackModels: [{ ...model, id: 'local-fallback' }],
    oauth: {
      name: 'Phala Test OAuth',
      login: async () => ({ refresh: '', access: 'oauth-token-1', expires: Date.now() + 60_000 }),
      refreshToken: async (c) => c,
      getApiKey: (c) => c.access,
    },
  })(pi);
  await pi.emit('session_start', {}, { provider: 'anthropic', id: 'claude-sonnet-4' });
  const baselineRegisters = registerCount;

  const credentials = memoryCredentialStore();
  let envKey;
  const models = createModels({
    credentials,
    authContext: {
      env: async (name) => (name === 'PHALA_TEST_LLM_API_KEY' ? envKey : undefined),
      fileExists: async () => false,
    },
    modelsStore: new InMemoryModelsStore(),
  });
  models.setProvider(pi.provider);

  // 1. Unconfigured install: no env var, no stored credential -> 0 requests and 0 refresh errors.
  const unconfigured = await models.refresh({ allowNetwork: true });
  assert.equal(unconfigured.errors.size, 0);
  assert.equal(catalogRequests, 0);
  assert.equal((await models.getAvailable()).length, 0);

  // 2. Configured via env API key while another provider is active -> refreshes cleanly without re-registering.
  envKey = 'env-api-key';
  const fromEnv = await models.refresh({ allowNetwork: true });
  assert.equal(fromEnv.errors.size, 0);
  assert.equal(catalogRequests, 1);
  assert.equal(registerCount, baselineRegisters);
  assert.deepEqual((await models.getAvailable()).map((m) => [m.id, m.api]), [['phala/fresh-env', 'phala-aci-completions']]);

  // 3. Stored api_key credential (without env var) -> refreshes with stored key.
  envKey = undefined;
  mode = 'stored';
  await credentials.modify(model.provider, async () => ({ type: 'api_key', key: 'stored-api-key' }));
  const fromStored = await models.refresh({ allowNetwork: true });
  assert.equal(fromStored.errors.size, 0);
  assert.equal(catalogRequests, 2);
  assert.deepEqual((await models.getAvailable()).map((m) => m.id), ['phala/fresh-stored']);

  // 4. Stored OAuth credential -> refreshes with OAuth token, respects freshness, and falls back silently on 503.
  mode = 'oauth';
  await credentials.modify(model.provider, async () => ({
    type: 'oauth',
    access: 'oauth-token-1',
    refresh: '',
    expires: Date.now() + 60_000,
  }));
  const fromOAuth = await models.refresh({ allowNetwork: true });
  assert.equal(fromOAuth.errors.size, 0);
  assert.equal(catalogRequests, 3);
  assert.deepEqual((await models.getAvailable()).map((m) => m.id), ['phala/fresh-oauth']);

  // Within freshness window without force -> 0 extra requests.
  const cached = await models.refresh({ allowNetwork: true });
  assert.equal(cached.errors.size, 0);
  assert.equal(catalogRequests, 3);

  // With force: true and gateway 503 -> silent fallback, 0 errors surfaced, last-good catalog preserved.
  mode = '503';
  const outage = await models.refresh({ allowNetwork: true, force: true });
  assert.equal(outage.errors.size, 0);
  assert.equal(catalogRequests, 4);
  assert.deepEqual((await models.getAvailable()).map((m) => m.id), ['phala/fresh-oauth']);
  assert.deepEqual(authHeaders, [
    'Bearer env-api-key',
    'Bearer stored-api-key',
    'Bearer oauth-token-1',
    'Bearer oauth-token-1',
  ]);

  await pi.emit('session_shutdown', {}, { provider: 'anthropic', id: 'claude-sonnet-4' });
});
