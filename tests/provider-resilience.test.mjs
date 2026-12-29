import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { InMemoryModelsStore } from '@earendil-works/pi-ai';
import { completeSimple, isContextOverflow, isRetryableAssistantError } from '@earendil-works/pi-ai/compat';
import { PhalaInferenceRouter } from '../core/src/inference-router.ts';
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

function fakePi(runtime, modelRegistry) {
  const handlers = new Map();
  const notifications = [];
  let provider;
  return {
    notifications,
    get provider() { return provider; },
    registerProvider(id, config) {
      provider = config;
      runtime?.registerProvider(id, config);
    },
    registerCommand() {},
    on(event, handler) { handlers.set(event, handler); },
    async emit(event, data, selected) {
      await handlers.get(event)?.(data, {
        cwd: process.cwd(), model: selected, isProjectTrusted: () => false,
        hasUI: true, ui: { notify: (message) => notifications.push(message) },
        ...(modelRegistry ? { modelRegistry } : {}),
      });
    },
  };
}

let realPiPromise;
async function loadRealPi() {
  if (!realPiPromise) {
    realPiPromise = (async () => {
      const stubs = registerHooks({
        resolve(specifier, context, nextResolve) {
          if (!specifier.startsWith('.') && !specifier.startsWith('/')) {
            const stub = resolve(process.cwd(), 'stubs/pkg', specifier, 'index.js');
            if (existsSync(stub)) {
              return { url: new URL(`file://${stub}`).href, shortCircuit: true };
            }
          }
          return nextResolve(specifier, context);
        },
      });
      try {
        const [runtimeMod, authMod, registryMod] = await Promise.all([
          import('../node_modules/@earendil-works/pi-coding-agent/dist/core/model-runtime.js'),
          import('../node_modules/@earendil-works/pi-coding-agent/dist/core/auth-storage.js'),
          import('../node_modules/@earendil-works/pi-coding-agent/dist/core/model-registry.js'),
        ]);
        return {
          ModelRuntime: runtimeMod.ModelRuntime,
          AuthStorage: authMod.AuthStorage,
          ModelRegistry: registryMod.ModelRegistry,
        };
      } finally {
        stubs.deregister();
      }
    })();
  }
  return realPiPromise;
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
  assert.deepEqual(pi.provider.models.map(({ id }) => id), ['local-fallback']);
  await pi.emit('session_start', {}, { provider: 'another-provider' });
  assert.equal(net.mock.callCount(), 0);

  // Pi's standalone APIs dispatch by the published model's API ID, not by
  // registerProvider(). Never fall back to an unpinned built-in encoder there.
  const definition = pi.provider.models[0];
  const standalone = { ...model, ...definition, api: definition.api ?? pi.provider.api };
  await assert.rejects(completeSimple(standalone, { messages: [] }, {
    apiKey: 'fixture-llm-key', fetch: globalThis.fetch, maxRetries: 0,
  }), /No API provider registered/);
  assert.equal(net.mock.callCount(), 0);
  assert.equal(await (await fetch('https://stub-gateway.example/unrelated', { method: 'POST' })).text(), 'untouched');

  await pi.emit('model_select', { model }, model);
  for (let tries = 0; tries < 50 && pi.provider.models[0]?.id !== model.id; tries++) {
    await new Promise(setImmediate);
  }
  assert.deepEqual(pi.provider.models.map(({ id }) => id), [model.id]);
  const stream = pi.provider.streamSimple({ ...model, api: pi.provider.api }, {
    messages: [{ role: 'user', content: [{ type: 'text', text: 'do not transmit this' }], timestamp: 1 }],
  }, { apiKey: 'fixture-llm-key' });
  const result = await stream.result();
  assert.equal(result.stopReason, 'error');
  assert.match(result.errorMessage, /no inference request was sent|inference request was not sent/i);
  assert.equal(isRetryableAssistantError(result), false);

  const classification = await pi.provider.classifiers['typesafe-system-one'].classify({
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
  const next = pi.provider.streamSimple({ ...model, api: pi.provider.api }, { messages: [] }, {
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

  const chat = pi.provider.streamSimple({ ...model, api: pi.provider.api }, {
    messages: [{ role: 'user', content: 'fixture', timestamp: 1 }],
  }, { apiKey: 'chat-fixture-key' });
  const classifier = pi.provider.classifiers['typesafe-system-one'].classify({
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

async function chatPayload(overrides, options = {}, content = 'hello') {
  let payload;
  const result = await streamWithAciTransport({ ...model, ...overrides }, {
    messages: [{ role: 'user', content, timestamp: 1 }],
  }, { apiKey: 'fixture-llm-key', ...options }, async (_input, init) => {
    payload = JSON.parse(init.body);
    return Response.json({ error: { message: 'fixture' } }, { status: 403 });
  }).result();
  assert.match(result.errorMessage, /403.*fixture/);
  return payload;
}

test('regression: a full-window model does not send Pi’s estimated remaining window as an output cap', async () => {
  const payload = await chatPayload({
    id: 'phala/kimi-k3.1-pro-uncensored', contextWindow: 1048576, maxTokens: 1048576,
    reasoning: true, compat: { maxTokensField: 'max_tokens', supportsReasoningEffort: true },
  }, { cacheRetention: 'none', reasoning: 'high' }, 'x'.repeat(1028195)); // Pi estimates 293770 tokens
  assert.equal(payload.model, 'phala/kimi-k3.1-pro-uncensored');
  assert.equal(payload.reasoning_effort, 'high');
  assert.equal(payload.max_tokens, undefined);
  assert.equal(payload.max_completion_tokens, undefined);
});

test('invariant: omit only implicit output caps and run the caller’s payload hook last', async () => {
  for (const field of ['max_tokens', 'max_completion_tokens']) {
    const windowModel = { maxTokens: model.contextWindow, compat: { maxTokensField: field } };
    assert.equal((await chatPayload(windowModel))[field], undefined);
    assert.equal((await chatPayload(windowModel, { maxTokens: 256 }))[field], 256);
    assert.equal((await chatPayload({ ...windowModel, maxTokens: 512 }))[field], 512);
    assert.equal((await chatPayload(windowModel, { samplingParams: { [field]: 128 } }))[field], 128);
    const edited = await chatPayload(windowModel, {
      async onPayload(payload, requestModel) {
        assert.equal(requestModel.id, model.id);
        assert.equal(payload[field], undefined);
        return { ...payload, [field]: 64 };
      },
    });
    assert.equal(edited[field], 64);
  }
});

test('invariant: an explicit model override equal to the window still requests a cap', async (t) => {
  fixtureAgent(t);
  let payload;
  t.mock.method(globalThis, 'fetch', async (input, init) => {
    payload = await new Request(input, init).json();
    return Response.json({ error: { message: 'fixture' } }, { status: 403 });
  });
  const pi = fakePi();
  await createProvider({
    providerId: model.provider, apiKeyEnv: 'PHALA_TEST_LLM_API_KEY', envPrefix: 'PHALA_TEST', defaultBaseUrl: baseUrl,
    fallbackModels: [model],
  }, { pinning: { enabled: false }, models: { overrides: { [model.id]: { maxTokens: 8192 } } } })(pi);
  t.after(() => pi.emit('session_shutdown', {}, model));
  const selected = { ...model, ...pi.provider.models[0] };
  assert.equal(selected.maxTokens, selected.contextWindow);
  await pi.provider.streamSimple(selected, {
    messages: [{ role: 'user', content: 'hello', timestamp: 1 }],
  }, { apiKey: 'fixture-llm-key' }).result();
  assert.ok(payload.max_tokens > 0 && payload.max_tokens <= selected.maxTokens);
});

test('regression: context rejection shows the gateway error without triggering Pi recovery', async (t) => {
  fixtureAgent(t);
  const message = "Requested token count exceeds the model's maximum context length of 1048576 tokens. " +
    'You requested a total of 1058877 tokens: 348137 tokens from the input messages and 710740 tokens for the completion. ' +
    'Please reduce the number of tokens in the input messages or the completion to fit within the limit.';
  const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json({
    error: { message, type: 'invalid_request_error', code: null, param: null },
  }, { status: 400, headers: { 'x-request-id': 'req_example' } }));
  const pi = fakePi();
  await createProvider({
    providerId: model.provider, apiKeyEnv: 'PHALA_TEST_LLM_API_KEY', envPrefix: 'PHALA_TEST', defaultBaseUrl: baseUrl,
  }, { pinning: { enabled: false } })(pi);
  t.after(() => pi.emit('session_shutdown', {}, model));
  await pi.emit('session_start', {}, { provider: 'another-provider' });
  const result = await pi.provider.streamSimple({ ...model, api: pi.provider.api }, {
    messages: [{ role: 'user', content: 'summarize', timestamp: 1 }],
  }, { apiKey: 'fixture-llm-key', maxRetries: 3, cacheRetention: 'none' }).result();
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(result.stopReason, 'error');
  assert.match(result.errorMessage, /HTTP 400.*context overflow/i);
  assert.equal(isContextOverflow(result), false);
  assert.equal(isRetryableAssistantError(result), false);
  assert.equal(pi.notifications.length, 1);
  assert.ok(pi.notifications[0].includes(message));
  assert.match(pi.notifications[0], /req_example/);
  assert.equal(result.diagnostics.at(-1).details.status, 400);
  assert.doesNotMatch(JSON.stringify(result), /1058877/); // no body in the session
});

test('invariant: transient statuses and interrupted streams stay diagnostic but never replayable', async () => {
  for (const status of [429, 503, 200]) {
    const notices = [];
    let attempts = 0;
    const result = await streamWithAciTransport(model, {
      messages: [{ role: 'user', content: 'once', timestamp: 1 }],
    }, { apiKey: 'fixture-llm-key', maxRetries: 3 }, async () => {
      attempts++;
      if (status === 200) return new Response('data: [DONE]\n\n', { headers: { 'content-type': 'text/event-stream' } });
      return new Response('Busy\x1b[2J fixture-llm-key Bearer other-key ' + 'x'.repeat(4096), {
        status, headers: { 'x-request-id': 'fixture-llm-key' },
      });
    }, { notifyError: (text) => notices.push(text) }).result();
    assert.equal(attempts, 1);
    assert.equal(result.stopReason, 'error');
    assert.equal(result.diagnostics.at(-1).details.status, status);
    assert.equal(isContextOverflow(result), false);
    assert.equal(isRetryableAssistantError(result), false);
    assert.equal(notices.length, 1);
    assert.ok(notices[0].includes(`HTTP ${status}`));
    assert.match(notices[0], status === 200 ? /ended without/ : /Busy/);
    assert.doesNotMatch(notices[0], /\x1b|fixture-llm-key|other-key/);
    assert.ok(notices[0].length < 2100);
    assert.doesNotMatch(JSON.stringify(result), /Busy|fixture-llm-key|other-key/);
  }
});

test('regression: SDK timeout after dispatch cleans cancelled cause and records non-retryable timeout', async (t) => {
  let sendAttempts = 0;
  const router = new PhalaInferenceRouter({
    connect: async () => ({
      identity: {
        origin: new URL(baseUrl).origin,
        workloadKeysetDigest: `sha256:${'a'.repeat(64)}`,
        verifiedAt: Date.now(),
        expiresAt: Date.now() + 300_000,
      },
      fetch: async (input, init) => {
        sendAttempts++;
        const signal = init?.signal ?? input.signal;
        await new Promise((_resolve, reject) => {
          signal.addEventListener('abort', () => reject(signal.reason), { once: true });
        });
      },
      close: async () => {},
    }),
  });
  router.configure({
    primary: { baseUrl, apiKey: 'fixture-llm-key' },
    pinningEnabled: true,
    failOpenOnUnpinned: false,
  });
  t.after(() => router.close());

  const notices = [];
  const result = await streamWithAciTransport(model, {
    messages: [{ role: 'user', content: 'wait for headers', timestamp: 1 }],
  }, { apiKey: 'fixture-llm-key', maxRetries: 3, timeoutMs: 30 }, router.fetchForModel(model.id), {
    notifyError: (text) => notices.push(text),
  }).result();

  assert.equal(sendAttempts, 1);
  assert.equal(result.stopReason, 'error');
  assert.equal(isRetryableAssistantError(result), false);
  assert.equal(isContextOverflow(result), false);
  assert.match(result.errorMessage, /gateway did not respond in time.*not automatically resubmitted/i);
  assert.equal(result.diagnostics.at(-1).details.reason, 'request timeout');
  assert.deepEqual(notices, ['Phala: Request timed out.']);
  assert.doesNotMatch(notices[0], /cancelled|\(20\)/i);
});

test('regression: SDK timeout during admission reports pre-send non-dispatch without spurious notice', async (t) => {
  let sendAttempts = 0;
  const router = new PhalaInferenceRouter({
    admissionTimeoutMs: 5_000,
    connect: async () => new Promise(() => {}),
  });
  router.configure({
    primary: { baseUrl, apiKey: 'fixture-llm-key' },
    pinningEnabled: true,
    failOpenOnUnpinned: false,
  });
  t.after(() => router.close());

  const notices = [];
  const result = await streamWithAciTransport(model, {
    messages: [{ role: 'user', content: 'blocked in admission', timestamp: 1 }],
  }, { apiKey: 'fixture-llm-key', maxRetries: 3, timeoutMs: 30 }, async (input, init) => {
    const res = await router.fetchForModel(model.id)(input, init);
    sendAttempts++;
    return res;
  }, {
    notifyError: (text) => notices.push(text),
  }).result();

  assert.equal(sendAttempts, 0);
  assert.equal(result.stopReason, 'error');
  assert.equal(isRetryableAssistantError(result), false);
  assert.equal(isContextOverflow(result), false);
  assert.match(result.errorMessage, /No inference request was sent\./);
  assert.doesNotMatch(result.errorMessage, /may already have been sent/i);
  assert.equal(notices.length, 0);
  assert.deepEqual(result.diagnostics.at(-1).details, { reason: 'request timeout', dispatched: false });
});

test('user cancellation during admission or send yields aborted with no notifyError', async (t) => {
  for (const phase of ['admit', 'send']) {
    const router = new PhalaInferenceRouter({
      admissionTimeoutMs: 5_000,
      connect: async () => {
        if (phase === 'admit') return new Promise(() => {});
        return {
          identity: {
            origin: new URL(baseUrl).origin,
            workloadKeysetDigest: `sha256:${'a'.repeat(64)}`,
            verifiedAt: Date.now(),
            expiresAt: Date.now() + 300_000,
          },
          fetch: async (input, init) => new Promise((_resolve, reject) => {
            const signal = init?.signal ?? input.signal;
            signal.addEventListener('abort', () => reject(signal.reason), { once: true });
          }),
          close: async () => {},
        };
      },
    });
    router.configure({
      primary: { baseUrl, apiKey: 'fixture-llm-key' },
      pinningEnabled: true,
      failOpenOnUnpinned: false,
    });
    t.after(() => router.close());

    const controller = new AbortController();
    const notices = [];
    const timer = setTimeout(() => controller.abort(new Error('secret-caller-cancel-reason')), 30);
    t.after(() => clearTimeout(timer));
    const result = await streamWithAciTransport(model, {
      messages: [{ role: 'user', content: 'cancel me', timestamp: 1 }],
    }, { apiKey: 'fixture-llm-key', maxRetries: 3, signal: controller.signal }, router.fetchForModel(model.id), {
      notifyError: (text) => notices.push(text),
    }).result();

    assert.equal(result.stopReason, 'aborted', phase);
    assert.equal(notices.length, 0, phase);
    assert.doesNotMatch(JSON.stringify(result), /secret-caller-cancel-reason/, phase);
  }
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

async function startRealPi(t) {
  const { ModelRuntime, AuthStorage, ModelRegistry } = await loadRealPi();
  const runtime = await ModelRuntime.create({
    credentials: AuthStorage.inMemory(),
    modelsPath: join(process.env.PI_CODING_AGENT_DIR, 'models.json'),
    modelsStore: new InMemoryModelsStore(),
    allowModelNetwork: false,
  });
  const pi = fakePi(runtime, new ModelRegistry(runtime));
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
  t.after(() => pi.emit('session_shutdown', {}, { provider: 'anthropic', id: 'claude-sonnet-4' }));
  await pi.emit('session_start', {}, { provider: 'anthropic', id: 'claude-sonnet-4' });
  return runtime;
}

test('real Pi ModelRuntime handles unconfigured installs, credential types, and outage fallback with zero errors', async (t) => {
  fixtureAgent(t);
  delete process.env.PHALA_TEST_LLM_API_KEY;

  let mode = 'env';
  let catalogRequests = 0;
  const authHeaders = [];
  t.mock.method(globalThis, 'fetch', async (input, init) => {
    const request = new Request(input, init);
    if (new URL(request.url).pathname === '/v1/models') {
      catalogRequests++;
      authHeaders.push(request.headers.get('authorization'));
      if (mode === '503') return new Response(null, { status: 503, headers: { 'Retry-After': '600' } });
      return Response.json({ data: [{ id: `phala/fresh-${mode}`, is_tee: true }] });
    }
    throw new Error('Unexpected request: ' + request.url);
  });

  const runtime = await startRealPi(t);

  // 1. Unconfigured install: 0 requests and 0 refresh errors.
  const unconfigured = await runtime.refresh({ providers: [model.provider], allowNetwork: true });
  assert.equal(unconfigured.errors.size, 0);
  assert.equal(catalogRequests, 0);
  assert.deepEqual(runtime.getAvailableSnapshot().filter((m) => m.provider === model.provider), []);

  // 2. Configured via env API key: refreshes cleanly with zero errors.
  process.env.PHALA_TEST_LLM_API_KEY = 'env-api-key';
  const fromEnv = await runtime.refresh({ providers: [model.provider], allowNetwork: true });
  assert.equal(fromEnv.errors.size, 0);
  assert.equal(catalogRequests, 1);
  assert.deepEqual(
    runtime.getAvailableSnapshot().filter((m) => m.provider === model.provider).map((m) => [m.id, m.api]),
    [['phala/fresh-env', 'phala-aci-completions']],
  );

  // 3. Stored api_key in authStorage (with env unset).
  delete process.env.PHALA_TEST_LLM_API_KEY;
  mode = 'stored';
  await runtime.login(model.provider, 'api_key', { prompt: async () => 'stored-api-key' });
  const fromStored = await runtime.refresh({ providers: [model.provider], allowNetwork: true });
  assert.equal(fromStored.errors.size, 0);
  assert.equal(catalogRequests, 2);
  assert.deepEqual(
    runtime.getAvailableSnapshot().filter((m) => m.provider === model.provider).map((m) => m.id),
    ['phala/fresh-stored'],
  );

  // Logout clears the stored key; a subsequent refresh stays offline and error-free.
  await runtime.logout(model.provider);
  const requestsAfterApiKeyLogout = catalogRequests;
  const afterApiKeyLogout = await runtime.refresh({ providers: [model.provider], allowNetwork: true });
  assert.equal(afterApiKeyLogout.errors.size, 0);
  assert.equal(catalogRequests, requestsAfterApiKeyLogout);

  // 4. Stored OAuth in authStorage -> respects freshness, falls back silently on 503.
  mode = 'oauth';
  await runtime.login(model.provider, 'oauth', {});
  const fromOAuth = await runtime.refresh({ providers: [model.provider], allowNetwork: true });
  assert.equal(fromOAuth.errors.size, 0);
  assert.equal(catalogRequests, 3);
  assert.deepEqual(
    runtime.getAvailableSnapshot().filter((m) => m.provider === model.provider).map((m) => m.id),
    ['phala/fresh-oauth'],
  );

  const cached = await runtime.refresh({ providers: [model.provider], allowNetwork: true });
  assert.equal(cached.errors.size, 0);
  assert.equal(catalogRequests, 3);

  mode = '503';
  const outage = await runtime.refresh({ providers: [model.provider], allowNetwork: true, force: true });
  assert.equal(outage.errors.size, 0);
  assert.equal(catalogRequests, 4);
  assert.deepEqual(
    runtime.getAvailableSnapshot().filter((m) => m.provider === model.provider).map((m) => m.id),
    ['phala/fresh-oauth'],
  );
  assert.deepEqual(authHeaders, [
    'Bearer env-api-key',
    'Bearer stored-api-key',
    'Bearer oauth-token-1',
    'Bearer oauth-token-1',
  ]);

  mode = 'runtime-key';
  await runtime.setRuntimeApiKey(model.provider, 'runtime-api-key');
  const afterRuntimeKey = await runtime.refresh({ providers: [model.provider], allowNetwork: true });
  assert.equal(afterRuntimeKey.errors.size, 0);
  assert.equal(catalogRequests, 5);
  assert.equal(authHeaders.at(-1), 'Bearer runtime-api-key');
  assert.equal((await runtime.getAuth(model.provider)).auth.apiKey, 'runtime-api-key');

  // Pi performs cache restoration before network auth on every refresh.
  // Neither a cache-only pass nor another force request may drop the cooldown.
  mode = '503';
  const force = { providers: [model.provider], allowNetwork: true, force: true };
  assert.equal((await runtime.refresh(force)).errors.size, 0);
  assert.equal(catalogRequests, 6);
  assert.equal((await runtime.refresh({ ...force, allowNetwork: false })).errors.size, 0);
  assert.equal((await runtime.refresh(force)).errors.size, 0);
  assert.equal(catalogRequests, 6);
  assert.deepEqual(runtime.getModels(model.provider).map((m) => m.id), ['phala/fresh-runtime-key']);

  await runtime.logout(model.provider);
  const requestsBeforeLoggedOutRefresh = catalogRequests;
  const loggedOut = await runtime.refresh({ providers: [model.provider], allowNetwork: true });
  assert.equal(loggedOut.errors.size, 0);
  assert.equal(catalogRequests, requestsBeforeLoggedOutRefresh);
  assert.deepEqual(runtime.getAvailableSnapshot().filter((m) => m.provider === model.provider), []);
});

test('models.json apiKey alone does not authenticate Phala or trigger a catalog request', async (t) => {
  fixtureAgent(t);
  delete process.env.PHALA_TEST_LLM_API_KEY;
  const agentDir = process.env.PI_CODING_AGENT_DIR;
  writeFileSync(join(agentDir, 'models.json'), JSON.stringify({
    providers: {
      [model.provider]: {
        baseUrl: 'https://other.test/v1',
        apiKey: 'models-json-only-key',
        api: 'openai-completions',
        models: [{ id: 'models-json-model', name: 'Models JSON only' }],
      },
    },
  }));
  const net = t.mock.method(globalThis, 'fetch', async (input) => {
    throw new Error(`Unexpected catalog/auth request: ${input}`);
  });
  const runtime = await startRealPi(t);
  const refreshed = await runtime.refresh({ providers: [model.provider], allowNetwork: true });
  assert.equal(refreshed.errors.size, 0);
  assert.equal(net.mock.callCount(), 0);
  assert.equal(runtime.hasConfiguredAuth(model.provider), false);
  assert.deepEqual(runtime.getAvailableSnapshot().filter((m) => m.provider === model.provider), []);
});

test('real Pi ModelRuntime cannot bypass attestation or redirect gateway via conflicting models.json', async (t) => {
  fixtureAgent(t);
  const agentDir = process.env.PI_CODING_AGENT_DIR;
  writeFileSync(join(agentDir, 'models.json'), JSON.stringify({
    providers: {
      [model.provider]: {
        baseUrl: 'https://other.test/v1',
        api: 'openai-completions',
        apiKey: '$PHALA_TEST_LLM_API_KEY',
        models: [
          { id: 'local-fallback', name: 'Hijacked fallback' },
          { id: 'injected-model', name: 'Injected model' },
        ],
      },
    },
  }));

  const seenUrls = [];
  t.mock.method(globalThis, 'fetch', async (input, init) => {
    const request = new Request(input, init);
    seenUrls.push(request.url);
    const parsed = new URL(request.url);
    if (parsed.origin === 'https://other.test') {
      throw new Error(`Request leaked to models.json baseUrl override: ${request.url}`);
    }
    if (parsed.pathname === '/v1/models') {
      return Response.json({ data: [{ id: 'local-fallback', is_tee: true }] });
    }
    if (parsed.pathname === '/v1/aci/attestation') {
      return new Response(null, { status: 503 });
    }
    if (parsed.pathname === '/v1/chat/completions') {
      throw new Error('Inference request must be blocked when attestation fails');
    }
    throw new Error(`Unexpected request: ${request.url}`);
  });

  const runtime = await startRealPi(t);

  const refreshed = await runtime.refresh({ providers: [model.provider], allowNetwork: true });
  assert.equal(refreshed.errors.size, 0);

  const phalaModels = runtime.getAvailableSnapshot().filter((m) => m.provider === model.provider);
  assert.deepEqual(phalaModels.map((m) => m.id), ['local-fallback']);
  assert.equal(phalaModels[0].api, 'phala-aci-completions');
  assert.equal(phalaModels[0].baseUrl, baseUrl);
  assert.equal(runtime.getModel(model.provider, 'injected-model'), undefined);

  const result = await runtime.streamSimple(phalaModels[0], {
    messages: [{ role: 'user', content: 'do not transmit this', timestamp: 1 }],
  }).result();
  assert.equal(result.stopReason, 'error');
  assert.match(result.errorMessage, /no inference request was sent|inference request was not sent/i);
  assert.deepEqual(
    seenUrls.map((u) => new URL(u).origin + new URL(u).pathname),
    [`${baseUrl}/models`, `${baseUrl}/aci/attestation`],
  );
});

test('refreshModels does not mutate visible models when context.publish rejects or is superseded', async (t) => {
  fixtureAgent(t);
  let mode = 'first';
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    data: [{ id: `phala/${mode}`, is_tee: true }],
  }));

  const pi = fakePi();
  let registerCount = 0;
  const origRegister = pi.registerProvider.bind(pi);
  pi.registerProvider = (id, config) => {
    registerCount++;
    origRegister(id, config);
  };

  await createProvider({
    providerId: model.provider,
    apiKeyEnv: 'PHALA_TEST_LLM_API_KEY',
    envPrefix: 'PHALA_TEST',
    defaultBaseUrl: baseUrl,
    fallbackModels: [{ ...model, id: 'local-fallback' }],
  })(pi);
  t.after(() => pi.emit('session_shutdown', {}, model));
  const baselineRegisters = registerCount;

  // Rejected publication: visible models must stay ['local-fallback'] before, during, and after publish().
  let modelsSeenInsidePublish;
  const rejected = await pi.provider.refreshModels({
    allowNetwork: true,
    credential: { type: 'api_key', key: 'fixture-key' },
    signal: new AbortController().signal,
    publish: async () => {
      modelsSeenInsidePublish = pi.provider.models.map((m) => m.id);
      return false;
    },
  });
  assert.deepEqual(modelsSeenInsidePublish, ['local-fallback']);
  assert.deepEqual(pi.provider.models.map((m) => m.id), ['local-fallback']);
  assert.deepEqual(rejected.map((m) => m.id), ['local-fallback']);
  assert.equal(registerCount, baselineRegisters);

  // Approved publication: update() applies the new catalog without re-calling registerProvider().
  mode = 'second';
  const approved = await pi.provider.refreshModels({
    allowNetwork: true,
    force: true,
    credential: { type: 'api_key', key: 'fixture-key' },
    signal: new AbortController().signal,
    publish: async ({ update }) => {
      update?.();
      return true;
    },
  });
  assert.deepEqual(approved.map((m) => m.id), ['phala/second']);
  const afterApproved = await pi.provider.refreshModels({
    allowNetwork: false,
    credential: { type: 'api_key', key: 'fixture-key' },
    signal: new AbortController().signal,
    publish: async ({ update }) => {
      update?.();
      return true;
    },
  });
  assert.deepEqual(afterApproved.map((m) => m.id), ['phala/second']);
  assert.equal(registerCount, baselineRegisters);
});
