import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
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
    registerProvider(_id, config) { provider = config; },
    registerCommand() {},
    on(event, handler) { handlers.set(event, handler); },
    async emit(event, data, selected) {
      await handlers.get(event)?.(data, { cwd: process.cwd(), model: selected, isProjectTrusted: () => false });
    },
  };
}

test('an unused provider makes no requests; catalog refresh and chat admission are independent', async (t) => {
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
  assert.equal(errors.mock.callCount(), 0);
  await pi.emit('session_shutdown', {}, model);
});

test('the OpenAI stream does not let SDK or Pi replay a possibly submitted request', async () => {
  let attempts = 0;
  const result = await streamWithAciTransport(model, {
    messages: [{ role: 'user', content: 'once', timestamp: 1 }],
  }, { apiKey: 'fixture-llm-key', maxRetries: 3 }, async () => {
    attempts++;
    throw new TypeError('fetch failed');
  }).result();
  assert.equal(attempts, 1);
  assert.equal(result.stopReason, 'error');
  assert.match(result.errorMessage, /may already have been sent/);
  assert.equal(isRetryableAssistantError(result), false);
});

test('a dispatched context-limit rejection is not eligible for Pi overflow recovery', async () => {
  let attempts = 0;
  const message = "This model's maximum context length is 8192 tokens.";
  assert.equal(isContextOverflow({ stopReason: 'error', errorMessage: message }), true);
  const result = await streamWithAciTransport(model, {
    messages: [{ role: 'user', content: 'once', timestamp: 1 }],
  }, { apiKey: 'fixture-llm-key' }, async () => {
    attempts++;
    return Response.json({ error: { message, code: 'context_length_exceeded' } }, { status: 400 });
  }).result();
  assert.equal(attempts, 1);
  assert.equal(result.stopReason, 'error');
  assert.equal(isContextOverflow(result, model.contextWindow), false);
  assert.equal(isRetryableAssistantError(result), false);
  assert.match(result.errorMessage, /not automatically resubmitted/);
});
