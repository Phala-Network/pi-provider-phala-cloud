import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { isContextOverflow, isRetryableAssistantError } from '@earendil-works/pi-ai/compat';
import { streamWithAciTransport } from '../core/src/inference-stream.ts';

const extension = new URL('../core/index.ts', import.meta.url).href;
const host = registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === '@earendil-works/pi-coding-agent' && context.parentURL === extension) {
      return { url: new URL('./fixtures/pi-host.mjs', import.meta.url).href, shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
});
const { createProvider } = await import(extension);
const { default: phala } = await import('../index.ts').finally(() => host.deregister());

const model = {
  id: 'm', name: 'M', provider: 'phala', baseUrl: 'https://stub.example/v1', api: 'openai-completions',
  reasoning: false, input: ['text'], cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
  contextWindow: 8192, maxTokens: 512,
};
const theme = { fg: (_color, text) => text, bold: (text) => text };
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
let keySeq = 0;

function environment(t, values) {
  const dir = mkdtempSync(join(tmpdir(), 'phala-plan-test-'));
  const next = {
    PI_CODING_AGENT_DIR: dir, HOME: dir, PHALA_CLOUD_API_KEY: undefined,
    PHALA_LLM_API_KEY: undefined, ...values,
  };
  const old = Object.fromEntries(Object.keys(next).map((k) => [k, process.env[k]]));
  const set = (env) => {
    for (const [k, v] of Object.entries(env)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  };
  set(next);
  t.after(() => { set(old); rmSync(dir, { recursive: true, force: true }); });
}

async function start(factory, { hasUI = true } = {}) {
  const handlers = new Map();
  const commands = new Map();
  const notices = [];
  let provider;
  const pi = {
    registerProvider(_id, config) { provider = config; },
    registerCommand(name, command) { commands.set(name, command); },
    on(event, handler) { handlers.set(event, handler); },
  };
  const ctx = {
    cwd: process.cwd(), mode: 'tui', isProjectTrusted: () => false, hasUI,
    ui: { notify: (text) => notices.push(text) }, reload: async () => {},
  };
  await factory(pi);
  const session = () => handlers.get('session_start')({}, ctx);
  const panel = async () => {
    let component;
    ctx.ui.custom = async (build) => { component = build({ requestRender() {} }, theme, {}, () => {}); };
    await commands.get('phala-settings').handler('', ctx);
    await flush();
    return component.render(100).join('\n');
  };
  return { notices, session, panel, stop: () => handlers.get('session_shutdown')(), get provider() { return provider; } };
}

function stubNetwork(t, self) {
  t.mock.method(console, 'error', () => {});
  return t.mock.method(globalThis, 'fetch', async (input) => {
    const { pathname } = new URL(String(input?.url ?? input));
    if (pathname === '/api/v1/private_ai/self') return self();
    if (pathname.endsWith('/usage/daily')) {
      return Response.json({ total_requests: 7, total_tokens: 1200, total_cost: '0.5' });
    }
    if (pathname === '/api/v1/billing/balance') return Response.json({ balance: '20' });
    if (pathname === '/v1/models') return Response.json({ data: [{ id: 'm', is_tee: true }] });
    return new Response(null, { status: 503 });
  });
}

const resetsAt = new Date(Date.now() + 3 * 86400_000).toISOString();
const base = { user: { username: 'u' }, workspace: { name: 'w', slug: 'w' }, credits: { balance: '12.5', granted_balance: '0' } };
const plan = {
  ...base, funding: 'subscription', overflow_to_credits: false, plan_name: 'Pro',
  used_percent: 42, resets_at: resetsAt, subscription_inactive: false,
};

async function panelFor(t, self, env = {}) {
  environment(t, { PHALA_LLM_API_KEY: `fixture-key-${++keySeq}`, ...env });
  stubNetwork(t, self);
  const app = await start(phala);
  app.session();
  t.after(app.stop);
  return app.panel();
}

test('settings show what a plan key pays with, its use, reset and overflow', async (t) => {
  const text = await panelFor(t, () => Response.json(plan));
  assert.match(text, /Key pays with: Pro plan \| 42% used, resets \d\d-\d\d \d\d:\d\d \| beyond plan: stops/);
  assert.match(text, /balance \$12\.50/);
  assert.doesNotMatch(text, /To use a plan/);
});

test('settings show overflow to balance and an inactive plan', async (t) => {
  await t.test('overflow', async (t) => {
    assert.match(await panelFor(t, () => Response.json({ ...plan, overflow_to_credits: true })), /beyond plan: balance/);
  });
  await t.test('inactive', async (t) => {
    const text = await panelFor(t, () => Response.json({ ...plan, overflow_to_credits: true, used_percent: null, resets_at: null, subscription_inactive: true }));
    assert.match(text, /Key pays with: Pro plan \| not active, requests are refused/);
    assert.doesNotMatch(text, /beyond plan/); // an inactive plan never falls back to balance
  });
});

test('settings tell a balance key how to move to a plan', async (t) => {
  const text = await panelFor(t, () => Response.json({ ...base, funding: 'credits', overflow_to_credits: false }));
  assert.match(text, /Key pays with: balance\n.*subscribe.*\/login phala.*Subscription/);
});

test('missing or malformed plan fields read as unknown, never as balance', async (t) => {
  for (const [name, body] of [
    ['absent', base],
    ['malformed', { ...base, funding: 'free' }],
  ]) {
    await t.test(name, async (t) => {
      const text = await panelFor(t, () => Response.json(body));
      assert.match(text, /Key pays with: unknown/);
      assert.doesNotMatch(text, /pays with: balance|To use a plan/);
    });
  }
  await t.test('partial', async (t) => {
    const text = await panelFor(t, () => Response.json({
      ...base, funding: 'subscription', plan_name: 'Pro\x1b[2J', used_percent: 420, resets_at: 'tomorrow', overflow_to_credits: 'yes',
    }));
    assert.match(text, /Key pays with: Pro.* plan \| usage unknown \| beyond plan: unknown/);
    assert.doesNotMatch(text, /420|tomorrow|\x1b\[2J/);
  });
});

test('the console token and the key lookup fail independently', async (t) => {
  await t.test('both succeed', async (t) => {
    const text = await panelFor(t, () => Response.json(plan), { PHALA_CLOUD_API_KEY: 'console-token' });
    assert.match(text, /Key pays with: Pro plan/);
    assert.match(text, /balance \$20\.00/);
  });
  await t.test('self fails', async (t) => {
    const text = await panelFor(t, () => new Response(null, { status: 500 }), { PHALA_CLOUD_API_KEY: 'console-token' });
    assert.match(text, /Key pays with: unknown/);
    assert.match(text, /balance \$20\.00/);
  });
  await t.test('plan known without credits', async (t) => {
    const text = await panelFor(t, () => Response.json({ ...plan, credits: undefined }));
    assert.match(text, /Key pays with: Pro plan \| 42% used/);
    assert.match(text, /unavailable: balance/);
  });
});

test('login reports what the new key pays with, and never fails because of the lookup', async (t) => {
  const credentials = { refresh: '', access: 'fixture-login-key', expires: Date.now() + 60_000 };
  const factory = createProvider({
    providerId: 'phala', label: 'Phala Cloud', defaultBaseUrl: model.baseUrl, apiKeyEnv: 'PHALA_LLM_API_KEY', envPrefix: 'PHALA',
    billing: { apiKeyEnv: 'PHALA_CLOUD_API_KEY', consoleUrl: 'https://console.example', selfUrl: 'https://api.example/api/v1/private_ai/self' },
    oauth: { name: 'x', login: async () => credentials, refreshToken: async (c) => c, getApiKey: (c) => c.access },
  });
  for (const [name, self, expected] of [
    ['plan', () => Response.json(plan), /Pro plan/],
    ['balance', () => Response.json({ ...base, funding: 'credits' }), /pays with: balance/],
    ['failure', () => { throw new TypeError('fetch failed'); }, /unknown.*\/phala-settings/],
  ]) {
    await t.test(name, async (t) => {
      environment(t, {});
      stubNetwork(t, self);
      const app = await start(factory);
      const progress = [];
      // `pi auth login` has no session UI; the login progress is the only output.
      assert.equal(await app.provider.oauth.login({ onProgress: (m) => progress.push(m) }), credentials);
      assert.match(progress.at(-1), expected);
      app.session();
      t.after(app.stop);
      assert.equal(await app.provider.oauth.login({}), credentials);
      await flush();
      assert.equal(app.notices.length, 1);
      assert.match(app.notices[0], expected);
      assert.doesNotMatch(app.notices[0], /42%/); // a snapshot would go stale in the transcript
    });
  }
});

async function chat(status, message, headers = {}, { type = 'rate_limit_error', code = 'rate_limit_exceeded' } = {}) {
  let attempts = 0;
  const notices = [];
  const result = await streamWithAciTransport(model, { messages: [{ role: 'user', content: 'once', timestamp: 1 }] },
    { apiKey: 'k', maxRetries: 3 }, async () => {
      attempts++;
      return Response.json({ error: { message, type, code, param: null } }, { status, headers });
    }, { notifyError: (text) => notices.push(text), planQuotaHint: 'Turn on "Use balance beyond the plan" for this key.' }).result();
  assert.equal(attempts, 1);
  assert.equal(result.stopReason, 'error');
  assert.equal(isRetryableAssistantError(result), false, result.errorMessage);
  assert.equal(isContextOverflow(result), false, result.errorMessage);
  return { result, notices, details: result.diagnostics?.at(-1)?.details };
}

test('a used-up plan is told apart from throttling, with its reset time and the way on', async () => {
  const at = `${resetsAt.slice(0, 10)} ${resetsAt.slice(11, 16)} UTC`;
  const seconds = String(Math.floor(Date.parse(resetsAt) / 1000));
  for (const [message, headers] of [
    [`Subscription usage limit reached. Resets at ${resetsAt}.`, {}],
    ['Subscription usage limit reached.', { 'x-ratelimit-reset': seconds }],
  ]) {
    const { result, details } = await chat(429, message, headers);
    assert.match(result.errorMessage, /plan usage limit reached/);
    assert.ok(result.errorMessage.includes(at), result.errorMessage);
    assert.match(result.errorMessage, /Use balance beyond the plan/);
    assert.equal(details.reason, 'plan usage limit reached');
    assert.equal(details.status, 429);
    assert.equal(Date.parse(details.resetsAt), Number(seconds) * 1000 + (headers['x-ratelimit-reset'] ? 0 : Date.parse(resetsAt) % 1000));
    assert.doesNotMatch(JSON.stringify(result), /Subscription usage limit/); // no response body in the session
  }
});

test('a used-up plan is recognized by its message whatever the error code', async () => {
  for (const code of ['some_other_code', null]) {
    const { details } = await chat(429, `Subscription usage limit reached. Resets at ${resetsAt}.`, {}, { code });
    assert.equal(details.reason, 'plan usage limit reached');
    assert.equal(details.resetsAt, resetsAt);
  }
});

test('an unusable reset time is left out', async () => {
  for (const [message, headers] of [
    ['Subscription usage limit reached.', {}],
    ['Subscription usage limit reached.', { 'x-ratelimit-reset': '12abc' }],
    ['Subscription usage limit reached. Resets at 2001-01-01T00:00:00.000Z.', {}],
  ]) {
    const { result, details } = await chat(429, message, headers);
    assert.match(result.errorMessage, /plan usage limit reached/);
    assert.doesNotMatch(result.errorMessage, /resets|2001/i);
    assert.equal('resetsAt' in details, false);
  }
});

test('other refusals are not reported as a used-up plan', async () => {
  const reset = { 'x-ratelimit-reset': String(Math.floor(Date.now() / 1000) + 30) };
  for (const message of [
    'Rate limit exceeded. Please retry after the reset time.',
    'Too many concurrent requests for this subscription. Please retry shortly.',
    'Provider said: "Subscription usage limit reached."',
  ]) {
    const { result, details } = await chat(429, message, reset);
    assert.match(result.errorMessage, /request throttled/);
    assert.equal(details.reason, 'request throttled');
    assert.equal('resetsAt' in details, false);
  }
  for (const [status, type, message] of [
    [402, 'insufficient_quota', 'Subscription is not active. Renew your subscription or use a balance key.'],
    [402, 'insufficient_quota', 'Account quota exceeded. Please add credits to continue.'],
    [403, 'permission_error', 'This model is not included in your subscription plan. Use a balance key for this model.'],
  ]) {
    assert.ok((await chat(status, message, {}, { type, code: null })).result.errorMessage.includes(message));
  }
});
