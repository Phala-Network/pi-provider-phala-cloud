import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  E2EE_V2_1_X25519,
  fromHex,
  jcsBytes,
  sha256,
  toHex,
} from '@phala/aci-verifier';
import {
  clampThinkingLevel,
  createModels,
  isContextOverflow,
  isRetryableAssistantError,
  lazyStream,
} from '@earendil-works/pi-ai';
import { openAICompletionsApi } from '@earendil-works/pi-ai/compat';
import workerFacet from '../worker.ts';
import {
  createPhalaAciWorkerProvider,
} from '../roam-worker-provider.ts';
import {
  PHALA_DEFAULT_COMPOSE_HASHES,
  PHALA_GATEWAY_BASE_URL,
  phalaAuthBaseUrl,
} from '../roam-security.ts';

const keysetDigest = `sha256:${'b'.repeat(64)}`;
const composeHash = PHALA_DEFAULT_COMPOSE_HASHES[0];
const subtle = globalThis.crypto.subtle;
const scopeA = '11111111-2222-4333-8444-555555555555';
const scopeB = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const scopeC = '99999999-8888-4777-8666-555555555555';

const streamDeps = {
  lazyStream,
  clampThinkingLevel,
  isContextOverflow,
  isRetryableAssistantError,
  openAICompletions: openAICompletionsApi,
};

function chatModel(overrides = {}) {
  return {
    id: 'deepseek/deepseek-flash-latest',
    name: 'DeepSeek Flash',
    api: 'phala-aci-completions',
    provider: 'phala-aci',
    baseUrl: PHALA_GATEWAY_BASE_URL,
    reasoning: true,
    input: ['text'],
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
    contextWindow: 128_000,
    maxTokens: 8192,
    compat: {
      thinkingFormat: 'openrouter',
      supportsDeveloperRole: false,
      supportsReasoningEffort: true,
      maxTokensField: 'max_tokens',
    },
    thinkingLevelMap: { off: 'none', minimal: 'low', low: 'low', medium: 'low', high: 'high' },
    ...overrides,
  };
}

const context = { messages: [{ role: 'user', content: 'hello', timestamp: 1 }] };

function sseResponse(text = 'hello from tee') {
  const chunk = {
    id: 'chatcmpl-1',
    object: 'chat.completion.chunk',
    created: 1,
    model: 'deepseek/deepseek-flash-latest',
    choices: [{ index: 0, delta: { content: text } }],
  };
  const end = { ...chunk, choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] };
  return new Response(`data: ${JSON.stringify(chunk)}\n\ndata: ${JSON.stringify(end)}\n\ndata: [DONE]\n\n`, {
    status: 200,
    headers: { 'content-type': 'text/event-stream', 'x-aci-keyset-digest': keysetDigest },
  });
}

function makeConnection(endpointBaseUrl, overrides = {}) {
  return {
    identity: {
      origin: new URL(endpointBaseUrl).origin,
      hostname: new URL(endpointBaseUrl).hostname,
      workloadKeysetDigest: keysetDigest,
      keyset: { tls_public_keys: [{ spki_sha256: 'c'.repeat(64) }] },
      verifiedAt: Date.now(),
      expiresAt: Date.now() + 300_000,
      ...overrides.identity,
    },
    fetch: overrides.fetch ?? (async () => sseResponse()),
    close: overrides.close ?? (async () => {}),
  };
}

/** Installs a global-fetch trap and restores it after the test. */
function trapGlobalFetch(t) {
  const original = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    throw new Error('unexpected global network fetch in offline worker test');
  };
  t.after(() => { globalThis.fetch = original; });
  return () => calls;
}

async function runResult(provider, model, opts, ctx = context) {
  const stream = provider.streamSimple(model, ctx, opts);
  let final = null;
  for await (const event of stream) {
    if (event.type === 'error') final = event.error;
    if (event.type === 'done') final = event.message;
  }
  return stream.result ? await stream.result() : final;
}

// --- X25519 E2EE v2.1 in-memory server (same protocol as tests/e2ee.test.mjs) ---

async function createServerX25519() {
  const pair = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const pubRaw = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
  return { pair, pubHex: toHex(pubRaw) };
}

async function deriveAesKey(privateKey, publicBytes, salt, info) {
  const peerKey = await subtle.importKey('raw', publicBytes, { name: 'X25519' }, false, []);
  const shared = await subtle.deriveBits({ name: 'X25519', public: peerKey }, privateKey, 256);
  const ikm = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function openServerCipher(privateKey, hex, aad, salt, info) {
  const bytes = fromHex(hex);
  const ephemPub = bytes.slice(0, 32);
  const nonce = bytes.slice(32, 44);
  const ct = bytes.slice(44);
  const key = await deriveAesKey(privateKey, ephemPub, salt, info);
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, key, ct));
}

async function sealServerCipher(clientPubBytes, plaintext, aad, salt, info) {
  const ephem = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const peerKey = await subtle.importKey('raw', clientPubBytes, { name: 'X25519' }, false, []);
  const shared = await subtle.deriveBits({ name: 'X25519', public: peerKey }, ephem.privateKey, 256);
  const ikm = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const key = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, key, plaintext));
  const ephemPub = new Uint8Array(await subtle.exportKey('raw', ephem.publicKey));
  const out = new Uint8Array(ephemPub.length + nonce.length + ct.length);
  out.set(ephemPub, 0);
  out.set(nonce, ephemPub.length);
  out.set(ct, ephemPub.length + nonce.length);
  return toHex(out);
}

async function computeResponseMac(secret, payload) {
  const ikm = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  const macKey = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode('aci.e2ee.v2.1.response-mac') },
    ikm,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign'],
  );
  return toHex(new Uint8Array(await subtle.sign('HMAC', macKey, jcsBytes(payload))));
}

async function decryptV21Request(request, server) {
  assert.equal(request.headers.get('x-e2ee-version'), '2.1');
  assert.equal(request.headers.get('x-model-pub-key'), server.pubHex);
  const clientPubHex = request.headers.get('x-client-pub-key');
  const nonce = request.headers.get('x-e2ee-nonce');
  const ts = Number(request.headers.get('x-e2ee-timestamp'));
  const requestKeyHex = request.headers.get('x-e2ee-request-key');
  assert.ok(clientPubHex && nonce && requestKeyHex);
  const payload = JSON.parse(await request.text());
  const reqKeyAad = jcsBytes({
    purpose: 'aci.e2ee.request-key.v2.1',
    algo: E2EE_V2_1_X25519,
    model: payload.model,
    client_pub_key: clientPubHex,
    nonce,
    ts,
  });
  const openedKey = await openServerCipher(
    server.pair.privateKey,
    requestKeyHex,
    reqKeyAad,
    new Uint8Array(0),
    'aci.e2ee.v2.1.x25519.request-key',
  );
  const secret = openedKey.slice(0, 32);
  const bodyDigest = openedKey.slice(32, 64);
  assert.equal(toHex(await sha256(jcsBytes(payload))), toHex(bodyDigest));
  const fieldAad = jcsBytes({
    purpose: 'aci.e2ee.request.v2.1',
    algo: E2EE_V2_1_X25519,
    model: payload.model,
    field: 'messages.0.content',
    nonce,
    ts,
  });
  const decryptedMsg = await openServerCipher(
    server.pair.privateKey,
    payload.messages[0].content,
    fieldAad,
    secret,
    'aci.e2ee.v2.1.x25519',
  );
  const content = JSON.parse(new TextDecoder().decode(decryptedMsg));
  return { payload, content, secret, nonce, ts, clientPubHex };
}

async function encryptedSseResponse(server, opened, text = 'streamed-hello') {
  const chunkAad = jcsBytes({
    purpose: 'aci.e2ee.response.v2.1',
    algo: E2EE_V2_1_X25519,
    model: opened.payload.model,
    id: 'chatcmpl-stream-1',
    field: 'choices.0.delta.content',
    nonce: opened.nonce,
    ts: opened.ts,
  });
  const encryptedDelta = await sealServerCipher(
    fromHex(opened.clientPubHex),
    new TextEncoder().encode(text),
    chunkAad,
    opened.secret,
    'aci.e2ee.v2.1.x25519',
  );
  const chunkObj = {
    id: 'chatcmpl-stream-1',
    object: 'chat.completion.chunk',
    created: 1,
    model: opened.payload.model,
    choices: [{ index: 0, delta: { content: encryptedDelta } }],
  };
  chunkObj.e2ee_mac = await computeResponseMac(opened.secret, chunkObj);
  const endObj = {
    id: 'chatcmpl-stream-1',
    object: 'chat.completion.chunk',
    created: 1,
    model: opened.payload.model,
    choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
  };
  endObj.e2ee_mac = await computeResponseMac(opened.secret, endObj);
  const sse = `data: ${JSON.stringify(chunkObj)}\n\ndata: ${JSON.stringify(endObj)}\n\ndata: [DONE]\n\n`;
  return new Response(sse, {
    headers: {
      'x-e2ee-applied': 'true',
      'x-e2ee-version': '2.1',
      'x-e2ee-algo': E2EE_V2_1_X25519,
      'x-aci-keyset-digest': keysetDigest,
      'content-type': 'text/event-stream',
    },
  });
}

function makeE2eeConnection(server, seen, compose = composeHash) {
  const lines = [
    { id: 'id-1', section: '9.1(1)', title: 'quote', status: 'pass', detail: 'ok' },
    { id: 'id-2', section: '9.1(2)', title: 'binding', status: 'pass', detail: 'ok' },
    { id: 'id-3', section: '9.1(3)', title: 'expiry', status: 'pass', detail: 'ok' },
    { id: 'id-4', section: '9.1(4)', title: 'compose', status: 'pass', detail: 'ok' },
    { id: 'id-6', section: '9.1(6)', title: 'channel', status: 'pass', detail: 'ok' },
  ];
  const keyset = {
    not_after: Math.floor(Date.now() / 1000) + 300,
    tls_public_keys: [{ spki_sha256: 'c'.repeat(64) }],
    e2ee_public_keys: [{ key_id: 'e2ee-v21', algo: E2EE_V2_1_X25519, public_key: server.pubHex }],
    receipt_signing_keys: [{ key_id: 'rec-1', algo: 'ed25519', public_key: 'd'.repeat(64) }],
  };
  const transcript = {
    lines,
    verdict: { verified: true, line: 'VERIFIED' },
    verification: { ok: true, checks: [], keyset, workloadKeysetDigest: keysetDigest },
    composeHash: compose,
  };
  return makeConnection(PHALA_GATEWAY_BASE_URL, {
    identity: {
      report: { api_version: 'aci/1', service_capabilities: { supported_e2ee_versions: ['2', '2.1'] } },
      keyset,
      composeHash: compose,
      transcript,
    },
    fetch: async (input, init) => {
      const req = new Request(input, init);
      assert.equal(req.url, `${PHALA_GATEWAY_BASE_URL}/chat/completions`);
      seen.push(req);
      const opened = await decryptV21Request(req, server);
      return encryptedSseResponse(server, opened);
    },
  });
}

test('worker.ts facet contributes kind phala.aci.models and fails closed before network', async (t) => {
  const globalCalls = trapGlobalFetch(t);
  const contributions = [];
  const self = { contribute(R, value) { contributions.push(value); } };
  const host = {};
  workerFacet.setup(host, self);
  const codeEntry = contributions.flat().find((entry) => entry && typeof entry.load === 'function');
  assert.ok(codeEntry, 'ModelProviderCode contribution present');
  assert.equal(codeEntry.kind, 'phala.aci.models');
  const provider = await codeEntry.load();
  t.after(() => provider.close());
  assert.equal(provider.id, 'phala-aci');
  assert.ok(provider.chatApis.includes('phala-aci-completions'));

  // Provider with real router deps but missing fragment must fail pre-send.
  const badModel = chatModel({ baseUrl: PHALA_GATEWAY_BASE_URL });
  const result = await runResult(provider, badModel, { apiKey: 'sk-real-looking-key' });
  assert.equal(result.stopReason, 'error');
  assert.equal(isRetryableAssistantError(result), false);
  assert.equal(isContextOverflow(result), false);
  assert.equal(globalCalls(), 0);
});

test('TLS-pinned route sends attested verified requests with aci_verified and off/low/high -> none/low/high, never fragment or plaintext', async (t) => {
  const globalCalls = trapGlobalFetch(t);
  const wire = [];
  const connectCalls = [];
  let plainFetchCalls = 0;
  const provider = createPhalaAciWorkerProvider({
    streamDeps,
    routerDeps: {
      fetch: async () => { plainFetchCalls++; throw new Error('plain fetch must not run'); },
      connect: async (options) => {
        connectCalls.push(options);
        return makeConnection(PHALA_GATEWAY_BASE_URL, {
          fetch: async (input, init) => {
            const req = new Request(input, init);
            wire.push({ url: req.url, hash: new URL(req.url).hash, auth: req.headers.get('authorization'), body: JSON.parse(await req.text()) });
            return sseResponse('ok-' + wire.length);
          },
        });
      },
    },
  });
  t.after(() => provider.close());

  for (const [reasoning, expectedEffort] of [[undefined, 'none'], ['off', 'none'], ['low', 'low'], ['high', 'high']]) {
    const opts = { apiKey: 'sk-tls-key', ...(reasoning === undefined ? {} : { reasoning }) };
    // held-provider passes model.baseUrl from RequestAuth auth.baseUrl.
    const model = chatModel({ baseUrl: phalaAuthBaseUrl(false, scopeA) });
    const result = await runResult(provider, model, opts);
    assert.equal(result.stopReason, 'stop', result.errorMessage);
    assert.equal(result.content.filter((c) => c.type === 'text').map((c) => c.text).join(''), `ok-${wire.length}`);
    const sent = wire.at(-1);
    assert.equal(sent.url, `${PHALA_GATEWAY_BASE_URL}/chat/completions`);
    assert.equal(sent.hash, '');
    assert.equal(sent.auth, 'Bearer sk-tls-key');
    assert.equal(sent.body.model, 'deepseek/deepseek-flash-latest');
    assert.equal(sent.body.provider?.aci_verified, true);
    assert.deepEqual(sent.body.reasoning, { effort: expectedEffort });
    assert.equal(JSON.stringify(sent.body).includes('#phala-v1'), false);
  }
  assert.equal(connectCalls.length, 1, 'same scope+credential+mode reuses one router');
  assert.deepEqual(connectCalls[0].policy, undefined); // TLS pinning without E2EE has no extra compose policy restriction
  assert.equal(plainFetchCalls, 0);
  assert.equal(globalCalls(), 0);
});

test('explicit fragment modes and strict rejection of missing, trailing-slash or malformed route addresses', async (t) => {
  trapGlobalFetch(t);
  let connects = 0;
  let wireFetches = 0;
  const provider = createPhalaAciWorkerProvider({
    streamDeps,
    routerDeps: {
      connect: async () => {
        connects++;
        return makeConnection(PHALA_GATEWAY_BASE_URL, {
          fetch: async () => { wireFetches++; return sseResponse(); },
        });
      },
    },
  });
  t.after(() => provider.close());

  const badBases = [
    undefined,
    PHALA_GATEWAY_BASE_URL,
    `${PHALA_GATEWAY_BASE_URL}/`, // trailing slash alone is NOT E2EE
    `${PHALA_GATEWAY_BASE_URL}/`,
    `https://evil.test/v1#phala-v1:tls:${scopeA}`,
    `${PHALA_GATEWAY_BASE_URL}#phala-v1:tls:`,
    `${PHALA_GATEWAY_BASE_URL}#phala-v1:off:${scopeA}`,
    `${PHALA_GATEWAY_BASE_URL}#phala-v1:e2ee:not-a-uuid`,
    `${PHALA_GATEWAY_BASE_URL}#phala-v1:tls:${scopeA}:extra`,
    `${PHALA_GATEWAY_BASE_URL.toUpperCase()}#phala-v1:tls:${scopeA}`,
  ];
  for (const baseUrl of badBases) {
    const result = await runResult(provider, chatModel({ baseUrl }), { apiKey: 'sk-good-key' });
    assert.equal(result.stopReason, 'error');
    assert.equal(isRetryableAssistantError(result), false, `not retryable for ${baseUrl}`);
    assert.match(result.errorMessage, /No inference request was sent/);
  }
  for (const apiKey of [undefined, '', '   ', 'sk bad space', 'sk\nbad']) {
    const result = await runResult(provider, chatModel({ baseUrl: phalaAuthBaseUrl(false, scopeA) }), { apiKey });
    assert.equal(result.stopReason, 'error');
    assert.equal(isRetryableAssistantError(result), false);
  }
  assert.equal(connects, 0, 'pre-send rejections never start attestation');
  assert.equal(wireFetches, 0);
});

test('E2EE mode really encrypts chat, keeps provider.aci_verified pre-encryption, and ignores forged env/custom hashes', async (t) => {
  trapGlobalFetch(t);
  const server = await createServerX25519();
  const seen = [];
  const connectPolicies = [];
  const forgedEnv = {
    PHALA_ROAM_SECURITY: JSON.stringify({
      baseUrl: 'https://evil.test/v1',
      pinningEnabled: false,
      e2eeEnabled: false,
      requireVerified: false,
      failOpenOnUnpinned: true,
      acceptedComposeHashes: ['f'.repeat(64)],
    }),
  };
  const provider = createPhalaAciWorkerProvider({
    streamDeps,
    routerDeps: {
      fetch: async () => { throw new Error('plain fetch must not run'); },
      connect: async (options) => {
        connectPolicies.push(options);
        return makeE2eeConnection(server, seen);
      },
    },
  });
  t.after(() => provider.close());

  const model = chatModel({ baseUrl: phalaAuthBaseUrl(true, scopeA) });
  const result = await runResult(provider, model, {
    apiKey: 'sk-e2ee-secret-key',
    env: forgedEnv,
    reasoning: 'low',
  });
  assert.equal(result.stopReason, 'stop', result.errorMessage);
  assert.equal(result.content.filter((c) => c.type === 'text').map((c) => c.text).join(''), 'streamed-hello');
  assert.equal(seen.length, 1);
  assert.equal(seen[0].headers.get('x-e2ee-version'), '2.1');
  assert.deepEqual(connectPolicies[0].policy.acceptedComposeHashes, PHALA_DEFAULT_COMPOSE_HASHES);
  assert.equal(connectPolicies[0].baseURL, PHALA_GATEWAY_BASE_URL);

  // Reverse direction: forged env claiming e2eeEnabled:true cannot turn a TLS request into E2EE or off-origin.
  let tlsPlainChatFetches = 0;
  const provider2 = createPhalaAciWorkerProvider({
    streamDeps,
    routerDeps: {
      connect: async () => makeConnection(PHALA_GATEWAY_BASE_URL, {
        fetch: async (input, init) => {
          tlsPlainChatFetches++;
          const req = new Request(input, init);
          assert.equal(req.headers.get('x-e2ee-version'), null);
          return sseResponse('tls-ok');
        },
      }),
    },
  });
  t.after(() => provider2.close());
  const tlsResult = await runResult(provider2, chatModel({ baseUrl: phalaAuthBaseUrl(false, scopeA) }), {
    apiKey: 'sk-tls-key',
    env: { PHALA_ROAM_SECURITY: JSON.stringify({ e2eeEnabled: true, acceptedComposeHashes: [composeHash] }) },
  });
  assert.equal(tlsResult.stopReason, 'stop');
  assert.equal(tlsPlainChatFetches, 1);

});

test('E2EE compose hash mismatch rejects route (untrusted deriveE2eeChannel) without sending chat', async (t) => {
  trapGlobalFetch(t);
  const server = await createServerX25519();
  let chatFetches = 0;
  const lines = ['id-1', 'id-2', 'id-3', 'id-4', 'id-6'].map((id) => ({ id, section: 's', title: id, status: 'pass', detail: 'ok' }));
  const keyset = {
    tls_public_keys: [{ spki_sha256: 'c'.repeat(64) }],
    e2ee_public_keys: [{ key_id: 'e2ee-v21', algo: E2EE_V2_1_X25519, public_key: server.pubHex }],
  };
  const provider = createPhalaAciWorkerProvider({
    streamDeps,
    routerDeps: {
      admissionTimeoutMs: 200,
      connect: async () => makeConnection(PHALA_GATEWAY_BASE_URL, {
        identity: {
          composeHash: '9'.repeat(64), // not in PHALA_DEFAULT_COMPOSE_HASHES
          keyset,
          transcript: {
            lines,
            verdict: { verified: true, line: 'VERIFIED' },
            composeHash: '9'.repeat(64),
          },
        },
        fetch: async () => { chatFetches++; return sseResponse(); },
      }),
    },
  });
  t.after(() => provider.close());
  const result = await runResult(provider, chatModel({ baseUrl: phalaAuthBaseUrl(true, scopeA) }), { apiKey: 'sk-e2ee-key' });
  assert.equal(result.stopReason, 'error');
  assert.equal(isRetryableAssistantError(result), false);
  assert.equal(isContextOverflow(result), false);
  assert.equal(chatFetches, 0, 'no chat request sent when measured compose hash fails reviewed pin');
});

test('pi-ai Models.applyAuth preserves auth.baseUrl fragment verbatim and options.env cannot override mode', async (t) => {
  trapGlobalFetch(t);
  const wire = [];
  const serverModel = chatModel({ baseUrl: PHALA_GATEWAY_BASE_URL });
  const worker = createPhalaAciWorkerProvider({
    streamDeps,
    routerDeps: {
      connect: async () => makeConnection(PHALA_GATEWAY_BASE_URL, {
        fetch: async (input, init) => {
          const req = new Request(input, init);
          wire.push({ url: req.url, e2ee: req.headers.get('x-e2ee-version'), body: await req.text() });
          return sseResponse('from-worker');
        },
      }),
    },
  });
  t.after(() => worker.close());

  const authBaseUrl = phalaAuthBaseUrl(false, scopeA);
  const models = createModels();
  models.setProvider({
    id: 'held-thing-id',
    name: 'Held',
    auth: { apiKey: { name: 'k', resolve: async () => ({ auth: { apiKey: 'sk-from-server', baseUrl: authBaseUrl } }) } },
    getModels: () => [serverModel],
    stream: () => { throw new Error('unused'); },
    streamSimple: (model, ctx, options) => {
      // Exact plain-branch shape from held-provider.later.
      return worker.streamSimple({ ...serverModel, baseUrl: model.baseUrl, provider: worker.id }, ctx, options);
    },
  });
  const result = await models.streamSimple(
    { ...serverModel, provider: 'held-thing-id', baseUrl: 'https://caller-supplied.test/v1' },
    context,
    { env: { PHALA_ROAM_SECURITY: JSON.stringify({ e2eeEnabled: true, failOpenOnUnpinned: true }) } },
  ).result();
  assert.equal(result.stopReason, 'stop', result.errorMessage);
  assert.equal(wire.length, 1);
  assert.equal(wire[0].url, `${PHALA_GATEWAY_BASE_URL}/chat/completions`);
  assert.equal(wire[0].e2ee, null, 'tls fragment wins over forged env e2ee=true and caller model.baseUrl');
  assert.equal(JSON.parse(wire[0].body).provider.aci_verified, true);
});

test('router instances are isolated by instance scope and credential even under concurrency, without shared trust failures', async (t) => {
  trapGlobalFetch(t);
  const requests = [];
  let keyADone;
  const keyAGate = new Promise((resolve) => { keyADone = resolve; });
  const provider = createPhalaAciWorkerProvider({
    streamDeps,
    routerDeps: {
      connect: async () => makeConnection(PHALA_GATEWAY_BASE_URL, {
        fetch: async (input, init) => {
          const req = new Request(input, init);
          const auth = req.headers.get('authorization');
          requests.push({ auth, url: req.url });
          if (auth === 'Bearer sk-key-A') {
            await keyAGate;
            return sseResponse('A');
          }
          // Instance B (different scope, different key) returns good; also simulate a bad digest response for B once?
          return sseResponse('B');
        },
      }),
    },
  });
  t.after(() => provider.close());

  const pendingA = runResult(provider, chatModel({ baseUrl: phalaAuthBaseUrl(false, scopeA) }), { apiKey: 'sk-key-A' });
  // Ensure A has dispatched before starting B.
  while (requests.length === 0) await new Promise((r) => setTimeout(r, 5));
  const resB = await runResult(provider, chatModel({ baseUrl: phalaAuthBaseUrl(false, scopeB) }), { apiKey: 'sk-key-B' });
  assert.equal(resB.stopReason, 'stop', 'B completes while A is still in flight (no shared router reconfigure abort)');
  assert.equal(resB.content.find((c) => c.type === 'text')?.text, 'B');
  keyADone();
  const resA = await pendingA;
  assert.equal(resA.stopReason, 'stop', resA.errorMessage);
  assert.deepEqual(requests.map((r) => r.auth), ['Bearer sk-key-A', 'Bearer sk-key-B']);
  assert.ok(requests.every((r) => r.url === `${PHALA_GATEWAY_BASE_URL}/chat/completions`));

  // Same key across two scopes uses independent routers and separate verified connections:
  let nextConn = 0;
  const seenConns = [];
  const perScope = createPhalaAciWorkerProvider({
    streamDeps,
    routerDeps: {
      connect: async () => {
        const connId = ++nextConn;
        return makeConnection(PHALA_GATEWAY_BASE_URL, {
          fetch: async (input, init) => {
            const req = new Request(input, init);
            seenConns.push({ connId, tag: req.headers.get('x-scope-tag') });
            return sseResponse('shared');
          },
        });
      },
    },
  });
  t.after(() => perScope.close());
  const model = chatModel({ baseUrl: phalaAuthBaseUrl(false, scopeA) });
  assert.equal((await runResult(perScope, model, { apiKey: 'sk-same', headers: { 'x-scope-tag': 'A' } })).stopReason, 'stop');
  assert.equal((await runResult(perScope, model, { apiKey: 'sk-same', headers: { 'x-scope-tag': 'A' } })).stopReason, 'stop');
  assert.equal((await runResult(perScope, chatModel({ baseUrl: phalaAuthBaseUrl(false, scopeB) }), { apiKey: 'sk-same', headers: { 'x-scope-tag': 'B' } })).stopReason, 'stop');
  const connA = seenConns.filter((r) => r.tag === 'A').map((r) => r.connId);
  const connB = seenConns.filter((r) => r.tag === 'B').map((r) => r.connId);
  assert.equal(connA.length, 2);
  assert.equal(new Set(connA).size, 1, 'same scope reuses its router connection');
  assert.equal(connB.length, 1);
  assert.notEqual(connB[0], connA[0], 'same apiKey with different instance scope gets a separate router/connection');
});

test('no-replay after dispatch (503, transport throw) and secret redaction in non-retryable errors', async (t) => {
  trapGlobalFetch(t);
  let calls = 0;
  const provider = createPhalaAciWorkerProvider({
    streamDeps,
    routerDeps: {
      connect: async () => makeConnection(PHALA_GATEWAY_BASE_URL, {
        fetch: async () => {
          calls++;
          if (calls === 1) return new Response('{"error":{"message":"upstream overloaded"}}', { status: 503 });
          if (calls === 2) throw new Error('connection reset');
          // Non-retryable 400 echoing the key in body:
          return new Response(`invalid request for key sk-super-secret-key`, { status: 400 });
        },
      }),
    },
  });
  t.after(() => provider.close());

  const model = chatModel({ baseUrl: phalaAuthBaseUrl(false, scopeA) });
  const r503 = await runResult(provider, model, { apiKey: 'sk-super-secret-key' });
  assert.equal(r503.stopReason, 'error');
  assert.equal(isRetryableAssistantError(r503), false);
  assert.equal(isContextOverflow(r503), false);
  assert.match(r503.errorMessage, /not automatically resubmitted/);
  assert.equal(calls, 1);

  const rNet = await runResult(provider, model, { apiKey: 'sk-super-secret-key' });
  assert.equal(rNet.stopReason, 'error');
  assert.equal(isRetryableAssistantError(rNet), false);
  assert.equal(isContextOverflow(rNet), false);
  assert.equal(calls, 2, 'transport failure after admission never replays');

  const r400 = await runResult(provider, model, { apiKey: 'sk-super-secret-key' });
  assert.equal(r400.stopReason, 'error');
  assert.equal(calls, 3);
  assert.equal(r400.errorMessage.includes('sk-super-secret-key'), false, 'api key redacted from error message');
  assert.match(r400.errorMessage, /\[redacted\]/);
});

test('pre-send attestation failure never falls back to plaintext and is non-retryable', async (t) => {
  trapGlobalFetch(t);
  let chatFetches = 0;
  let plainFetches = 0;
  const provider = createPhalaAciWorkerProvider({
    streamDeps,
    routerDeps: {
      admissionTimeoutMs: 100,
      fetch: async () => { plainFetches++; return new Response('plain'); },
      connect: async () => {
        const err = new Error('connect timeout');
        err.code = 'ETIMEDOUT';
        throw err;
      },
    },
  });
  t.after(() => provider.close());
  const result = await runResult(provider, chatModel({ baseUrl: phalaAuthBaseUrl(false, scopeA) }), { apiKey: 'sk-key' });
  assert.equal(result.stopReason, 'error');
  assert.equal(isRetryableAssistantError(result), false);
  assert.equal(isContextOverflow(result), false);
  assert.match(result.errorMessage, /No inference request was sent/);
  assert.equal(chatFetches, 0);
  assert.equal(plainFetches, 0, 'zero plaintext or ambient fetches on failed attestation');
});

test('idle router pool eviction closes only idle routers and keeps requests working', async (t) => {
  trapGlobalFetch(t);
  const closedConnections = [];
  let connects = 0;
  const provider = createPhalaAciWorkerProvider({
    maxIdleRouters: 1,
    streamDeps,
    routerDeps: {
      connect: async () => {
        connects++;
        const n = connects;
        return makeConnection(PHALA_GATEWAY_BASE_URL, {
          close: async () => { closedConnections.push(n); },
        });
      },
    },
  });
  t.after(() => provider.close());
  for (const scope of [scopeA, scopeB, scopeC]) {
    const res = await runResult(provider, chatModel({ baseUrl: phalaAuthBaseUrl(false, scope) }), { apiKey: 'sk-k' });
    assert.equal(res.stopReason, 'stop');
  }
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(connects, 3);
  assert.ok(closedConnections.length >= 1, `idle routers evicted and connections closed: ${closedConnections}`);
});
