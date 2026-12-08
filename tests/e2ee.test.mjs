import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  E2EE_V2_1_X25519,
  fromHex,
  jcsBytes,
  sha256,
  toHex,
} from '@phala/aci-verifier';
import {
  formatVerifiedAttestation,
  fetchReceipt,
  fetchSession,
  summarizeReceipt,
} from '../core/src/aci-connection.ts';
import { loadAciCloudConfig } from '../core/src/config.ts';
import { applyProviderProfile } from '../core/src/constants.ts';
import { PhalaInferenceRouter, PhalaRequestBlocked } from '../core/src/inference-router.ts';
import { profile } from '../core/src/profile.ts';

const extensionUrl = new URL('../core/index.ts', import.meta.url).href;
const host = registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === '@earendil-works/pi-coding-agent' && context.parentURL === extensionUrl) {
      return { url: new URL('./fixtures/pi-host.mjs', import.meta.url).href, shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
});
const { resolveAcceptedComposeHashes } = await import(extensionUrl).finally(() => host.deregister());

const subtle = globalThis.crypto.subtle;
const composeHash = 'a'.repeat(64);
const keysetDigest = `sha256:${'b'.repeat(64)}`;
const primary = {
  baseUrl: 'https://primary.test/v1',
  apiKey: 'primary-key',
  acceptedComposeHashes: [composeHash],
};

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

async function handleV21Request(request, server, { stream = false, tamperMac = false } = {}) {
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
  assert.equal(openedKey.length, 64);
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
  const parsedContent = JSON.parse(new TextDecoder().decode(decryptedMsg));

  const clientPubBytes = fromHex(clientPubHex);
  const respHeaders = {
    'x-e2ee-applied': 'true',
    'x-e2ee-version': '2.1',
    'x-e2ee-algo': E2EE_V2_1_X25519,
    'x-aci-keyset-digest': keysetDigest,
  };

  if (!stream) {
    const respAad = jcsBytes({
      purpose: 'aci.e2ee.response.v2.1',
      algo: E2EE_V2_1_X25519,
      model: payload.model,
      id: 'chatcmpl-1',
      field: 'choices.0.message.content',
      nonce,
      ts,
    });
    const encryptedContent = await sealServerCipher(
      clientPubBytes,
      new TextEncoder().encode(`echo:${parsedContent}`),
      respAad,
      secret,
      'aci.e2ee.v2.1.x25519',
    );
    const bodyObj = {
      id: 'chatcmpl-1',
      choices: [{ index: 0, message: { role: 'assistant', content: encryptedContent } }],
    };
    const mac = await computeResponseMac(secret, bodyObj);
    bodyObj.e2ee_mac = tamperMac ? '0'.repeat(64) : mac;
    return Response.json(bodyObj, { headers: respHeaders });
  }

  const chunkAad = jcsBytes({
    purpose: 'aci.e2ee.response.v2.1',
    algo: E2EE_V2_1_X25519,
    model: payload.model,
    id: 'chatcmpl-stream-1',
    field: 'choices.0.delta.content',
    nonce,
    ts,
  });
  const encryptedDelta = await sealServerCipher(
    clientPubBytes,
    new TextEncoder().encode('streamed-hello'),
    chunkAad,
    secret,
    'aci.e2ee.v2.1.x25519',
  );
  const chunkObj = {
    id: 'chatcmpl-stream-1',
    choices: [{ index: 0, delta: { content: encryptedDelta } }],
  };
  chunkObj.e2ee_mac = await computeResponseMac(secret, chunkObj);
  const sse = `data: ${JSON.stringify(chunkObj)}\n\ndata: [DONE]\n\n`;
  return new Response(sse, {
    headers: { ...respHeaders, 'content-type': 'text/event-stream' },
  });
}

function makeTranscript(pubHex) {
  const keyset = {
    not_after: Math.floor(Date.now() / 1000) + 300,
    tls_public_keys: [{ spki_sha256: 'c'.repeat(64) }],
    e2ee_public_keys: [{ key_id: 'e2ee-v21', algo: E2EE_V2_1_X25519, public_key: pubHex }],
    receipt_signing_keys: [{ key_id: 'rec-1', algo: 'ed25519', public_key: 'd'.repeat(64) }],
  };
  const lines = [
    { id: 'id-1', section: '9.1(1)', title: 'quote', status: 'pass', detail: 'ok' },
    { id: 'id-2', section: '9.1(2)', title: 'binding', status: 'pass', detail: 'ok' },
    { id: 'id-3', section: '9.1(3)', title: 'expiry', status: 'pass', detail: 'ok' },
    { id: 'id-4', section: '9.1(4)', title: 'compose', status: 'pass', detail: 'ok' },
    { id: 'id-6', section: '9.1(6)', title: 'channel', status: 'pass', detail: 'ok' },
  ];
  return {
    keyset,
    transcript: {
      lines,
      verdict: { verified: true, line: 'VERIFIED' },
      verification: { ok: true, checks: [], keyset, workloadKeysetDigest: keysetDigest },
      composeHash,
    },
  };
}

test('E2EE v2.1 layered over TLS pinning encrypts buffered and streamed chat with provider.aci_verified injected pre-encryption, while /systemone stays TLS-pinned', async (t) => {
  const server = await createServerX25519();
  const { keyset, transcript } = makeTranscript(server.pubHex);
  const seen = [];

  const router = new PhalaInferenceRouter({
    connect: async ({ policy }) => {
      assert.deepEqual(policy?.acceptedComposeHashes, [composeHash]);
      return {
        identity: {
          origin: 'https://primary.test',
          hostname: 'primary.test',
          report: { api_version: 'aci/1', service_capabilities: { supported_e2ee_versions: ['2', '2.1'] } },
          keyset,
          workloadKeysetDigest: keysetDigest,
          composeHash,
          tlsSpkiPins: ['c'.repeat(64)],
          verifiedAt: Date.now(),
          expiresAt: Date.now() + 300_000,
          transcript,
        },
        fetch: async (input, init) => {
          const req = new Request(input, init);
          const pathname = new URL(req.url).pathname;
          seen.push({ pathname, hasE2ee: req.headers.has('x-e2ee-version') });
          if (pathname === '/v1/systemone') {
            const body = JSON.parse(await req.text());
            assert.equal(body.provider?.aci_verified, true);
            return Response.json({ answers: { test: { type: 'noul', noul: 1 } } });
          }
          const reqClone = req.clone();
          const parsed = JSON.parse(await reqClone.text());
          assert.equal(parsed.provider?.aci_verified, true);
          return handleV21Request(req, server, { stream: parsed.stream === true });
        },
        close: async () => {},
      };
    },
  });
  t.after(() => router.close());

  router.configure({
    primary,
    pinningEnabled: true,
    e2eeEnabled: true,
    requireVerified: true,
    failOpenOnUnpinned: false,
  });

  const scopedFetch = router.fetchForModel('qwen/qwen3.5-27b');
  const bufferedRes = await scopedFetch('https://primary.test/v1/chat/completions', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer primary-key' },
    body: JSON.stringify({ model: 'qwen/qwen3.5-27b', messages: [{ role: 'user', content: 'secret prompt' }] }),
  });
  const bufferedJson = await bufferedRes.json();
  assert.equal(bufferedJson.choices[0].message.content, 'echo:secret prompt');
  assert.equal(bufferedJson.e2ee_mac, undefined);

  const streamRes = await scopedFetch('https://primary.test/v1/chat/completions', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer primary-key' },
    body: JSON.stringify({ model: 'qwen/qwen3.5-27b', stream: true, messages: [{ role: 'user', content: 'hi' }] }),
  });
  const sseText = await streamRes.text();
  assert.match(sseText, /"content":"streamed-hello"/);
  assert.doesNotMatch(sseText, /e2ee_mac/);

  const sysRes = await scopedFetch('https://primary.test/v1/systemone', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer primary-key' },
    body: JSON.stringify({ state: { text: 'check' }, questions: {} }),
  });
  assert.equal(sysRes.status, 200);
  assert.equal(router.state.status, 'pinned');
  assert.equal(router.verifiedPrimary?.e2eeProtocol, 'v2.1');
  assert.deepEqual(seen, [
    { pathname: '/v1/chat/completions', hasE2ee: true },
    { pathname: '/v1/chat/completions', hasE2ee: true },
    { pathname: '/v1/systemone', hasE2ee: false },
  ]);
});

test('E2EE-only relay mode sets status "e2ee", encrypts chat over plainFetch, and blocks /systemone fail-closed', async (t) => {
  const server = await createServerX25519();
  const { keyset, transcript } = makeTranscript(server.pubHex);
  const channelTranscript = { ...transcript, channel: { e2ee: E2EE_V2_1_X25519 } };
  let systemOneSent = 0;

  const router2 = new PhalaInferenceRouter({
    fetch: async (input, init) => {
      const req = new Request(input, init);
      if (new URL(req.url).pathname === '/v1/systemone') {
        systemOneSent++;
        return new Response('forbidden');
      }
      return handleV21Request(req, server);
    },
    verifyE2ee: async () => {
      const { SUPPORTED_E2EE_PROTOCOLS } = await import('../core/src/e2ee.ts');
      return {
        protocol: SUPPORTED_E2EE_PROTOCOLS[0],
        transcript: channelTranscript,
        origin: 'https://primary.test',
        keyset,
        workloadKeysetDigest: keysetDigest,
        composeHash,
        verifiedAt: Date.now(),
        expiresAt: Date.now() + 300_000,
      };
    },
  });
  t.after(() => router2.close());

  router2.configure({
    primary,
    pinningEnabled: false,
    e2eeEnabled: true,
    requireVerified: true,
    failOpenOnUnpinned: false,
  });

  const scopedFetch = router2.fetchForModel('qwen/qwen3.5-27b');
  const res = await scopedFetch('https://primary.test/v1/chat/completions', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'qwen/qwen3.5-27b', messages: [{ role: 'user', content: 'relay secret' }] }),
  });
  const json = await res.json();
  assert.equal(json.choices[0].message.content, 'echo:relay secret');
  assert.equal(router2.state.status, 'e2ee');
  assert.equal(router2.verifiedConnection, undefined);
  assert.equal(router2.verifiedPrimary?.tlsPinned, false);
  assert.equal(router2.verifiedPrimary?.e2eeProtocol, 'v2.1');

  await assert.rejects(
    scopedFetch('https://primary.test/v1/systemone', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ state: { text: 'blocked' }, questions: {} }),
    }),
    PhalaRequestBlocked,
  );
  assert.equal(systemOneSent, 0);
});

test('E2EE without acceptedComposeHashes fails closed permanently without downgrade', async (t) => {
  let plain = 0;
  let fetched = 0;
  const router = new PhalaInferenceRouter({
    fetch: async () => {
      plain++;
      return new Response('must not send');
    },
    connect: async () => {
      fetched++;
      throw new Error('should not connect');
    },
  });
  t.after(() => router.close());

  router.configure({
    primary: { baseUrl: 'https://primary.test/v1', apiKey: 'primary-key' },
    pinningEnabled: true,
    e2eeEnabled: true,
    failOpenOnUnpinned: true,
  });
  await assert.rejects(
    router.fetchForModel('m')('https://primary.test/v1/chat/completions', {
      method: 'POST',
      body: '{"model":"m","messages":[{"role":"user","content":"hi"}]}',
    }),
    PhalaRequestBlocked,
  );
  assert.equal(plain, 0);
  assert.equal(fetched, 0);
  assert.equal(router.state.status, 'blocked');
  assert.match(router.lastError ?? '', /acceptedComposeHashes/);
});

test('tampered response MAC marks route untrusted and never replays', async (t) => {
  const server = await createServerX25519();
  const { keyset, transcript } = makeTranscript(server.pubHex);
  const channelTranscript = { ...transcript, channel: { e2ee: E2EE_V2_1_X25519 } };
  let calls = 0;

  const router = new PhalaInferenceRouter({
    fetch: async (input, init) => {
      calls++;
      return handleV21Request(new Request(input, init), server, { tamperMac: true });
    },
    verifyE2ee: async () => {
      const { SUPPORTED_E2EE_PROTOCOLS } = await import('../core/src/e2ee.ts');
      return {
        protocol: SUPPORTED_E2EE_PROTOCOLS[0],
        transcript: channelTranscript,
        origin: 'https://primary.test',
        keyset,
        workloadKeysetDigest: keysetDigest,
        composeHash,
        verifiedAt: Date.now(),
        expiresAt: Date.now() + 300_000,
      };
    },
  });
  t.after(() => router.close());

  router.configure({
    primary,
    pinningEnabled: false,
    e2eeEnabled: true,
    failOpenOnUnpinned: true,
  });

  await assert.rejects(
    router.fetchForModel('m')('https://primary.test/v1/chat/completions', {
      method: 'POST',
      body: '{"model":"m","messages":[{"role":"user","content":"hi"}]}',
    }),
    /transport failed/,
  );
  assert.equal(calls, 1);
  assert.equal(router.state.status, 'blocked');
  await assert.rejects(
    router.fetchForModel('m')('https://primary.test/v1/chat/completions', {
      method: 'POST',
      body: '{"model":"m","messages":[{"role":"user","content":"hi"}]}',
    }),
    PhalaRequestBlocked,
  );
  assert.equal(calls, 1);
});

test('TimeoutError during bootstrap classifies as transient-bootstrap and respects failOpenOnUnpinned', async (t) => {
  let plain = 0;
  const router = new PhalaInferenceRouter({
    connect: async ({ bootstrapFetch, baseURL }) => {
      await bootstrapFetch(`${baseURL}/aci/attestation`);
      throw new Error('unreachable');
    },
    fetch: async (input, init) => {
      const req = new Request(input, init);
      if (req.method === 'GET') {
        throw new DOMException('The operation was aborted due to timeout', 'TimeoutError');
      }
      plain++;
      return new Response('unpinned-ok');
    },
  });
  t.after(() => router.close());

  router.configure({
    primary: { baseUrl: 'https://primary.test/v1', apiKey: 'primary-key' },
    pinningEnabled: true,
    e2eeEnabled: false,
    failOpenOnUnpinned: true,
  });
  const res = await router.fetchForModel('m')('https://primary.test/v1/chat/completions', {
    method: 'POST',
    body: '{"model":"m","messages":[]}',
  });
  assert.equal(await res.text(), 'unpinned-ok');
  assert.equal(plain, 1);
  assert.equal(router.state.status, 'unpinned');
});

test('config parsing, validation, and profile default compose hash scoping', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'phala-config-test-'));
  const previousProfile = profile();
  t.after(() => {
    applyProviderProfile(previousProfile);
    rmSync(dir, { recursive: true, force: true });
  });

  applyProviderProfile({
    providerId: 'phala',
    envPrefix: 'PHALA',
    defaultBaseUrl: 'https://inference.phala.com/v1',
    defaultAcceptedComposeHashes: ['f'.repeat(64)],
  });

  const upperHash = 'A'.repeat(64);
  const loaded = loadAciCloudConfig(
    {
      cwd: dir,
      home: dir,
      includeProject: false,
      env: {
        PHALA_E2EE: 'true',
        PHALA_ACCEPTED_COMPOSE_HASHES: ` ${upperHash} , ${upperHash} `,
      },
    },
  );
  assert.equal(loaded.e2ee.enabled, true);
  assert.deepEqual(loaded.verify.acceptedComposeHashes, ['a'.repeat(64)]);

  assert.throws(
    () => loadAciCloudConfig({ cwd: dir, home: dir, includeProject: false }, { verify: { acceptedComposeHashes: ['not-hex'] } }),
    /64-character hex compose hash/,
  );

  // Default compose hash applies only when E2EE is enabled on the default origin and hashes are omitted
  const defaultOriginE2ee = loadAciCloudConfig(
    { cwd: dir, home: dir, includeProject: false },
    { baseUrl: 'https://inference.phala.com/v1', e2ee: { enabled: true } },
  );
  assert.deepEqual(resolveAcceptedComposeHashes(defaultOriginE2ee), ['f'.repeat(64)]);

  const defaultOriginTlsOnly = loadAciCloudConfig(
    { cwd: dir, home: dir, includeProject: false },
    { baseUrl: 'https://inference.phala.com/v1', e2ee: { enabled: false } },
  );
  assert.equal(resolveAcceptedComposeHashes(defaultOriginTlsOnly), undefined);

  const customOriginE2ee = loadAciCloudConfig(
    { cwd: dir, home: dir, includeProject: false },
    { baseUrl: 'https://custom.example/v1', e2ee: { enabled: true } },
  );
  assert.equal(resolveAcceptedComposeHashes(customOriginE2ee), undefined);

  const clearedDefault = loadAciCloudConfig(
    { cwd: dir, home: dir, includeProject: false },
    { baseUrl: 'https://inference.phala.com/v1', e2ee: { enabled: true }, verify: { acceptedComposeHashes: [] } },
  );
  assert.deepEqual(resolveAcceptedComposeHashes(clearedDefault), []);
});

test('audit helpers display E2EE channel, receipt reason/events, and enforce 64 MiB response cap', async (t) => {
  const { keyset } = makeTranscript('e'.repeat(64));
  const lines = formatVerifiedAttestation({
    origin: 'https://inference.phala.com',
    keyset,
    workloadKeysetDigest: keysetDigest,
    composeHash,
    verifiedAt: 1_700_000_000_000,
    expiresAt: 1_700_003_600_000,
    report: {
      api_version: 'aci/1',
      service_capabilities: { supported_e2ee_versions: ['2', '2.1'] },
    },
    tlsPinned: true,
    e2eeProtocol: 'v2.1',
  });
  assert.ok(lines.includes('Channel: TLS SPKI pin + E2EE v2.1'));
  assert.ok(lines.includes(`Compose hash: ${composeHash}`));
  assert.ok(lines.includes(`Encryption keys: e2ee-v21 (${E2EE_V2_1_X25519})`));
  assert.ok(lines.includes('Supported E2EE versions: 2, 2.1'));

  const summary = summarizeReceipt({
    receipt_id: 'rec-1',
    api_version: 'aci/1',
    key_id: 'k1',
    model: 'm1',
    endpoint: '/v1/chat/completions',
    served_at: 1_700_000_000,
    workload_keyset_digest: keysetDigest,
    event_log: [
      { type: 'upstream.verified', result: 'failed', required: true, reason: 'quote_invalid' },
      { type: 'route.selected', target_route_id: 'tinfoil:m1' },
      { type: 'upstream.tinfoil_enclave', enclave: 'enclave-123' },
    ],
  });
  assert.ok(summary.some((line) => line.includes('upstream.verified') && line.includes('reason=quote_invalid')));
  assert.ok(summary.includes('  route.selected route=tinfoil:m1'));
  assert.ok(summary.includes('  upstream.tinfoil_enclave enclave=enclave-123'));

  t.mock.method(globalThis, 'fetch', async () => {
    return new Response(JSON.stringify({ receipt_id: 'ok' }), {
      headers: { 'content-length': String(64 * 1024 * 1024 + 1) },
    });
  });
  assert.equal(await fetchReceipt('key', 'rec-big', { baseUrl: 'https://primary.test/v1' }), null);
  assert.equal(await fetchSession('key', 'sess-big', { baseUrl: 'https://primary.test/v1' }), null);
});
