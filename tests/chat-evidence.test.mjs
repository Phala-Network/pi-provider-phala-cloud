import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  computeKeysetDigest,
  computeSessionId,
  hashBody,
  jcsBytes,
  sha256Prefixed,
  toBase64,
  toHex,
} from '@phala/aci-verifier';
import {
  buildEvidenceBundle,
  hashConversation,
  materializeExchanges,
  mergeEvidenceRecords,
  parseChatEvidenceBundle,
  recordsFromSessionEntries,
  turnsFromSessionEntries,
  verifyChatEvidence,
} from '../core/src/chat-evidence.ts';

const now = Math.floor(Date.now() / 1000);
const messages = [
  { role: 'user', content: 'Who served this turn?' },
  { role: 'assistant', content: 'The attested workload.' },
];

async function ed25519() {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  return { pair, publicHex: toHex(raw) };
}

async function signedFixture() {
  const keys = await ed25519();
  const keyset = {
    subject: null,
    not_after: now + 86_400,
    receipt_signing_keys: [{ key_id: 'k1', algo: 'ed25519', public_key: keys.publicHex }],
    e2ee_public_keys: [],
  };
  const workloadKeysetDigest = await computeKeysetDigest(keyset);
  const requestBody = JSON.stringify({ model: 'test/model', messages });
  const requestBodyHash = await hashBody(requestBody);
  const evidenceBytes = new TextEncoder().encode('{"tee":"fixture"}');
  const evidenceDigest = await sha256Prefixed(evidenceBytes);
  const session = {
    api_version: 'aci/1',
    upstream_name: 'fixture-upstream',
    endpoint: 'https://upstream.test/v1',
    verifier_id: 'fixture-verifier',
    established_at: now - 60,
    expires_at: now + 3600,
    channel_binding: [],
    claims: {},
    evidence: {
      digest: evidenceDigest,
      data: `data:application/json;base64,${toBase64(evidenceBytes)}`,
    },
  };
  const sessionId = await computeSessionId(session);
  const unsigned = {
    api_version: 'aci/1',
    receipt_id: 'receipt-1',
    key_id: 'k1',
    model: 'test/model',
    workload_keyset_digest: workloadKeysetDigest,
    endpoint: '/v1/chat/completions',
    method: 'POST',
    served_at: now,
    event_log: [
      { type: 'request.received', body_hash: requestBodyHash },
      { type: 'response.returned', body_hash: requestBodyHash },
      { type: 'upstream.verified', result: 'verified', required: true, session_id: sessionId },
    ],
  };
  const signature = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, keys.pair.privateKey, jcsBytes(unsigned)));
  const receipt = { ...unsigned, signature: toHex(signature) };
  const identity = {
    origin: 'https://inference.test',
    composeHash: `sha256:${'c'.repeat(64)}`,
    workloadKeysetDigest,
    keyset,
    verifiedAt: Date.now(),
    expiresAt: Date.now() + 300_000,
  };
  return { identity, receipt, session, requestBodyHash, sessionId };
}

test('export then verify succeeds when receipts, session and history match', async () => {
  const fixture = await signedFixture();
  const exchanges = [{
    receiptId: 'receipt-1',
    baseUrl: 'https://inference.test/v1',
    requestBodyHash: fixture.requestBodyHash,
    identity: fixture.identity,
    receipt: fixture.receipt,
    session: fixture.session,
  }];
  const bundle = await buildEvidenceBundle({ messages, exchanges, sessionId: 'sess-1' });
  assert.equal(bundle.format, 'aci-chat-evidence/1');
  assert.equal(bundle.conversation.hash, await hashConversation(messages));
  const roundTrip = parseChatEvidenceBundle(JSON.parse(JSON.stringify(bundle)));
  const result = await verifyChatEvidence(roundTrip, messages);
  assert.equal(result.ok, true, result.checks.filter((check) => !check.ok).map((check) => `${check.name}: ${check.detail}`).join('; '));
  assert.equal(result.identity.origin, 'https://inference.test');
  assert.equal(result.identity.composeHash, fixture.identity.composeHash);
  assert.equal(result.identity.workloadKeysetDigest, fixture.identity.workloadKeysetDigest);
});

test('verify fails when the provided chat history does not match the export', async () => {
  const fixture = await signedFixture();
  const bundle = await buildEvidenceBundle({
    messages,
    exchanges: [{
      receiptId: 'receipt-1',
      baseUrl: 'https://inference.test/v1',
      requestBodyHash: fixture.requestBodyHash,
      identity: fixture.identity,
      receipt: fixture.receipt,
      session: fixture.session,
    }],
  });
  const result = await verifyChatEvidence(bundle, [{ role: 'user', content: 'different history' }]);
  assert.equal(result.ok, false);
  const hash = result.checks.find((check) => check.name === 'conversation_hash');
  assert.equal(hash.ok, false);
  assert.match(hash.detail, /does not match/);
});

test('verify fails when receipt documents are missing from the bundle', async () => {
  const fixture = await signedFixture();
  const bundle = await buildEvidenceBundle({
    messages,
    exchanges: [{
      receiptId: 'receipt-1',
      baseUrl: 'https://inference.test/v1',
      identity: fixture.identity,
    }],
  });
  const result = await verifyChatEvidence(bundle, messages);
  assert.equal(result.ok, false);
  assert.equal(result.checks.find((check) => check.name === 'evidence_present').ok, false);
  assert.equal(result.checks.find((check) => check.name === 'exchange[0].receipt').ok, false);
});

test('verify fails when a receipt signature does not match the exported keyset', async () => {
  const fixture = await signedFixture();
  const tampered = { ...fixture.receipt, signature: 'aa'.repeat(64) };
  const bundle = await buildEvidenceBundle({
    messages,
    exchanges: [{
      receiptId: 'receipt-1',
      baseUrl: 'https://inference.test/v1',
      requestBodyHash: fixture.requestBodyHash,
      identity: fixture.identity,
      receipt: tampered,
      session: fixture.session,
    }],
  });
  const result = await verifyChatEvidence(bundle, messages);
  assert.equal(result.ok, false);
  assert.equal(result.checks.find((check) => check.name === 'exchange[0].receipt').ok, false);
});

test('materializeExchanges leaves receipts absent when the gateway fetch fails', async () => {
  const exchanges = await materializeExchanges(
    [{ receiptId: 'missing', baseUrl: 'https://inference.test/v1' }],
    'sk-test',
    {
      fetchReceipt: async () => null,
      fetchSession: async () => null,
    },
  );
  assert.equal(exchanges.length, 1);
  assert.equal(exchanges[0].receipt, undefined);
  const bundle = await buildEvidenceBundle({ messages, exchanges });
  const result = await verifyChatEvidence(bundle, messages);
  assert.equal(result.ok, false);
  assert.equal(result.checks.find((check) => check.name === 'evidence_present').ok, false);
});

test('turns and session records round-trip from Pi session entries', () => {
  const entries = [
    { type: 'message', message: { role: 'user', content: [{ type: 'text', text: 'hello' }] } },
    { type: 'message', message: { role: 'assistant', content: 'world' } },
    { type: 'custom', customType: 'aci-evidence', data: { receiptId: 'r1', baseUrl: 'https://inference.test/v1' } },
    { type: 'custom', customType: 'other', data: { receiptId: 'nope', baseUrl: 'https://inference.test/v1' } },
  ];
  assert.deepEqual(turnsFromSessionEntries(entries), [
    { role: 'user', content: 'hello' },
    { role: 'assistant', content: 'world' },
  ]);
  assert.deepEqual(recordsFromSessionEntries(entries), [
    { receiptId: 'r1', baseUrl: 'https://inference.test/v1' },
  ]);
  assert.deepEqual(
    mergeEvidenceRecords(recordsFromSessionEntries(entries), [{ receiptId: 'r1', baseUrl: 'https://other.test/v1' }, { receiptId: 'r2', baseUrl: 'https://inference.test/v1' }]),
    [
      { receiptId: 'r1', baseUrl: 'https://inference.test/v1' },
      { receiptId: 'r2', baseUrl: 'https://inference.test/v1' },
    ],
  );
});
