import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, utimesSync } from 'node:fs';
import { readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  computeKeysetDigest,
  computeReportData,
  computeSessionId,
  fromHex,
  hashBody,
  jcsBytes,
  sha256Hex,
  sha256Prefixed,
  toBase64,
  toHex,
} from '@phala/aci-verifier';
import {
  DEFAULT_RETENTION_MS,
  EVIDENCE_FORMAT,
  buildEvidenceBundle,
  hashConversation,
  materializeExchanges,
  mergeEvidenceRecords,
  parseChatEvidenceBundle,
  recordsFromSessionEntries,
  summarizeEvidenceVerification,
  teeResponseStream,
  turnsFromSessionEntries,
  verifyChatEvidence,
} from '../core/src/chat-evidence.ts';
import { EvidenceStore } from '../core/src/evidence-store.ts';
import { PhalaInferenceRouter } from '../core/src/inference-router.ts';
import { exportChatEvidence } from '../evidence.ts';

const nowSecs = Math.floor(Date.now() / 1000);
const messages = [
  { role: 'user', content: 'Sensitive prompt that must never appear in digest-only bundles.' },
  { role: 'assistant', content: 'Sensitive reply that must never appear in digest-only bundles.' },
];

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'phala-evidence-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function ed25519() {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  return { pair, publicHex: toHex(raw) };
}

function sha384(bytes) {
  return new Uint8Array(createHash('sha384').update(bytes).digest());
}

/** Build a synthetic TDX v4 quote buffer with RTMR3 at offset 520 and report_data at offset 568. */
function makeFakeTdxQuote(rtmr3, reportData32Hex) {
  const buf = new Uint8Array(640);
  buf.set(rtmr3, 520);
  buf.set(fromHex(reportData32Hex), 568);
  return toHex(buf);
}

/** Build a valid dstack event_log with a compose-hash event and replay its RTMR3. */
async function buildComposeEventLog(appCompose) {
  const composeHash = (await sha256Hex(new TextEncoder().encode(appCompose))).toLowerCase();
  const payloadBytes = fromHex(composeHash);
  const eventType = 0x08000001;
  const leType = new Uint8Array(4);
  new DataView(leType.buffer).setUint32(0, eventType, true);
  const preimage = Buffer.concat([
    Buffer.from(leType),
    Buffer.from(':compose-hash:'),
    Buffer.from(payloadBytes),
  ]);
  const eventDigest = sha384(preimage);
  const rtmr3 = sha384(Buffer.concat([Buffer.alloc(48), Buffer.from(eventDigest)]));
  const eventLog = JSON.stringify([
    {
      imr: 3,
      event_type: eventType,
      event: 'compose-hash',
      event_payload: composeHash,
      digest: toHex(eventDigest),
    },
  ]);
  return { composeHash, eventLog, rtmr3 };
}

const dummyCollateralData = {
  pck_crl_issuer_chain: 'pem',
  root_ca_crl: '00',
  pck_crl: '00',
  tcb_info_issuer_chain: 'pem',
  tcb_info: '{}',
  tcb_info_signature: '00',
  qe_identity_issuer_chain: 'pem',
  qe_identity: '{}',
  qe_identity_signature: '00',
};

function stubOfflineQuoteVerify(quoteBytes, _collateral, _nowSecs) {
  return {
    status: 'UpToDate',
    advisoryIds: [],
    tdReportData: quoteBytes.slice(568, 632),
  };
}

async function signedFixture() {
  const keys = await ed25519();
  const spkiPin = '11'.repeat(32);
  const nonce = 'ab'.repeat(32);
  const keyset = {
    subject: null,
    not_after: nowSecs + 86_400,
    receipt_signing_keys: [{ key_id: 'k1', algo: 'ed25519', public_key: keys.publicHex }],
    e2ee_public_keys: [],
    tls_public_keys: [{ spki_sha256: spkiPin, domain: 'inference.test' }],
  };
  const workloadKeysetDigest = await computeKeysetDigest(keyset);
  const reportData = await computeReportData(workloadKeysetDigest, nonce);
  const appCompose = JSON.stringify({ docker_compose_file: 'services:\n  gateway:\n    image: phala/gateway@sha256:abc\n' });
  const { composeHash, eventLog, rtmr3 } = await buildComposeEventLog(appCompose);
  const gatewayQuoteHex = makeFakeTdxQuote(rtmr3, reportData);

  const report = {
    api_version: 'aci/1',
    workload_keyset_digest: workloadKeysetDigest,
    service_capabilities: { serving: 'aggregator' },
    attestation: {
      tee_type: 'tdx',
      report_data: reportData,
      workload_keyset: keyset,
      source_provenance: {
        repo_url: 'https://github.com/Dstack-TEE/private-ai-gateway',
        repo_commit: 'a'.repeat(40),
        image_digest: null,
      },
      evidence: {
        quote: gatewayQuoteHex,
        event_log: eventLog,
        app_compose: appCompose,
        vm_config: '{}',
      },
    },
  };

  const requestBody = JSON.stringify({ model: 'test/model', messages });
  const requestBodyHash = await hashBody(requestBody);
  const responseBody = 'data: {"choices":[{"delta":{"content":"ok"}}]}\n\ndata: [DONE]\n\n';
  const responseBodyHash = await hashBody(responseBody);

  const nodeCompose = '{"manifest_version":2,"docker_compose_file":"model: zdr"}';
  const nodeComposeHash = (await sha256Hex(new TextEncoder().encode(nodeCompose))).toLowerCase();
  const nodeQuoteHex = makeFakeTdxQuote(new Uint8Array(48), '22'.repeat(32));
  const evidenceJson = JSON.stringify({
    intel_quote: nodeQuoteHex,
    info: { tcb_info: { app_compose: nodeCompose } },
  });
  const evidenceBytes = new TextEncoder().encode(evidenceJson);
  const evidenceDigest = await sha256Prefixed(evidenceBytes);

  const session = {
    api_version: 'aci/1',
    upstream_name: 'phala-zdr-node',
    endpoint: 'https://node.phala.test/v1',
    verifier_id: 'private-ai-verifier/phala-direct/v1',
    established_at: nowSecs - 60,
    expires_at: nowSecs + 3600,
    channel_binding: [{ type: 'tls_spki', value: '33'.repeat(32) }],
    claims: { tee_attested: { status: 'asserted', source: 'hardware_proven' } },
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
    served_at: nowSecs,
    event_log: [
      { type: 'request.received', body_hash: requestBodyHash },
      { type: 'response.returned', body_hash: responseBodyHash },
      { type: 'upstream.verified', result: 'verified', required: true, session_id: sessionId },
    ],
  };
  const signature = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, keys.pair.privateKey, jcsBytes(unsigned)));
  const receipt = { ...unsigned, signature: toHex(signature) };

  const attestationRecord = {
    origin: 'https://inference.test',
    composeHash,
    workloadKeysetDigest,
    keyset,
    nonce,
    channel: { observedSpkiSha256: spkiPin, host: 'inference.test' },
    report,
    collateral: {
      source: 'https://pccs.phala.network',
      fetchedAt: Date.now(),
      appraisedAt: nowSecs,
      data: dummyCollateralData,
    },
    verifiedAt: Date.now(),
    expiresAt: (nowSecs + 86_400) * 1000,
  };

  const sessionArtifact = {
    sessionId,
    baseUrl: 'https://inference.test/v1',
    fetchedAt: Date.now(),
    document: session,
    collateral: {
      source: 'https://pccs.phala.network',
      fetchedAt: Date.now(),
      appraisedAt: nowSecs,
      data: dummyCollateralData,
    },
  };

  return {
    attestationRecord,
    sessionArtifact,
    receipt,
    session,
    sessionId,
    requestBody,
    requestBodyHash,
    responseBody,
    responseBodyHash,
    composeHash,
    nodeComposeHash,
    workloadKeysetDigest,
  };
}

test('digest-only bundle contains zero plaintext and passes full offline ZDR verification', async () => {
  const fixture = await signedFixture();
  const bundle = await buildEvidenceBundle({
    messages,
    sessionId: 'conv-1',
    attestations: { [fixture.workloadKeysetDigest]: fixture.attestationRecord },
    sessions: { [fixture.sessionId]: fixture.sessionArtifact },
    exchanges: [{
      receiptId: 'receipt-1',
      baseUrl: 'https://inference.test/v1',
      model: 'test/model',
      capturedAt: Date.now(),
      workloadKeysetDigest: fixture.workloadKeysetDigest,
      sessionId: fixture.sessionId,
      requestBodyHash: fixture.requestBodyHash,
      responseBodyHash: fixture.responseBodyHash,
      responseBytes: fixture.responseBody.length,
      delivery: 'complete',
      receipt: fixture.receipt,
    }],
  });

  const serialized = JSON.stringify(bundle);
  assert.equal(bundle.format, EVIDENCE_FORMAT);
  assert.equal(bundle.mode, 'digest-only');
  assert.equal(bundle.conversation.hash, await hashConversation(messages));
  assert.equal(bundle.conversation.turnCount, 2);
  // ZDR guarantee: no prompt or reply plaintext is stored anywhere in the bundle.
  assert.doesNotMatch(serialized, /Sensitive prompt/);
  assert.doesNotMatch(serialized, /Sensitive reply/);

  const roundTrip = parseChatEvidenceBundle(JSON.parse(serialized));
  const result = await verifyChatEvidence(roundTrip, {
    history: messages,
    acceptedComposeHashes: [fixture.composeHash],
    verifyQuoteOffline: stubOfflineQuoteVerify,
  });
  assert.equal(result.status, 'pass', JSON.stringify(result.checks, null, 2));
  assert.equal(result.ok, true);
  assert.equal(result.identity.composeHash, fixture.composeHash);
  assert.equal(result.identity.tcbStatus, 'UpToDate');
  assert.equal(result.upstreamSessions[0].composeHash, fixture.nodeComposeHash);
  assert.equal(result.upstreamSessions[0].tcbStatus, 'UpToDate');
  const summary = summarizeEvidenceVerification(result).join('\n');
  assert.match(summary, /VERIFIED/);
});

test('three-valued verdict reports incomplete (never pass) when collateral or session is missing', async () => {
  const fixture = await signedFixture();
  const withoutCollateral = { ...fixture.attestationRecord };
  delete withoutCollateral.collateral;
  const bundle = await buildEvidenceBundle({
    messages,
    attestations: { [fixture.workloadKeysetDigest]: withoutCollateral },
    sessions: {},
    exchanges: [{
      receiptId: 'receipt-1',
      baseUrl: 'https://inference.test/v1',
      capturedAt: Date.now(),
      workloadKeysetDigest: fixture.workloadKeysetDigest,
      sessionId: fixture.sessionId,
      requestBodyHash: fixture.requestBodyHash,
      responseBodyHash: fixture.responseBodyHash,
      delivery: 'complete',
      receipt: fixture.receipt,
    }],
  });

  const result = await verifyChatEvidence(bundle, {
    history: messages,
    verifyQuoteOffline: stubOfflineQuoteVerify,
  });
  assert.equal(result.status, 'incomplete');
  assert.equal(result.ok, false);
  assert.equal(result.verifiedWithoutFailure, true);
  assert.ok(result.checks.some((c) => c.status === 'incomplete' && c.name.includes('hardware_quote')));
  assert.ok(result.checks.some((c) => c.status === 'incomplete' && c.name.includes('session[')));
});

test('verify fails on history mismatch, tampered receipt signature, truncated delivery, or policy mismatch', async () => {
  const fixture = await signedFixture();
  const baseBundle = await buildEvidenceBundle({
    messages,
    attestations: { [fixture.workloadKeysetDigest]: fixture.attestationRecord },
    sessions: { [fixture.sessionId]: fixture.sessionArtifact },
    exchanges: [{
      receiptId: 'receipt-1',
      baseUrl: 'https://inference.test/v1',
      capturedAt: Date.now(),
      workloadKeysetDigest: fixture.workloadKeysetDigest,
      sessionId: fixture.sessionId,
      requestBodyHash: fixture.requestBodyHash,
      responseBodyHash: fixture.responseBodyHash,
      delivery: 'complete',
      receipt: fixture.receipt,
    }],
  });

  // History mismatch
  const badHistory = await verifyChatEvidence(baseBundle, {
    history: [{ role: 'user', content: 'altered' }],
    verifyQuoteOffline: stubOfflineQuoteVerify,
  });
  assert.equal(badHistory.status, 'fail');
  assert.equal(badHistory.checks.find((c) => c.name === 'conversation_hash').status, 'fail');

  // Compose policy mismatch
  const badPolicy = await verifyChatEvidence(baseBundle, {
    acceptedComposeHashes: ['f'.repeat(64)],
    verifyQuoteOffline: stubOfflineQuoteVerify,
  });
  assert.equal(badPolicy.status, 'fail');
  assert.ok(badPolicy.checks.some((c) => c.name.endsWith('.compose_policy') && c.status === 'fail'));

  // Tampered receipt signature
  const tamperedBundle = {
    ...baseBundle,
    exchanges: [{
      ...baseBundle.exchanges[0],
      receipt: { ...fixture.receipt, signature: 'aa'.repeat(64) },
    }],
  };
  const badSig = await verifyChatEvidence(tamperedBundle, { verifyQuoteOffline: stubOfflineQuoteVerify });
  assert.equal(badSig.status, 'fail');
  assert.equal(badSig.checks.find((c) => c.name === 'exchange[0].receipt').status, 'fail');

  // Truncated response stream
  const erroredBundle = {
    ...baseBundle,
    exchanges: [{ ...baseBundle.exchanges[0], delivery: 'errored', deliveryError: 'socket reset' }],
  };
  const badDelivery = await verifyChatEvidence(erroredBundle, { verifyQuoteOffline: stubOfflineQuoteVerify });
  assert.equal(badDelivery.status, 'fail');
  assert.equal(badDelivery.checks.find((c) => c.name === 'exchange[0].delivery').status, 'fail');
});

test('teeResponseStream hashes chunks zero-buffer and reports complete, errored, and cancelled outcomes', async () => {
  // Complete
  let completeResult;
  const completeStream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('hello '));
      controller.enqueue(new TextEncoder().encode('world'));
      controller.close();
    },
  });
  const teedOk = teeResponseStream(new Response(completeStream), (res) => { completeResult = res; });
  assert.equal(await teedOk.text(), 'hello world');
  await new Promise((r) => setImmediate(r));
  assert.equal(completeResult.status, 'complete');
  assert.equal(completeResult.bytes, 11);
  assert.equal(completeResult.digest, await hashBody('hello world'));

  // Errored mid-stream
  let errResult;
  let step = 0;
  const brokenStream = new ReadableStream({
    pull(controller) {
      if (step++ === 0) controller.enqueue(new TextEncoder().encode('partial'));
      else controller.error(new Error('upstream died'));
    },
  });
  const teedErr = teeResponseStream(new Response(brokenStream), (res) => { errResult = res; });
  await assert.rejects(teedErr.text(), /upstream died/);
  await new Promise((r) => setImmediate(r));
  assert.equal(errResult.status, 'errored');
  assert.equal(errResult.bytes, 7);
  assert.match(errResult.error, /upstream died/);

  // Cancelled early
  let cancelResult;
  const slowStream = new ReadableStream({
    pull(controller) {
      controller.enqueue(new TextEncoder().encode('chunk'));
    },
  });
  const teedCancel = teeResponseStream(new Response(slowStream), (res) => { cancelResult = res; });
  const reader = teedCancel.body.getReader();
  await reader.read();
  await reader.cancel('user aborted');
  await new Promise((r) => setImmediate(r));
  assert.equal(cancelResult.status, 'cancelled');
  assert.equal(cancelResult.bytes, 5);
});

test('EvidenceStore captures eagerly with retries, deduplicates collateral/sessions, persists across restarts, and enforces 7-day retention', async (t) => {
  const dir = tempDir(t);
  const fixture = await signedFixture();
  let clock = Date.UTC(2026, 11, 20, 12, 0, 0);
  let receiptCalls = 0;
  let sessionCalls = 0;
  let collateralCalls = 0;

  const store = new EvidenceStore({
    storeDir: dir,
    retentionMs: DEFAULT_RETENTION_MS,
    now: () => clock,
    retryDelaysMs: [1, 1, 1],
    fetchReceipt: async (_apiKey, id) => {
      receiptCalls++;
      // Simulate transient 404 on first try for receipt-1 (like serve/audit.rs).
      if (id === 'receipt-1' && receiptCalls === 1) {
        return { ok: false, status: 404, error: 'HTTP 404', retryable: true };
      }
      return { ok: true, status: 200, data: { ...fixture.receipt, receipt_id: id }, retryable: false };
    },
    fetchSession: async () => {
      sessionCalls++;
      return { ok: true, status: 200, data: fixture.session, retryable: false };
    },
    fetchCollateral: async () => {
      collateralCalls++;
      return dummyCollateralData;
    },
  });
  t.after(() => store.close());

  // Capture attestation twice -> deduplicated, collateral fetched once for gateway.
  store.captureAttestation({
    origin: fixture.attestationRecord.origin,
    composeHash: fixture.composeHash,
    workloadKeysetDigest: fixture.workloadKeysetDigest,
    keyset: fixture.attestationRecord.keyset,
    nonce: fixture.attestationRecord.nonce,
    channel: fixture.attestationRecord.channel,
    report: fixture.attestationRecord.report,
    verifiedAt: clock,
    expiresAt: clock + 86_400_000,
  });
  store.captureAttestation({
    origin: fixture.attestationRecord.origin,
    composeHash: fixture.composeHash,
    workloadKeysetDigest: fixture.workloadKeysetDigest,
    keyset: fixture.attestationRecord.keyset,
    verifiedAt: clock,
    expiresAt: clock + 86_400_000,
  });

  // Capture two exchanges sharing the same keyset & upstream session.
  store.captureExchange({
    receiptId: 'receipt-1',
    baseUrl: 'https://inference.test/v1',
    apiKey: 'sk-turn-1',
    model: 'test/model',
    workloadKeysetDigest: fixture.workloadKeysetDigest,
    requestBodyHash: fixture.requestBodyHash,
    responseBodyHash: fixture.responseBodyHash,
    responseBytes: fixture.responseBody.length,
    delivery: 'complete',
    conversationSessionId: 'conv-a',
  });
  store.captureExchange({
    receiptId: 'receipt-2',
    baseUrl: 'https://inference.test/v1',
    apiKey: 'sk-turn-1',
    model: 'test/model',
    workloadKeysetDigest: fixture.workloadKeysetDigest,
    requestBodyHash: fixture.requestBodyHash,
    responseBodyHash: fixture.responseBodyHash,
    responseBytes: fixture.responseBody.length,
    delivery: 'complete',
    conversationSessionId: 'conv-a',
  });

  await store.flush(5_000);
  // receipt-1 took 2 attempts (1 transient 404 + 1 ok) + receipt-2 took 1 = 3.
  assert.equal(receiptCalls, 3);
  // Session fetched only ONCE across both turns.
  assert.equal(sessionCalls, 1);
  // Collateral fetched ONCE for gateway quote + ONCE for model-node quote = 2.
  assert.equal(collateralCalls, 2);

  // Reload from disk in a brand-new EvidenceStore instance (zero network calls!).
  const reloaded = new EvidenceStore({
    storeDir: dir,
    retentionMs: DEFAULT_RETENTION_MS,
    now: () => clock,
    fetchReceipt: async () => { throw new Error('should not touch network on export'); },
    fetchSession: async () => { throw new Error('should not touch network on export'); },
    fetchCollateral: async () => { throw new Error('should not touch network on export'); },
  });
  t.after(() => reloaded.close());

  const bundle = await reloaded.exportBundle({
    conversationSessionId: 'conv-a',
    messages,
  });
  assert.equal(bundle.exchanges.length, 2);
  assert.ok(bundle.attestations[fixture.workloadKeysetDigest]?.collateral);
  assert.ok(bundle.sessions[fixture.sessionId]?.collateral);

  // Advance 8 days -> pruneExpired deletes expired day log, attestation, and session!
  const eightDaysLater = clock + 8 * 24 * 60 * 60 * 1000;
  // Backdate file mtimes to match simulated clock so stat-based age check reflects 8 days elapsed.
  const oldSec = Math.floor(clock / 1000);
  for (const sub of ['attestations', 'sessions']) {
    for (const file of await readdir(join(dir, sub))) {
      utimesSync(join(dir, sub, file), oldSec, oldSec);
    }
  }
  const pruned = await reloaded.pruneExpired(eightDaysLater);
  assert.equal(pruned.exchanges, 1);
  assert.equal(pruned.attestations, 1);
  assert.equal(pruned.sessions, 1);

  const afterPrune = await reloaded.exportBundle({
    conversationSessionId: 'conv-a',
  });
  assert.equal(afterPrune.exchanges.length, 0);
});

test('PhalaInferenceRouter wires automatic background capture without blocking response delivery', async (t) => {
  const dir = tempDir(t);
  const fixture = await signedFixture();
  const store = new EvidenceStore({
    storeDir: dir,
    retryDelaysMs: [1],
    fetchReceipt: async () => ({ ok: true, status: 200, data: fixture.receipt, retryable: false }),
    fetchSession: async () => ({ ok: true, status: 200, data: fixture.session, retryable: false }),
    fetchCollateral: async () => dummyCollateralData,
  });
  t.after(() => store.close());

  const router = new PhalaInferenceRouter({
    evidenceStore: store,
    connect: async () => ({
      baseURL: 'https://inference.test/v1',
      identity: {
        origin: 'https://inference.test',
        hostname: 'inference.test',
        report: fixture.attestationRecord.report,
        keyset: fixture.attestationRecord.keyset,
        workloadKeysetDigest: fixture.workloadKeysetDigest,
        composeHash: fixture.composeHash,
        tlsSpkiPins: ['11'.repeat(32)],
        verifiedAt: Date.now(),
        expiresAt: Date.now() + 60_000,
        transcript: {
          lines: [],
          verdict: { verified: true, line: 'VERIFIED' },
          verification: { ok: true, checks: [] },
          channel: fixture.attestationRecord.channel,
        },
      },
      fetch: async () => new Response(fixture.responseBody, {
        status: 200,
        headers: { 'x-receipt-id': 'receipt-1', 'content-type': 'text/event-stream' },
      }),
      receipts: () => [],
      verifyReceipt: async () => { throw new Error('unused'); },
      refresh: async () => {},
      close: async () => {},
    }),
  });
  t.after(() => router.close());

  router.configure({
    primary: { baseUrl: 'https://inference.test/v1', apiKey: 'sk-live' },
    pinningEnabled: true,
    failOpenOnUnpinned: false,
  });
  router.setConversationSessionId('conv-live');
  router.setActive(true, 'test/model');

  const res = await router.fetchForModel('test/model')('https://inference.test/v1/chat/completions', {
    method: 'POST',
    headers: { Authorization: 'Bearer sk-live', 'Content-Type': 'application/json' },
    body: fixture.requestBody,
  });
  assert.equal(await res.text(), fixture.responseBody);

  const bundle = await router.exportEvidence({ messages });
  assert.equal(bundle.exchanges.length, 1);
  assert.equal(bundle.exchanges[0].receiptId, 'receipt-1');
  assert.equal(bundle.exchanges[0].responseBodyHash, fixture.responseBodyHash);
  assert.equal(bundle.exchanges[0].requestBodyHash, fixture.requestBodyHash);
  assert.equal(bundle.exchanges[0].delivery, 'complete');
  assert.ok(bundle.attestations[fixture.workloadKeysetDigest]?.collateral);
  assert.ok(bundle.sessions[fixture.sessionId]?.collateral);

  // Top-level programmatic SDK entrypoint: exportChatEvidence({ storeDir, outputPath })
  const outFile = join(dir, 'exported-proof.json');
  const exported = await exportChatEvidence({
    storeDir: dir,
    conversationSessionId: 'conv-live',
    messages,
    outputPath: outFile,
  });
  assert.equal(exported.exchanges.length, 1);
  const fromDisk = parseChatEvidenceBundle(JSON.parse(readFileSync(outFile, 'utf8')));
  assert.ok(fromDisk);
  assert.equal(fromDisk.exchanges[0].receiptId, 'receipt-1');
  assert.doesNotMatch(readFileSync(outFile, 'utf8'), /Sensitive prompt/);
});

test('materializeExchanges and Pi session entry helpers round-trip', async () => {
  const { exchanges } = await materializeExchanges(
    [{ receiptId: 'missing', baseUrl: 'https://inference.test/v1', capturedAt: Date.now() }],
    'sk-test',
    {
      fetchReceipt: async () => null,
      fetchSession: async () => null,
    },
  );
  assert.equal(exchanges.length, 1);
  assert.equal(exchanges[0].receipt, undefined);
  assert.ok(exchanges[0].receiptError);

  const entries = [
    { type: 'message', message: { role: 'user', content: [{ type: 'text', text: 'hello' }] } },
    { type: 'message', message: { role: 'assistant', content: 'world' } },
    { type: 'custom', customType: 'aci-evidence', data: { receiptId: 'r1', baseUrl: 'https://inference.test/v1', capturedAt: 100 } },
    { type: 'custom', customType: 'other', data: { receiptId: 'nope', baseUrl: 'https://inference.test/v1', capturedAt: 100 } },
  ];
  assert.deepEqual(turnsFromSessionEntries(entries), [
    { role: 'user', content: 'hello' },
    { role: 'assistant', content: 'world' },
  ]);
  assert.deepEqual(recordsFromSessionEntries(entries), [
    { receiptId: 'r1', baseUrl: 'https://inference.test/v1', capturedAt: 100 },
  ]);
  assert.equal(
    mergeEvidenceRecords(recordsFromSessionEntries(entries), [
      { receiptId: 'r1', baseUrl: 'https://inference.test/v1', capturedAt: 100, responseBodyHash: 'sha256:abc' },
      { receiptId: 'r2', baseUrl: 'https://inference.test/v1', capturedAt: 200 },
    ]).length,
    2,
  );
});
