import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AciConnectionError } from '@phala/aci-verifier/runtime';
import { isPreSendAbort, PhalaInferenceRouter, PhalaRequestBlocked } from '../core/src/inference-router.ts';

const primary = { baseUrl: 'https://primary.test/team/v1', apiKey: 'primary-key' };
const backup = {
  baseUrl: 'https://backup.test/independent/v1',
  apiKey: 'backup-key',
  models: new Set(['eligible']),
};
const chat = `${primary.baseUrl}/chat/completions`;
const originalFetch = globalThis.fetch;
const digest = `sha256:${'a'.repeat(64)}`;

function deferred() {
  let resolve, reject;
  const promise = new Promise((ok, fail) => { resolve = ok; reject = fail; });
  return { promise, resolve, reject };
}

function connection(endpoint = primary, options = {}) {
  return {
    identity: {
      origin: new URL(endpoint.baseUrl).origin,
      workloadKeysetDigest: digest,
      composeHash: `sha256:${'c'.repeat(64)}`,
      keyset: {
        subject: null,
        not_after: Math.floor(Date.now() / 1000) + 86_400,
        receipt_signing_keys: [],
        e2ee_public_keys: [],
      },
      verifiedAt: Date.now(),
      expiresAt: Date.now() + 300_000,
      ...options.identity,
    },
    fetch: options.fetch ?? (async () => new Response(new URL(endpoint.baseUrl).hostname)),
    close: options.close ?? (async () => {}),
  };
}

function setup(t, deps, patch = {}) {
  const router = new PhalaInferenceRouter({
    fetch: async () => new Response('ambient'),
    ...deps,
  });
  router.configure({ primary, pinningEnabled: true, failOpenOnUnpinned: false, ...patch });
  t.after(() => router.close());
  return router;
}

function post(fetch, url = chat, headers = {}) {
  return fetch(url, { method: 'POST', headers, body: '{"model":"eligible"}' });
}

test('gates only exact scoped inference POSTs without touching global fetch', async (t) => {
  const started = deferred();
  const bootstrap = deferred();
  const seen = [];
  const router = setup(t, {
    fetch: async () => { throw new Error('unexpected plain fetch'); },
    connect: async (options) => {
      started.resolve(options.baseURL);
      return bootstrap.promise;
    },
  });
  const scopedFetch = router.fetchForModel('eligible');
  assert.equal(globalThis.fetch, originalFetch);
  for (const url of [
    'https://other.test/team/v1/chat/completions',
    'https://primary.test:8443/team/v1/chat/completions',
    'https://primary.test/v1/chat/completions',
    `${chat}/other`,
    `${primary.baseUrl}/aci/attestation`,
  ]) {
    await assert.rejects(post(scopedFetch, url), PhalaRequestBlocked);
  }
  await assert.rejects(scopedFetch(chat), PhalaRequestBlocked);
  const pending = post(scopedFetch, `${chat}?request=test`, { Authorization: 'Bearer primary-key' });
  assert.equal(await started.promise, primary.baseUrl);
  assert.deepEqual(seen, []);
  bootstrap.resolve(connection(primary, { fetch: async (input, init) => {
    const request = new Request(input, init);
    seen.push([
      request.url, request.method, request.headers.get('authorization'),
      await request.text(), request.redirect,
    ]);
    return new Response('pinned');
  } }));
  assert.equal(await (await pending).text(), 'pinned');
  const systemOne = `${primary.baseUrl}/systemone`;
  assert.equal(await (await scopedFetch(new Request(systemOne, { method: 'POST', body: '{}' }))).text(), 'pinned');
  assert.deepEqual(seen, [
    [`${chat}?request=test`, 'POST', 'Bearer primary-key', '{"model":"eligible"}', 'error'],
    [systemOne, 'POST', null, '{}', 'error'],
  ]);
});

test('rebases only eligible inference before send and audits the actual backup origin', async (t) => {
  const primaryAttempt = deferred();
  const calls = [];
  const router = setup(t, { admissionTimeoutMs: 20, connect: async ({ baseURL }) => {
    if (baseURL === primary.baseUrl) return primaryAttempt.promise;
    return connection(backup, { fetch: async (input, init) => {
      const request = new Request(input, init);
      calls.push([request.url, [...request.headers], await request.text(), request.redirect, request.credentials]);
      return new Response('backup', { headers: { 'x-receipt-id': 'from-backup' } });
    } });
  } }, { backup });
  router.setActive(true);
  const headers = {
    authorization: 'Bearer primary-key', cookie: 'session=private', 'x-client-key': 'secret',
    'content-type': 'application/json', accept: 'application/json', 'typesafe-danger-zone-images': 'true',
  };
  const url = `${primary.baseUrl}/systemone?secret=private`;
  const classifierBody = '{"state":{"text":"fixture"},"questions":{}}';
  const classifier = { method: 'POST', headers, body: classifierBody };
  await assert.rejects(router.fetchForModel('ineligible')(url, classifier), PhalaRequestBlocked);
  assert.equal(await (await router.fetchForModel('eligible')(url, classifier)).text(), 'backup');
  assert.deepEqual(calls, [[`${backup.baseUrl}/systemone`, [
    ['accept', 'application/json'], ['authorization', 'Bearer backup-key'], ['content-type', 'application/json'],
    ['typesafe-danger-zone-images', 'true'],
  ], classifierBody, 'error', 'omit']]);
  assert.deepEqual(router.lastReceipt, { id: 'from-backup', endpoint: { baseUrl: backup.baseUrl, apiKey: backup.apiKey } });
  assert.equal(router.recordedExchanges[0]?.receiptId, 'from-backup');
  assert.equal(router.recordedExchanges[0]?.baseUrl, backup.baseUrl);
  assert.equal(router.recordedExchanges[0]?.origin, 'https://backup.test');
  assert.equal(router.recordedExchanges[0]?.composeHash, `sha256:${'c'.repeat(64)}`);
  assert.match(router.recordedExchanges[0]?.requestBodyHash ?? '', /^sha256:[0-9a-f]{64}$/);
  await new Promise((r) => setImmediate(r));
  assert.equal(router.recordedExchanges[0]?.delivery, 'complete');
  assert.match(router.recordedExchanges[0]?.responseBodyHash ?? '', /^sha256:[0-9a-f]{64}$/);
  assert.equal(router.state.status, 'blocked');
  assert.equal(router.verifiedBackupConnection?.identity.origin, 'https://backup.test');

  const chatFetch = router.fetchForModel('eligible');
  let pulls = 0;
  for (const body of [
    '{"model":"different"}',
    new ReadableStream({ pull() { pulls++; } }, { highWaterMark: 0 }),
  ]) {
    await assert.rejects(chatFetch(chat, { method: 'POST', body, duplex: 'half' }), PhalaRequestBlocked);
  }
  assert.equal(pulls, 0);
  assert.equal(calls.length, 1);
  const chatBody = JSON.stringify({ model: 'eligible', messages: [{ content: 'fixture ü' }] });
  assert.equal(await (await chatFetch(chat, { method: 'POST', body: chatBody })).text(), 'backup');
  assert.equal(calls[1][0], `${backup.baseUrl}/chat/completions`);
  assert.equal(calls[1][2], chatBody);

  router.configure({ primary, pinningEnabled: true, failOpenOnUnpinned: false });
  assert.equal(router.lastReceipt, undefined);
  primaryAttempt.resolve(connection());
});

test('an unestablished response digest is rejected without replay; the next request may use verified backup', async (t) => {
  const backupReady = deferred();
  const calls = [];
  let attempts = 0;
  const router = setup(t, { connect: async ({ baseURL }) => {
    if (baseURL === backup.baseUrl) {
      backupReady.resolve();
      return connection(backup, { fetch: async () => {
        calls.push('backup');
        return new Response('verified backup');
      } });
    }
    if (++attempts > 1) return new Promise(() => {});
    return connection(primary, { fetch: async () => {
      calls.push('primary');
      return new Response('must not be read', { headers: { 'x-aci-keyset-digest': `sha256:${'b'.repeat(64)}` } });
    } });
  } }, { backup, failOpenOnUnpinned: true });
  // Healthy primary is preferred, but selection concurrently warms eligible backup.
  router.setActive(true, 'eligible');
  await backupReady.promise;
  await assert.rejects(post(router.fetchForModel('eligible')), /unverified workload identity/);
  assert.deepEqual(calls, ['primary']);
  assert.equal(router.verifiedConnection, undefined);
  assert.equal(await (await post(router.fetchForModel('eligible'))).text(), 'verified backup');
  assert.deepEqual(calls, ['primary', 'backup']);
});

test('caller cancellation and a superseded configuration cannot send or resurrect a pending request', async (t) => {
  const pending = deferred();
  const started = deferred();
  const closed = deferred();
  const newer = { baseUrl: 'https://new-primary.test/v1', apiKey: 'new-key' };
  const router = setup(t, { admissionTimeoutMs: 100, connect: async ({ baseURL }) => {
    if (baseURL === newer.baseUrl) return connection(newer);
    started.resolve();
    return pending.promise;
  } });
  router.setActive(true);
  const oldFetch = router.fetchForModel('eligible');
  const controller = new AbortController();
  const beforeAbort = oldFetch(chat, { method: 'POST', signal: controller.signal });
  const beforeConfig = post(oldFetch);
  await started.promise;
  controller.abort(new Error('private caller reason'));
  await assert.rejects(beforeAbort, (error) => {
    assert.equal(error.name, 'AbortError');
    assert.equal(error.message, 'Phala inference request was cancelled.');
    assert.equal(isPreSendAbort(error), true);
    return true;
  });
  router.configure({ primary: newer, pinningEnabled: true, failOpenOnUnpinned: false });
  await assert.rejects(beforeConfig, PhalaRequestBlocked);
  await assert.rejects(post(oldFetch), PhalaRequestBlocked);
  pending.resolve(connection(primary, { close: async () => closed.resolve() }));
  await closed.promise;
  assert.equal(await (await post(router.fetchForModel('eligible'), `${newer.baseUrl}/chat/completions`)).text(), 'new-primary.test');
});

test('cancellation after transport starts is prompt and does not submit to backup', async (t) => {
  const transport = deferred();
  const started = deferred();
  const cancelledBody = deferred();
  let backupSends = 0;
  const router = setup(t, { connect: async ({ baseURL }) => {
    if (baseURL === backup.baseUrl) return connection(backup, { fetch: async () => {
      backupSends++;
      return new Response('must not send');
    } });
    return connection(primary, { fetch: async (request) => {
      started.resolve(request.signal);
      return transport.promise;
    } });
  } }, { backup });
  const controller = new AbortController();
  const pending = router.fetchForModel('eligible')(chat, { method: 'POST', signal: controller.signal });
  const forwarded = await started.promise;
  controller.abort(new Error('untrusted cancellation details'));
  await assert.rejects(pending, (error) => {
    assert.equal(error.name, 'AbortError');
    assert.equal(error.message, 'Phala inference request was cancelled.');
    assert.equal(isPreSendAbort(error), false);
    return true;
  });
  assert.equal(forwarded.reason.message, 'Phala inference request was cancelled.');
  transport.resolve(new Response(new ReadableStream({ cancel() { cancelledBody.resolve(); } })));
  await cancelledBody.promise;
  assert.equal(backupSends, 0);
});

test('invalid proof and certificate failures do not downgrade even with opt-in', async (t) => {
  for (const error of [
    new AciConnectionError('attestation_verification', 'raw-proof-secret'),
    new AciConnectionError('attestation_fetch', 'raw-json-secret', { cause: new SyntaxError() }),
    new AciConnectionError('attestation_fetch', 'raw-cert-secret', { cause: Object.assign(new Error(), { code: 'CERT_HAS_EXPIRED' }) }),
  ]) {
    let plaintext = 0;
    const router = setup(t, {
      fetch: async () => { plaintext++; return new Response('forbidden'); },
      connect: async () => { throw error; },
    }, { failOpenOnUnpinned: true });
    await assert.rejects(post(router.fetchForModel('eligible')), PhalaRequestBlocked);
    assert.equal(router.state.status, 'blocked');
    assert.equal(plaintext, 0);
    assert.doesNotMatch(router.lastError, /secret/);
  }
});

test('explicit fail-open is limited to identified transient bootstrap, respecting Retry-After', async (t) => {
  let now = Date.now();
  let boot = 0;
  let plain = 0;
  const router = setup(t, {
    now: () => now,
    connect: async ({ bootstrapFetch, baseURL }) => {
      await bootstrapFetch(`${baseURL}/aci/attestation`);
      return connection();
    },
    fetch: async (input, init) => {
      const request = new Request(input, init);
      if (request.method === 'GET') {
        boot++;
        assert.equal(request.headers.get('authorization'), 'Bearer primary-key');
        assert.equal(request.redirect, 'error');
        return boot === 1 ? new Response(null, { status: 429, headers: { 'retry-after': '120' } }) : new Response('{}');
      }
      plain++;
      return new Response('explicitly unpinned');
    },
  }, { failOpenOnUnpinned: true });
  router.setActive(true);
  assert.equal(await (await post(router.fetchForModel('eligible'))).text(), 'explicitly unpinned');
  assert.equal(router.state.status, 'unpinned');
  now += 90_000;
  assert.equal(await (await post(router.fetchForModel('eligible'))).text(), 'explicitly unpinned');
  assert.equal(boot, 1);
  now += 30_001;
  assert.equal(await (await post(router.fetchForModel('eligible'))).text(), 'primary.test');
  assert.equal(router.state.status, 'pinned');
  assert.equal(plain, 2);
});

test('an ambiguous proof fetch error retries without allowing a downgrade or expired proof', async (t) => {
  let now = Date.now();
  let attempts = 0;
  const expiresAt = now + 120_000;
  const router = setup(t, {
    now: () => now,
    random: () => 0,
    connect: async () => {
      if (++attempts > 1) throw new AciConnectionError('attestation_fetch', 'unstructured fixture error');
      return connection(primary, { identity: { expiresAt } });
    },
  }, { failOpenOnUnpinned: true });
  router.setActive(true);
  assert.equal(await (await post(router.fetchForModel('eligible'))).text(), 'primary.test');
  now += 90_000;
  assert.equal(await (await post(router.fetchForModel('eligible'))).text(), 'primary.test');
  assert.equal(router.state.status, 'pinned');
  now = expiresAt + 1;
  await assert.rejects(post(router.fetchForModel('eligible')), PhalaRequestBlocked);
  assert.equal(attempts, 3);
  assert.equal(router.state.status, 'blocked');
});

test('known untrusted renewal invalidates a fresh old connection and cannot be opted around', async (t) => {
  let now = Date.now();
  let attempts = 0;
  const expiresAt = now + 120_000;
  const router = setup(t, {
    now: () => now,
    connect: async () => {
      if (++attempts > 1) throw new AciConnectionError('invalid_tls_pin', 'raw-secret');
      return connection(primary, { identity: { expiresAt } });
    },
  }, { failOpenOnUnpinned: true });
  router.setActive(true);
  assert.equal(await (await post(router.fetchForModel('eligible'))).text(), 'primary.test');
  now += 90_000;
  await post(router.fetchForModel('eligible')).catch(() => {});
  await new Promise(setImmediate);
  assert.equal(router.verifiedConnection, undefined);
  await assert.rejects(post(router.fetchForModel('eligible')), PhalaRequestBlocked);
  router.configure({ primary: { ...primary, apiKey: 'another-credential' }, pinningEnabled: false, failOpenOnUnpinned: true });
  await assert.rejects(post(router.fetchForModel('eligible')), PhalaRequestBlocked);
});

test('transient channel_binding errors do not permanently mark an origin untrusted', async (t) => {
  const transientCauses = [
    Object.assign(new Error('reset'), { code: 'ECONNRESET' }),
    Object.assign(new Error('pipe'), { code: 'EPIPE' }),
    Object.assign(new Error('aborted'), { code: 'ECONNABORTED' }),
    Object.assign(new Error('dns'), { code: 'ENOTFOUND' }),
    new TypeError('fetch failed', { cause: Object.assign(new Error('headers timeout'), { code: 'UND_ERR_HEADERS_TIMEOUT' }) }),
    new TypeError('fetch failed', { cause: Object.assign(new Error('undici aborted'), { code: 'UND_ERR_ABORTED' }) }),
    new DOMException('timed out', 'TimeoutError'),
    new DOMException('aborted internally', 'AbortError'),
  ];
  for (const cause of transientCauses) {
    let connectCount = 0;
    let sendCount = 0;
    const router = setup(t, {
      connect: async () => {
        const attempt = ++connectCount;
        return connection(primary, {
          fetch: async () => {
            sendCount++;
            if (attempt === 1) {
              throw new AciConnectionError('channel_binding', 'ACI pinned request failed', { cause });
            }
            return new Response('recovered');
          },
        });
      },
    });
    router.setActive(true);
    await assert.rejects(post(router.fetchForModel('eligible')), /transport failed/);
    assert.equal(await (await post(router.fetchForModel('eligible'))).text(), 'recovered', cause.code || cause.name);
    assert.equal(sendCount, 2, cause.code || cause.name);
    assert.equal(router.state.status, 'pinned', cause.code || cause.name);
    assert.equal(router.lastError, undefined, cause.code || cause.name);
  }
});

test('real TLS pin mismatch inside channel_binding still permanently marks origin untrusted', async (t) => {
  let connectCount = 0;
  const router = setup(t, {
    connect: async () => {
      connectCount++;
      return connection(primary, {
        fetch: async () => {
          throw new AciConnectionError('channel_binding', 'ACI pinned request failed', {
            cause: new Error('TLS SPKI pin mismatch for primary.test'),
          });
        },
      });
    },
  });
  await assert.rejects(post(router.fetchForModel('eligible')), /transport failed/);
  assert.equal(router.state.status, 'blocked');
  await assert.rejects(post(router.fetchForModel('eligible')), PhalaRequestBlocked);
  assert.equal(router.state.status, 'blocked');
  assert.ok(connectCount >= 1);
});

test('invalid configuration is safe on startup and unsafe backup is ignored', async (t) => {
  const router = setup(t, { connect: async () => connection() }, {
    primary: { baseUrl: 'http://primary.test/v1', apiKey: 'private' },
  });
  router.setActive(true, 'eligible');
  await assert.rejects(post(router.fetchForModel('eligible')), PhalaRequestBlocked);
  assert.equal(router.state.status, 'blocked');
  assert.doesNotMatch(router.lastError, /private|primary\.test/);
  router.configure({ primary, backup: { ...backup, baseUrl: 'http://backup.test' }, pinningEnabled: true, failOpenOnUnpinned: false });
  assert.equal(await (await post(router.fetchForModel('eligible'))).text(), 'primary.test');
  assert.equal(router.verifiedBackupConnection, undefined);
});
