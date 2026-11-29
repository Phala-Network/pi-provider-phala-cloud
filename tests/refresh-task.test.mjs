import assert from 'node:assert/strict';
import test from 'node:test';
import { RefreshFailure, RefreshTask } from '../core/src/refresh-task.ts';

function clock() {
  let now = 1000;
  const timers = new Map();
  return {
    options: {
      now: () => now,
      random: () => 0.5,
      setTimer(fn, delay) {
        const id = Symbol();
        timers.set(id, { fn, at: now + delay });
        return id;
      },
      clearTimer: (id) => timers.delete(id),
    },
    get now() { return now; },
    get pending() { return timers.size; },
    async moveTo(at) {
      now = at;
      for (const [id, timer] of timers) {
        if (timer.at <= at) {
          timers.delete(id);
          timer.fn();
        }
      }
      await new Promise(setImmediate);
    },
  };
}

test('coalesces demand and honors Retry-After without bypass from repeated demand', async () => {
  const time = clock();
  let count = 0;
  let fail;
  const task = new RefreshTask(async () => {
    if (++count === 1) await new Promise((_, reject) => { fail = reject; });
    return 'ready';
  }, time.options);
  const first = task.request();
  for (let i = 0; i < 20; i++) assert.equal(task.request(), first);
  await Promise.resolve();
  fail(new RefreshFailure('busy', true, 60_000));
  assert.equal(await first, undefined);
  const next = task.nextAllowedAt;
  assert.equal(next, time.now + 60_000);
  await time.moveTo(next - 1);
  assert.equal(await task.request(), undefined);
  assert.equal(count, 1);
  await time.moveTo(next);
  assert.equal(count, 2);
  assert.equal(task.lastError, undefined);
});

test('stops automatic retries after four attempts and keeps cooldown on deactivation', async () => {
  const time = clock();
  let count = 0;
  const task = new RefreshTask(async () => {
    count++;
    throw new RefreshFailure('timeout', true);
  }, time.options);
  await task.request();
  const cooling = task.nextAllowedAt;
  task.stop();
  assert.equal(time.pending, 0);
  await task.request();
  assert.equal(task.nextAllowedAt, cooling);
  for (let i = 0; i < 3; i++) await time.moveTo(task.nextAllowedAt);
  assert.equal(count, 4);
  assert.equal(time.pending, 0);
});

test('rapid switching does not restart a cancelled request immediately', async () => {
  const time = clock();
  let count = 0;
  const task = new RefreshTask(async (signal) => {
    if (++count === 1) await new Promise((resolve) => signal.addEventListener('abort', resolve, { once: true }));
  }, time.options);
  const first = task.request();
  await Promise.resolve();
  task.stop();
  await task.request();
  await first;
  assert.equal(count, 1);
  assert.ok(task.nextAllowedAt > time.now);
  await time.moveTo(task.nextAllowedAt);
  assert.equal(count, 2);
});
