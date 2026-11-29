const INTEREST_MS = 10 * 60_000;
const RETRY_BASE_MS = 30_000;
const CANCEL_COOLDOWN_MS = 5_000;
const RETRY_MAX_MS = 30 * 60_000;
const MAX_ATTEMPTS = 4;

type Timer = ReturnType<typeof setTimeout>;

export interface RefreshTaskOptions {
  now?: () => number;
  random?: () => number;
  setTimer?: (fn: () => void, ms: number) => Timer;
  clearTimer?: (timer: Timer) => void;
}

export class RefreshFailure extends Error {
  readonly retryable: boolean;
  readonly retryAfterMs: number;

  constructor(message: string, retryable: boolean, retryAfterMs = 0) {
    super(message);
    this.name = "RefreshFailure";
    this.retryable = retryable;
    this.retryAfterMs = retryAfterMs;
  }
}

export function retryAfterMs(value: string | null, now = Date.now()): number {
  if (!value) return 0;
  const header = value.trim();
  const delay = /^\d+$/.test(header) ? Number(header) * 1000 : Date.parse(header) - now;
  return Number.isNaN(delay) ? 0 : Math.max(0, delay);
}

/** One demand-driven background job. It never waits out cooldown on behalf
 * of a caller, and deactivation does not erase the upstream's cooldown. */
export class RefreshTask<T> {
  private readonly work: (signal: AbortSignal) => Promise<T>;
  private readonly now: () => number;
  private readonly random: () => number;
  private readonly setTimer: NonNullable<RefreshTaskOptions["setTimer"]>;
  private readonly clearTimer: NonNullable<RefreshTaskOptions["clearTimer"]>;
  private interestUntil = -Infinity;
  private attempts = 0;
  private failures = 0;
  private flight?: Promise<T | undefined>;
  private abort?: AbortController;
  private workStarted = false;
  private wake?: { at: number; timer: Timer };

  lastError: unknown;
  nextAllowedAt = -Infinity;

  constructor(work: (signal: AbortSignal) => Promise<T>, options: RefreshTaskOptions = {}) {
    this.work = work;
    this.now = options.now ?? Date.now;
    this.random = options.random ?? Math.random;
    this.setTimer = options.setTimer ?? ((fn, ms) => setTimeout(fn, ms));
    this.clearTimer = options.clearTimer ?? ((timer) => clearTimeout(timer));
  }

  get inflight(): Promise<T | undefined> | undefined {
    return this.flight;
  }

  request(): Promise<T | undefined> {
    this.interestUntil = this.now() + INTEREST_MS;
    if (this.flight && this.abort?.signal.aborted) {
      return this.flight.then(() => this.start(true));
    }
    return this.start(true);
  }

  stop(): void {
    this.interestUntil = -Infinity;
    this.cancelWake();
    if (this.abort && !this.abort.signal.aborted && this.workStarted) {
      // Rapid switching cannot repeatedly cancel and restart network work
      // before any attempt has time to record a backoff-worthy failure.
      this.nextAllowedAt = Math.max(this.nextAllowedAt, this.now() + CANCEL_COOLDOWN_MS);
    }
    this.abort?.abort();
  }

  scheduleAt(at: number): void {
    const due = Math.max(at, this.nextAllowedAt);
    if (due >= this.interestUntil || (this.wake && this.wake.at <= due)) return;
    this.cancelWake();
    const timer = this.setTimer(() => {
      this.wake = undefined;
      void this.start(false);
    }, Math.max(0, due - this.now()));
    timer.unref?.();
    this.wake = { at: due, timer };
  }

  private cancelWake(): void {
    if (this.wake) this.clearTimer(this.wake.timer);
    this.wake = undefined;
  }

  private start(explicitDemand: boolean): Promise<T | undefined> {
    if (this.flight) return this.flight;
    const now = this.now();
    if (now >= this.interestUntil) return Promise.resolve(undefined);
    if (now < this.nextAllowedAt) {
      if (this.attempts < MAX_ATTEMPTS) this.scheduleAt(this.nextAllowedAt);
      return Promise.resolve(undefined);
    }
    if (this.attempts >= MAX_ATTEMPTS) {
      if (!explicitDemand) return Promise.resolve(undefined);
      this.attempts = 0;
    }
    this.cancelWake();
    const controller = new AbortController();
    this.abort = controller;
    this.flight = Promise.resolve().then(async () => {
      try {
        if (controller.signal.aborted) return undefined;
        this.workStarted = true;
        const result = await this.work(controller.signal);
        if (controller.signal.aborted) return undefined;
        this.attempts = 0;
        this.failures = 0;
        this.nextAllowedAt = -Infinity;
        this.lastError = undefined;
        return result;
      } catch (error) {
        if (controller.signal.aborted) return undefined;
        this.lastError = error;
        this.attempts++;
        const transient = error instanceof RefreshFailure && error.retryable;
        if (!transient) {
          this.nextAllowedAt = Infinity;
          return undefined;
        }
        const base = Math.min(RETRY_MAX_MS, RETRY_BASE_MS * 2 ** this.failures++);
        const jitter = Math.round(base * (0.75 + this.random() * 0.25));
        this.nextAllowedAt = this.now() + Math.max(jitter, error.retryAfterMs);
        if (this.attempts < MAX_ATTEMPTS) this.scheduleAt(this.nextAllowedAt);
        return undefined;
      } finally {
        this.workStarted = false;
        this.abort = undefined;
        this.flight = undefined;
      }
    });
    return this.flight;
  }
}
