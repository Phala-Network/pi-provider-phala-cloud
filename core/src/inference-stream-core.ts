// Host-independent ACI stream policy shared by the Pi CLI wrapper and the Pi Roam
// worker provider. No runtime host-package imports: the caller supplies pi-ai's
// lazyStream/clampThinkingLevel/classifiers and the OpenAI completions codec (the
// host's own instance in Roam), so no second pi-ai or /compat module is bundled
// into a worker facet.

import type {
  Api,
  AssistantMessage,
  AssistantMessageEvent,
  AssistantMessageEventStream,
  Model,
  ModelThinkingLevel,
  ProviderStreams,
  SimpleStreamOptions,
  TranscriptContext,
} from "@earendil-works/pi-ai";
import { parseInstant } from "./billing.ts";
import { isPreSendAbort, PhalaRequestBlocked } from "./inference-router.ts";

export interface InferenceStreamPolicy {
  notifyError?: (message: string) => void;
  configuredMaxTokens?: number;
  /** How to keep working once the plan's allowance is used up. */
  planQuotaHint?: string;
}

export interface InferenceStreamDeps {
  lazyStream(
    model: Model<Api>,
    setup: () => Promise<AsyncIterable<AssistantMessageEvent>>,
    observer?: undefined,
    signal?: AbortSignal,
  ): AssistantMessageEventStream;
  clampThinkingLevel(model: Model<Api>, level: ModelThinkingLevel): ModelThinkingLevel;
  isContextOverflow(message: AssistantMessage): boolean;
  isRetryableAssistantError(message: AssistantMessage): boolean;
  openAICompletions(): Pick<ProviderStreams, "stream" | "streamSimple">;
}

const MAX_RESET_AHEAD_MS = 366 * 86_400_000;

/** The one place that decides whether a refusal means the plan's allowance is
 * used up. Status, `code` and the reset headers are the same for the plan's
 * per-minute limits, so only the gateway's own message tells them apart. The
 * whole message must match: an upstream error may quote anything. */
function planQuotaExhausted(
  status: number | undefined,
  errorMessage: string | undefined,
  resetHeader: string | null,
): { resetsAt?: number } | undefined {
  if (status !== 429 || !errorMessage) return undefined;
  // The codec reports "429: <error JSON>".
  let message: unknown = errorMessage.replace(/^429:? /, "");
  try {
    message = (JSON.parse(message as string) as { message?: unknown } | null)?.message;
  } catch {
    // Plain text.
  }
  const match = typeof message === "string"
    ? /^Subscription usage limit reached\.(?: Resets at (\S+)\.)?$/.exec(message.trim())
    : null;
  if (!match) return undefined;
  const resetsAt = parseInstant(match[1]) ??
    (/^\d{1,12}$/.test(resetHeader ?? "") ? Number(resetHeader) * 1000 : undefined);
  const ahead = (resetsAt ?? 0) - Date.now();
  return { resetsAt: ahead > 0 && ahead < MAX_RESET_AHEAD_MS ? resetsAt : undefined };
}

const TIMEOUT_MESSAGE_PATTERN = /\b(?:timed?\s*out|timeout|ETIMEDOUT|UND_ERR_(?:CONNECT|HEADERS|BODY)_TIMEOUT)\b/i;
const CANCELLED_CAUSE_SUFFIX = /(?::?\s*Phala inference request was cancelled\.(?:\s*\(20\))?)+\s*$/i;

function failureReason(status: number | undefined, overflow: boolean, timedOut = false): string {
  if (overflow) return "context overflow";
  if (status === undefined) return timedOut ? "request timeout" : "transport failure";
  if (status < 300) return "incomplete stream";
  if (status === 429) return "request throttled";
  if (status >= 500) return "gateway failure";
  return "request failed";
}

function cleanTimeoutPreview(detail: string): string {
  const cleaned = detail.replace(CANCELLED_CAUSE_SUFFIX, "").trim();
  return cleaned || "Request timed out.";
}

// Even a bare status (429, 503, ...) can trigger a retry. Check the final
// text with the host's classifiers rather than maintaining another regex list.
function noReplayMessage(
  deps: InferenceStreamDeps,
  original: AssistantMessage,
  source: string,
  reason: string,
  suffix = "It may already have been sent; it was not automatically resubmitted.",
): string {
  for (const label of [source, "Phala"]) {
    const candidate = { ...original, errorMessage: `${label}: ${reason}. ${suffix}` };
    if (!deps.isRetryableAssistantError(candidate) && !deps.isContextOverflow(candidate)) return candidate.errorMessage;
  }
  return `Phala could not complete this request. ${suffix}`;
}

// Only display the codec's error in the UI. It may contain reflected request
// data, terminal controls or retry keywords; never copy it into session metadata.
function errorPreview(message: string, apiKey?: string): string {
  const redacted = apiKey ? message.replaceAll(apiKey, "[redacted]") : message;
  return redacted.replace(/(?:Bearer\s+|sk-|phak_)[\w.-]+/gi, "[redacted]")
    .replace(/[\p{Cc}\p{Cf}]/gu, " ").slice(0, 2000);
}

/** The built-in encoder/decoder gets a request-scoped transport; the default
 * OpenAI SDK otherwise wraps admission failures in a retryable connection error. */
export function streamAciInference(
  deps: InferenceStreamDeps,
  model: Model<Api>,
  context: TranscriptContext,
  options: SimpleStreamOptions | undefined,
  transport: typeof fetch,
  policy: InferenceStreamPolicy = {},
  mode: "simple" | "full" = "simple",
) {
  return deps.lazyStream(model, async () => events(), undefined, options?.signal);

  async function* events() {
    let denied: PhalaRequestBlocked | undefined;
    let preSendTimeout = false;
    let sdkTimedOut = false;
    let calledTransport = false;
    let status: number | undefined;
    let requestId: string | undefined;
    let resetHeader: string | null = null;
    const codec = deps.openAICompletions();
    const codecOptions: SimpleStreamOptions = {
      ...options,
      maxRetries: 0,
      onPayload(payload, requestModel) {
        // A window-sized catalog limit isn't a requested output budget. Pi
        // seeds one from estimated input; a stricter tokenizer can reject the
        // sum. Remove only that default, before the caller's final edits.
        if (model.maxTokens === model.contextWindow && policy.configuredMaxTokens === undefined &&
            options?.maxTokens === undefined && payload && typeof payload === "object") {
          const level = deps.clampThinkingLevel(model, options?.reasoning ?? "off");
          for (const key of ["max_tokens", "max_completion_tokens"]) {
            if (options?.samplingParams?.[key] === undefined &&
                model.samplingParamsByThinkingLevel?.[level]?.[key] === undefined &&
                model.samplingParams?.[key] === undefined) {
              Reflect.deleteProperty(payload, key);
            }
          }
        }
        return options?.onPayload?.(payload, requestModel);
      },
      async fetch(input, init) {
        calledTransport = true;
        try {
          const response = await transport(input, init);
          status = response.status;
          resetHeader = response.headers.get("x-ratelimit-reset");
          const id = response.headers.get("x-request-id");
          if (id && /^[\w.:-]{1,128}$/.test(id) && errorPreview(id, options?.apiKey) === id) {
            requestId = id;
          }
          return response;
        } catch (error) {
          if (error instanceof PhalaRequestBlocked) {
            denied = error;
          } else if (isPreSendAbort(error) && !options?.signal?.aborted) {
            preSendTimeout = true;
            denied = new PhalaRequestBlocked(
              "Phala request exceeded the wait limit before dispatch. No inference request was sent.",
            );
          } else if (
            init?.signal?.aborted &&
            !options?.signal?.aborted &&
            error instanceof Error &&
            error.name === "AbortError"
          ) {
            sdkTimedOut = true;
          }
          throw error;
        }
      },
    } as SimpleStreamOptions & { maxRetries: number; fetch: typeof fetch };
    const stream = mode === "full"
      ? codec.stream(model, context, codecOptions)
      : codec.streamSimple(model, context, codecOptions);
    for await (const event of stream) {
      if (event.type === "error" && event.error.stopReason === "error") {
        // This result feeds both Pi's transient retry and its separate
        // compact-and-retry path. Neither may replay a possibly sent prompt.
        if (denied) {
          const error = preSendTimeout
            ? {
                ...event.error,
                errorMessage: denied.message,
                diagnostics: [...(event.error.diagnostics ?? []), {
                  type: "phala.inference", timestamp: Date.now(),
                  details: { reason: "request timeout", dispatched: false },
                }],
              }
            : { ...event.error, errorMessage: denied.message };
          yield { ...event, error };
          continue;
        }
        const overflow = deps.isContextOverflow(event.error);
        const quota = planQuotaExhausted(status, event.error.errorMessage, resetHeader);
        if (calledTransport && (quota || deps.isRetryableAssistantError(event.error) || overflow)) {
          const timedOut = status === undefined && !overflow &&
            (sdkTimedOut || TIMEOUT_MESSAGE_PATTERN.test(event.error.errorMessage ?? ""));
          const source = status === undefined ? "Phala" : `Phala HTTP ${status}`;
          const reason = quota ? "plan usage limit reached" : failureReason(status, overflow, timedOut);
          const resetsAt = quota?.resetsAt === undefined ? undefined : new Date(quota.resetsAt).toISOString();
          const messageReason = timedOut ? "gateway did not respond in time" : reason;
          const errorMessage = quota
            ? noReplayMessage(
                deps, event.error, source,
                resetsAt ? `${reason}, resets ${resetsAt.slice(0, 16).replace("T", " ")} UTC` : reason,
                [policy.planQuotaHint, "The request was not automatically resubmitted."].filter(Boolean).join(" "),
              )
            : noReplayMessage(deps, event.error, source, messageReason);
          const error = {
            ...event.error,
            errorMessage,
            diagnostics: [...(event.error.diagnostics ?? []), {
              type: "phala.inference", timestamp: Date.now(),
              details: { reason, ...(status !== undefined && { status }), ...(requestId && { requestId }), ...(resetsAt && { resetsAt }) },
            }],
          };
          try {
            const ref = requestId ? ` (${requestId})` : "";
            const detail = errorPreview(event.error.errorMessage ?? reason, options?.apiKey);
            const rawPreview = status !== undefined && detail.startsWith(String(status)) ? detail.replace(/^\d{3}:? /, "") : detail;
            const preview = timedOut ? cleanTimeoutPreview(rawPreview) : rawPreview;
            policy.notifyError?.(`${source}${ref}: ${preview}`);
          } catch {
            // A closed UI must not change the no-replay outcome.
          }
          yield { ...event, error };
          continue;
        }
      }
      yield event;
    }
  }
}
