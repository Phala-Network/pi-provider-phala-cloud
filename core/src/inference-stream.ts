import { clampThinkingLevel, lazyStream } from "@earendil-works/pi-ai";
import { isContextOverflow, isRetryableAssistantError, openAICompletionsApi } from "@earendil-works/pi-ai/compat";
import type { Api, AssistantMessage, Model, SimpleStreamOptions, TranscriptContext } from "@earendil-works/pi-ai";
import { PhalaRequestBlocked } from "./inference-router.ts";

interface InferenceStreamPolicy {
  notifyError?: (message: string) => void;
  configuredMaxTokens?: number;
}

function failureReason(status: number | undefined, overflow: boolean): string {
  if (overflow) return "context overflow";
  if (status === undefined) return "transport failure";
  if (status < 300) return "incomplete stream";
  if (status === 429) return "request throttled";
  if (status >= 500) return "gateway failure";
  return "request failed";
}

// Even a bare status (429, 503, ...) can trigger a retry. Check the final
// text with the host's classifiers rather than maintaining another regex list.
function noReplayMessage(original: AssistantMessage, source: string, reason: string): string {
  const suffix = "It may already have been sent; it was not automatically resubmitted.";
  for (const label of [source, "Phala"]) {
    const candidate = { ...original, errorMessage: `${label}: ${reason}. ${suffix}` };
    if (!isRetryableAssistantError(candidate) && !isContextOverflow(candidate)) return candidate.errorMessage;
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
export function streamWithAciTransport(
  model: Model<Api>,
  context: TranscriptContext,
  options: SimpleStreamOptions | undefined,
  transport: typeof fetch,
  policy: InferenceStreamPolicy = {},
) {
  return lazyStream(model, async () => events());

  async function* events() {
    let denied: PhalaRequestBlocked | undefined;
    let calledTransport = false;
    let status: number | undefined;
    let requestId: string | undefined;
    const stream = openAICompletionsApi().streamSimple(model, context, {
      ...options,
      maxRetries: 0,
      onPayload(payload, requestModel) {
        // A window-sized catalog limit isn't a requested output budget. Pi
        // seeds one from estimated input; a stricter tokenizer can reject the
        // sum. Remove only that default, before the caller's final edits.
        if (model.maxTokens === model.contextWindow && policy.configuredMaxTokens === undefined &&
            options?.maxTokens === undefined && payload && typeof payload === "object") {
          const level = clampThinkingLevel(model, options?.reasoning ?? "off");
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
          const id = response.headers.get("x-request-id");
          if (id && /^[\w.:-]{1,128}$/.test(id) && errorPreview(id, options?.apiKey) === id) {
            requestId = id;
          }
          return response;
        } catch (error) {
          if (error instanceof PhalaRequestBlocked) denied = error;
          throw error;
        }
      },
    });
    for await (const event of stream) {
      if (event.type === "error" && event.error.stopReason === "error") {
        // This result feeds both Pi's transient retry and its separate
        // compact-and-retry path. Neither may replay a possibly sent prompt.
        if (denied) {
          yield { ...event, error: { ...event.error, errorMessage: denied.message } };
          continue;
        }
        const overflow = isContextOverflow(event.error);
        if (calledTransport && (isRetryableAssistantError(event.error) || overflow)) {
          const source = status === undefined ? "Phala" : `Phala HTTP ${status}`;
          const reason = failureReason(status, overflow);
          const error = {
            ...event.error,
            errorMessage: noReplayMessage(event.error, source, reason),
            diagnostics: [...(event.error.diagnostics ?? []), {
              type: "phala.inference", timestamp: Date.now(),
              details: { reason, ...(status !== undefined && { status }), ...(requestId && { requestId }) },
            }],
          };
          try {
            const ref = requestId ? ` (${requestId})` : "";
            const detail = errorPreview(event.error.errorMessage ?? reason, options?.apiKey);
            const preview = status !== undefined && detail.startsWith(String(status)) ? detail.replace(/^\d{3}:? /, "") : detail;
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
