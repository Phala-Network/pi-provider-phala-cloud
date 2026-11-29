import { lazyStream } from "@earendil-works/pi-ai";
import { isContextOverflow, isRetryableAssistantError, openAICompletionsApi } from "@earendil-works/pi-ai/compat";
import type { Api, Model, SimpleStreamOptions, TranscriptContext } from "@earendil-works/pi-ai";
import { PhalaRequestBlocked } from "./inference-router.ts";

/** The built-in encoder/decoder gets a request-scoped transport; the default
 * OpenAI SDK otherwise wraps admission failures in a retryable connection error. */
export function streamWithAciTransport(
  model: Model<Api>,
  context: TranscriptContext,
  options: SimpleStreamOptions | undefined,
  transport: typeof fetch,
) {
  return lazyStream(model, async () => events());

  async function* events() {
    let denied: PhalaRequestBlocked | undefined;
    let calledTransport = false;
    const stream = openAICompletionsApi().streamSimple(model, context, {
      ...options,
      maxRetries: 0,
      async fetch(input, init) {
        calledTransport = true;
        try {
          return await transport(input, init);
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
        if (calledTransport && (isRetryableAssistantError(event.error) || isContextOverflow(event.error))) {
          yield {
            ...event,
            error: {
              ...event.error,
              errorMessage: "Phala could not complete this request. It may already have been sent; it was not automatically resubmitted.",
            },
          };
          continue;
        }
      }
      yield event;
    }
  }
}
