import { clampThinkingLevel, lazyStream } from "@earendil-works/pi-ai";
import { isContextOverflow, isRetryableAssistantError, openAICompletionsApi } from "@earendil-works/pi-ai/compat";
import type { Api, Model, SimpleStreamOptions, TranscriptContext } from "@earendil-works/pi-ai";
import {
  type InferenceStreamDeps,
  type InferenceStreamPolicy,
  streamAciInference,
} from "./inference-stream-core.ts";

export type { InferenceStreamPolicy } from "./inference-stream-core.ts";

const CLI_STREAM_DEPS: InferenceStreamDeps = {
  lazyStream,
  clampThinkingLevel,
  isContextOverflow,
  isRetryableAssistantError,
  openAICompletions: openAICompletionsApi,
};

/** The built-in encoder/decoder gets a request-scoped transport; the default
 * OpenAI SDK otherwise wraps admission failures in a retryable connection error. */
export function streamWithAciTransport(
  model: Model<Api>,
  context: TranscriptContext,
  options: SimpleStreamOptions | undefined,
  transport: typeof fetch,
  policy: InferenceStreamPolicy = {},
) {
  return streamAciInference(CLI_STREAM_DEPS, model, context, options, transport, policy, "simple");
}
