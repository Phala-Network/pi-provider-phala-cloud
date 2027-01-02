// Pi Roam worker facet for Phala Cloud Confidential AI. Holds no server secret:
// each model request's key and security policy come from the thing's `authorize`
// (RequestAuth) and go through the attested PhalaInferenceRouter and the shared
// no-replay ACI stream policy using the host's pi-ai from `/v1/worker`.

import { defineFacet } from "@earendil-works/pi-roam/v1";
import {
  clampThinkingLevel,
  isContextOverflow,
  isRetryableAssistantError,
  lazyStream,
  openAICompletionsApi,
} from "@earendil-works/pi-roam/v1/worker";
import { thingHarness } from "@earendil-works/pi-roam/v1/worker/harness";
import { ModelProviderCode } from "@earendil-works/pi-roam/v1/worker/providers";
import { PhalaAciModels } from "./contract.ts";
import { createPhalaAciWorkerProvider } from "./roam-worker-provider.ts";

export default defineFacet((_host, self) => {
  thingHarness(self, PhalaAciModels);
  const provider = createPhalaAciWorkerProvider({
    streamDeps: {
      lazyStream,
      clampThinkingLevel,
      isContextOverflow,
      isRetryableAssistantError,
      openAICompletions: openAICompletionsApi,
    },
  });
  self.contribute(ModelProviderCode, [
    { kind: PhalaAciModels.name, load: async () => provider },
  ]);
});
