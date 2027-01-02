import { defineFacet, invalid, type JsonValue, type PersonId as PersonIdValue, ThingId } from "@earendil-works/pi-roam/v1";
import type { ModelProviderInfo, ProviderTypeId } from "@earendil-works/pi-roam/v1/providers";
import { thingServer } from "@earendil-works/pi-roam/v1/server";
import { CredentialFlows } from "@earendil-works/pi-roam/v1/server/auth";
import { ModelDefinitions } from "@earendil-works/pi-roam/v1/server/providers";
import { messages, PhalaAciModels } from "./contract.ts";
import { createPhalaCredentialFlow } from "./roam-server-auth.ts";
import {
  PhalaAccountState,
  PhalaE2eeValue,
  PhalaPromptCacheValue,
  servePhalaAccountState,
  setPromptCache,
} from "./roam-server-store.ts";
import { PHALA_PROVIDER_ID } from "./roam-security.ts";

function personOf(value: { readonly kind: string; readonly person?: PersonIdValue }): PersonIdValue {
  if (value.kind !== "person" || value.person === undefined) {
    throw invalid("args", "phala.aci: only a person can supply or replace a Phala sign-in", {
      message: messages.message("notSignedIn"),
    });
  }
  return value.person;
}

export default defineFacet((host, self) => {
  servePhalaAccountState(host);
  self.contribute(CredentialFlows, [createPhalaCredentialFlow()]);

  thingServer(host, PhalaAciModels, {
    policy: { restrict: {} },
    values: [PhalaE2eeValue, PhalaPromptCacheValue],
    implement: ({ thing, caller, self: object }) => {
      const account = object.get(PhalaAccountState, { thing });
      const e2ee = PhalaE2eeValue.at(object, thing);
      const promptCache = PhalaPromptCacheValue.at(object, thing);
      return {
        info: object.derive(
          [account.summary, account.catalog],
          ([summary, catalog]): ModelProviderInfo => ({
            providerType: PHALA_PROVIDER_ID as ProviderTypeId,
            providerName: "Phala Cloud",
            method: summary.method,
            status: summary.signedIn ? "signedIn" : "signInAgain",
            catalog,
          }),
        ),
        models: object.list("models", account.rows).value,
        modelsRefreshedAt: object.derive([account.refreshedAt], ([at]) => at),
        e2ee: e2ee.value,
        promptCache: promptCache.value,
        setPromptCache: (change, ctx) => setPromptCache(promptCache, change, ctx),
        authorize: async (_args, ctx) =>
          account.requestAuth({ e2ee: e2ee.value.value }, ctx),
        signInAgain: async ({ attempt }, ctx) => {
          await account.replaceCredential(
            { person: personOf(caller), attempt, refresh: true },
            ctx,
          );
          return null;
        },
        refreshModels: async (_args, ctx) => {
          await account.refresh({}, ctx);
          return null;
        },
        setE2ee: async ({ enabled }, ctx) => {
          await e2ee.update(() => enabled, ctx);
          return null;
        },
        signOut: async (_args, ctx) => account.clearCredential({}, ctx),
      };
    },
    making: async ({ thing, input, by }, ctx) => {
      await PhalaE2eeValue.start(thing, input.e2ee ?? false, ctx);
      const account = await ctx.get(PhalaAccountState, { thing });
      await account.replaceCredential(
        { person: personOf(by), attempt: input.attempt, refresh: false },
        ctx,
      );
    },
    made: async ({ thing }, ctx) => {
      const account = await ctx.get(PhalaAccountState, { thing });
      await account.reload({}, ctx);
    },
    deleted: async (thing, ctx) => {
      const account = await ctx.get(PhalaAccountState, { thing });
      await account.clearCredential({}, ctx);
    },
  });

  self.contribute(ModelDefinitions, [
    {
      kind: PhalaAciModels.name,
      definition: async (provider, model, ctx) => {
        const account = await ctx.get(PhalaAccountState, {
          thing: provider as unknown as ThingId,
        });
        const value = await account.definition({ model }, ctx);
        return (value ?? undefined) as JsonValue | undefined;
      },
    },
  ]);
});
