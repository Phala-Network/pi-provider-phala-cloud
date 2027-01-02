import { admin, bool, editor, method, obj, opt } from "@earendil-works/pi-roam/v1";
import { AttemptId } from "@earendil-works/pi-roam/v1/auth";
import { ModelProvider } from "@earendil-works/pi-roam/v1/providers";
import { phalaAciPlugin } from "./plugin.ts";

/** Phala ACI model provider kind (`phala.aci.models`). */
export const messages = phalaAciPlugin.messages({
  en: {
    kindTitle: "Phala Cloud Confidential AI",
    tickSecurity: "Manage Phala security and sign-out",
    methodDevice: "Device sign-in",
    methodApiKey: "Inference API key",
    finishSignIn: "Finish Phala Cloud sign-in to make this provider.",
    signedIn: "Signed in",
    signInNeeded: "Sign in needed",
    models: "Models",
    e2ee: "End-to-end encryption (E2EE)",
    e2eeHint: "Encrypt chat payloads to the attested workload keyset in addition to TLS SPKI pinning.",
    signInAgain: "Sign in again",
    signOut: "Sign out",
    catalogFailed: "Phala model catalog could not be loaded",
    refreshFailed: "Could not refresh Phala models",
    notSignedIn: "Sign in to Phala Cloud before using or refreshing this provider.",
    credentialChanged: "The Phala Cloud sign-in changed. Try the request again.",
    invalidCredential: "Phala Cloud returned an invalid sign-in credential.",
  },
});

export const PhalaAciModels = phalaAciPlugin.thing("models", {
  implements: ModelProvider,
  version: 2,
  make: { atLeast: editor, for: "people" },
  state: { e2ee: bool() },
  methods: {
    setE2ee: method(obj({ enabled: bool() })),
    signOut: method(obj({})),
  },
  ticks: {
    security: {
      label: messages.message("tickSecurity"),
      gives: ["read", "setE2ee", "signOut"],
      for: "people",
      atLeast: admin,
    },
  },
  input: obj({ attempt: AttemptId, e2ee: opt(bool()) }),
});

export type PhalaAciModelsKind = typeof PhalaAciModels;
