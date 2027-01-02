import { Stack, Text } from "@earendil-works/elanor-react";
import { defineFacet, type InputOf, Translations } from "@earendil-works/pi-roam/v1";
import { type AttemptId, flowOf } from "@earendil-works/pi-roam/v1/auth";
import {
  ActionRow,
  ErrorLine,
  type MakeProps,
  NeurologyIcon,
  RefreshIcon,
  RowList,
  SwitchRow,
  type ThingSettingsProps,
  thingPage,
  useAction,
  useMakeState,
  useMessages,
} from "@earendil-works/pi-roam/v1/web";
import { SignInForm, SignInResume } from "@earendil-works/pi-roam/v1/web/auth";
import {
  ModelsRefreshedRow,
  ModelsRow,
  PromptCacheSettings,
} from "@earendil-works/pi-roam/v1/web/providers";
import { useState } from "react";
import { messages, PhalaAciModels } from "./contract.ts";

const flow = flowOf(PhalaAciModels);

const STATUS_READ = ["info"] as const;
const SETTINGS_READ = [
  "info",
  "models",
  "modelsRefreshedAt",
  "promptCache",
  "e2ee",
] as const;

function PhalaMake({ onState, blocked }: MakeProps<InputOf<typeof PhalaAciModels>>) {
  const { t } = useMessages(messages);
  const [done, setDone] = useState<AttemptId | undefined>(undefined);
  useMakeState(
    onState,
    () => done === undefined
      ? { kind: "missing", line: t("finishSignIn") }
      : { kind: "ready", input: { attempt: done } },
    [done, t],
  );
  return (
    <div data-phala-make={blocked ? "blocked" : ""} inert={blocked}>
      <SignInResume value="started-here">
        <SignInForm
          flow={flow}
          name="Phala Cloud"
          onDone={setDone}
          onUndone={() => setDone(undefined)}
          press="choices"
        />
      </SignInResume>
    </div>
  );
}

function PhalaStatus({ held }: ThingSettingsProps<typeof PhalaAciModels, typeof STATUS_READ>) {
  const { t } = useMessages(messages);
  const { status } = held.data.info;
  return (
    <Text data-phala-status={status}>
      {status === "signedIn" ? t("signedIn") : t("signInNeeded")}
    </Text>
  );
}

function PhalaSettings({ thing, held, readOnly }: ThingSettingsProps<typeof PhalaAciModels, typeof SETTINGS_READ>) {
  const { t } = useMessages(messages);
  const { info, models, modelsRefreshedAt: refreshed, promptCache, e2ee } = held.data;
  const manage = readOnly ? undefined : held.can.manage;
  const refreshModels = manage?.refreshModels;
  const security = readOnly ? undefined : held.can.security;

  const signInAction = useAction(held);
  const e2eeAction = useAction(security);
  const signOutAction = useAction(security);
  const refreshing = useAction(manage);

  const signInAgain = manage?.signInAgain;
  const setE2ee = security?.setE2ee;
  const signOut = security?.signOut;

  return (
    <Stack align="stretch" gap="small" data-phala-settings="">
      <RowList data={{ "data-phala-models": "" }}>
        <ModelsRow models={models.rows} providerName={info.providerName} />
        <ModelsRefreshedRow
          refreshedAt={refreshed}
          refresh={
            refreshed.kind === "none" || !refreshModels
              ? undefined
              : {
                  run: () => void refreshing.run((ctx) => refreshModels({}, ctx)),
                  pending: refreshing.pending,
                }
          }
        />
      </RowList>
      <ErrorLine text={refreshing.error} />

      <RowList data={{ "data-phala-security": "" }}>
        <SwitchRow
          data={{ "data-phala-e2ee": e2ee ? "on" : "off" }}
          checked={e2ee}
          label={t("e2ee")}
          description={t("e2eeHint")}
          disabled={e2eeAction.pending}
          onChange={setE2ee
            ? (enabled) => void e2eeAction.run((ctx) => setE2ee({ enabled }, ctx))
            : undefined}
        />
        {signOut ? (
          <ActionRow
            data={{ "data-phala-sign-out": "" }}
            disabled={signOutAction.pending}
            label={t("signOut")}
            onChoose={() => void signOutAction.run((ctx) => signOut({}, ctx))}
          />
        ) : null}
      </RowList>
      <ErrorLine text={e2eeAction.error ?? signOutAction.error} />

      {signInAgain && !readOnly ? (
        <SignInForm
          flow={flow}
          Icon={RefreshIcon}
          label={t("signInAgain")}
          name={info.providerName}
          onDone={(attempt) => void signInAction.run((ctx) => signInAgain({ attempt }, ctx))}
          press="row"
        />
      ) : null}
      <ErrorLine text={signInAction.error} />

      <PromptCacheSettings
        promptCache={promptCache}
        provider={thing}
        set={manage?.setPromptCache}
      />
    </Stack>
  );
}

export default defineFacet((_host, self) => {
  thingPage(self, PhalaAciModels, {
    title: messages.message("kindTitle"),
    icon: NeurologyIcon,
    views: [],
    configuration: true,
    make: { component: PhalaMake },
    status: { component: PhalaStatus, read: STATUS_READ },
    settings: { component: PhalaSettings, read: SETTINGS_READ },
  });
  self.contribute(Translations, messages.translations);
});
