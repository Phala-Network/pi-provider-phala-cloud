import { randomUUID } from "node:crypto";
import {
  arr,
  BACKGROUND_CONTEXT,
  bool,
  type Context,
  type Ctx,
  epochOf,
  invalid,
  json,
  method,
  type Model,
  type Api,
  nul,
  num,
  obj,
  opt,
  PersonId,
  type PiRoamPrincipal,
  union,
  str,
  ThingId,
  unknown,
  withAbortSignal,
  type FacetHost,
} from "@earendil-works/pi-roam/v1";
import { AttemptId, flowOf } from "@earendil-works/pi-roam/v1/auth";
import {
  DEFAULT_PROMPT_CACHE,
  ModelCatalog,
  ModelId,
  ModelsRefreshedAt,
  PromptCache,
  RequestAuth,
  SignInMethod,
  type RequestAuth as RequestAuthValue,
} from "@earendil-works/pi-roam/v1/providers";
import { saveSignInCredential } from "@earendil-works/pi-roam/v1/server/auth";
import {
  ModelRows,
  modelInfo,
  modelRows,
  setPromptCache,
} from "@earendil-works/pi-roam/v1/server/providers";
import { Secrets, withSecret } from "@earendil-works/pi-roam/v1/server/secrets";
import { messages, PhalaAciModels } from "./contract.ts";
import { modelCatalogEndpoint, requestModelCatalog } from "./core/src/models.ts";
import { normalizePhalaCredential, secretKeyFromBytes } from "./roam-server-auth.ts";
import {
  apiKeyHash,
  definitionOf,
  mapPhalaChatModels,
  modelsFromSnapshot,
} from "./roam-server-models.ts";
import { phalaAuthBaseUrl, PHALA_GATEWAY_BASE_URL } from "./roam-security.ts";
import { phalaAciPlugin } from "./plugin.ts";

const PhalaCredentialsTable = phalaAciPlugin.table("credentials", {
  version: 1,
  columns: {
    thing: ThingId,
    token: str(),
    method: str(),
    username: opt(str()),
    workspace: opt(str()),
  },
  key: ["thing"],
});

const SnapshotData = obj({
  keyHash: str({ min: 64, max: 64 }),
  checkedAt: num(),
  etag: opt(str()),
  models: arr(unknown()),
});
type Snapshot = import("@earendil-works/pi-roam/v1").Static<typeof SnapshotData>;

const PhalaCatalogTable = phalaAciPlugin.table("catalog-snapshots", {
  version: 1,
  columns: { thing: ThingId, data: json(SnapshotData, { version: 1 }) },
  key: ["thing"],
});

const PhalaCredentialRow = obj({
  thing: ThingId,
  token: str(),
  method: SignInMethod,
  username: opt(str()),
  workspace: opt(str()),
});
type CredentialRow = import("@earendil-works/pi-roam/v1").Static<typeof PhalaCredentialRow>;

/** Host-owned persistence (tables belong to a zero-parameter local object). */
const PhalaStorage = phalaAciPlugin.local("storage", {
  version: 1,
  params: {},
  members: {
    getCredential: method(obj({ thing: ThingId }), union([PhalaCredentialRow, nul()])),
    putCredential: method(PhalaCredentialRow, union([str(), nul()])),
    getCatalog: method(obj({ thing: ThingId }), union([SnapshotData, nul()])),
    putCatalogIfToken: method(
      obj({ thing: ThingId, token: str(), data: SnapshotData }),
      bool(),
    ),
    deleteCredential: method(obj({ thing: ThingId })),
  },
});

export const PhalaE2eeValue = phalaAciPlugin.thingValue(PhalaAciModels, "e2ee", {
  version: 1,
  schema: bool(),
  empty: false,
});

export const PhalaPromptCacheValue = phalaAciPlugin.thingValue(PhalaAciModels, "prompt-cache", {
  version: 1,
  schema: PromptCache,
  empty: DEFAULT_PROMPT_CACHE,
});

const PhalaAccountSummary = obj({
  signedIn: bool(),
  method: SignInMethod,
  username: opt(str()),
  workspace: opt(str()),
});

/** Server-only per-instance state, shared by the kind object and ModelDefinitions. */
export const PhalaAccountState = phalaAciPlugin.local("account-state", {
  version: 1,
  params: { thing: ThingId },
  members: {
    summary: PhalaAccountSummary,
    rows: ModelRows,
    catalog: ModelCatalog,
    refreshedAt: ModelsRefreshedAt,
    reload: method(obj({})),
    refresh: method(obj({})),
    definition: method(obj({ model: ModelId }), unknown()),
    requestAuth: method(obj({ e2ee: bool() }), RequestAuth),
    replaceCredential: method(
      obj({ person: PersonId, attempt: AttemptId, refresh: opt(bool()) }),
    ),
    clearCredential: method(obj({})),
  },
});

const LISTED = { kind: "listed" } as const;
const NEVER_REFRESHED = { kind: "never" } as const;
const FRESH_CATALOG_MS = 30 * 60 * 1000;
const REFRESH_TIMEOUT_MS = 20_000;

type Listing = {
  readonly signedIn: boolean;
  readonly token: string | null;
  readonly method: "oauth" | "api_key";
  readonly username?: string;
  readonly workspace?: string;
  readonly models: Model<Api>[];
  readonly catalog: import("@earendil-works/pi-roam/v1").Static<typeof ModelCatalog>;
  readonly refreshedAt: import("@earendil-works/pi-roam/v1").Static<typeof ModelsRefreshedAt>;
};

function signedOutListing(method: "oauth" | "api_key" = "oauth"): Listing {
  return { signedIn: false, token: null, method, models: [], catalog: LISTED, refreshedAt: NEVER_REFRESHED };
}

function safeCatalogDetails(error: unknown): string {
  const text = error instanceof Error ? error.message : "";
  return /^Model catalog returned HTTP \d{3}$/.test(text) ||
      text === "Model catalog contains no valid entries" ||
      text === "Could not read model catalog"
    ? text
    : "Catalog request failed";
}

function notSignedInError() {
  return invalid("args", "phala.aci: no Phala Cloud credential is selected", {
    message: messages.message("notSignedIn"),
  });
}

function serveStorage(host: FacetHost<PiRoamPrincipal>): void {
  host.serve(PhalaStorage, (_params, self) => {
    const credentials = self.table(PhalaCredentialsTable);
    const catalogs = self.table(PhalaCatalogTable);
    return {
      getCredential: async ({ thing }: { readonly thing: ThingId }, ctx: Ctx<PiRoamPrincipal>) =>
        self.tx(async (tx) => {
          const row = await tx.get(credentials, { thing });
          return row
            ? {
                thing: row.thing,
                token: row.token,
                method: row.method === "api_key" ? "api_key" as const : "oauth" as const,
                ...(row.username ? { username: row.username } : {}),
                ...(row.workspace ? { workspace: row.workspace } : {}),
              }
            : null;
        }, ctx),
      putCredential: async (row: CredentialRow, ctx: Ctx<PiRoamPrincipal>) =>
        self.tx(async (tx) => {
          const previous = await tx.get(credentials, { thing: row.thing });
          tx.put(credentials, {
            thing: row.thing,
            token: row.token,
            method: row.method,
            ...(row.username ? { username: row.username } : {}),
            ...(row.workspace ? { workspace: row.workspace } : {}),
          });
          tx.delete(catalogs, { thing: row.thing });
          return previous?.token ?? null;
        }, ctx),
      getCatalog: async ({ thing }: { readonly thing: ThingId }, ctx: Ctx<PiRoamPrincipal>) =>
        (await self.tx(async (tx) => (await tx.get(catalogs, { thing }))?.data ?? null, ctx)) as Snapshot | null,
      putCatalogIfToken: async (
        args: { readonly thing: ThingId; readonly token: string; readonly data: Snapshot },
        ctx: Ctx<PiRoamPrincipal>,
      ) =>
        self.tx(async (tx) => {
          const current = await tx.get(credentials, { thing: args.thing });
          if (current?.token !== args.token) return false;
          tx.put(catalogs, { thing: args.thing, data: args.data });
          return true;
        }, ctx),
      deleteCredential: async ({ thing }: { readonly thing: ThingId }, ctx: Ctx<PiRoamPrincipal>) => {
        await self.tx(async (tx) => {
          tx.delete(credentials, { thing });
          tx.delete(catalogs, { thing });
        }, ctx);
        return null;
      },
    };
  });
}

export function servePhalaAccountState(host: FacetHost<PiRoamPrincipal>): void {
  serveStorage(host);
  host.serve(PhalaAccountState, ({ thing }, self) => {
    const storage = self.get(PhalaStorage, {});
    const secrets = self.get(Secrets, {});
    const listing = self.writable<Listing>(signedOutListing());
    let selectedToken: string | null = null;
    let routeScope = randomUUID();
    let objectSignal: AbortSignal | undefined;
    let inflight: { readonly token: string; readonly done: Promise<unknown> } | undefined;
    let credentialLine: Promise<void> = Promise.resolve();
    const serializeCredential = <T,>(work: () => Promise<T>): Promise<T> => {
      const next = credentialLine.then(work, work);
      credentialLine = next.then(() => undefined, () => undefined);
      return next;
    };

    const readRow = (ctx: Context) => storage.getCredential({ thing }, ctx);

    const restore = async (ctx: Context): Promise<void> => {
      const row = await readRow(ctx);
      if ((row?.token ?? null) !== selectedToken) routeScope = randomUUID();
      if (!row || ctx.abortSignal?.aborted) {
        selectedToken = null;
        listing.set(signedOutListing(row?.method ?? "oauth"));
        return;
      }
      let hash: string | undefined;
      try {
        hash = await withSecret(
          secrets,
          { thing, token: row.token },
          (bytes) => apiKeyHash(secretKeyFromBytes(bytes).apiKey),
          ctx,
        );
      } catch {
        if (ctx.abortSignal?.aborted) return;
      }
      if (!hash) {
        selectedToken = null;
        listing.set(signedOutListing(row.method));
        return;
      }
      const snapshot = await storage.getCatalog({ thing }, ctx);
      const models = snapshot && snapshot.keyHash === hash ? modelsFromSnapshot(snapshot.models) : [];
      selectedToken = row.token;
      listing.set({
        signedIn: true,
        token: row.token,
        method: row.method,
        ...(row.username ? { username: row.username } : {}),
        ...(row.workspace ? { workspace: row.workspace } : {}),
        models,
        catalog: LISTED,
        refreshedAt: models.length > 0 && snapshot
          ? { kind: "refreshed", at: epochOf(snapshot.checkedAt) }
          : NEVER_REFRESHED,
      });
    };

    const performRefresh = async (expectedToken: string): Promise<void> => {
      const context = objectSignal
        ? withAbortSignal(objectSignal, BACKGROUND_CONTEXT)
        : BACKGROUND_CONTEXT;
      context.abortSignal?.throwIfAborted();
      const row = await readRow(context);
      if (!row || row.token !== expectedToken) throw notSignedInError();
      const apiKey = await withSecret(
        secrets,
        { thing, token: row.token },
        (bytes) => secretKeyFromBytes(bytes).apiKey,
        context,
      );
      if ((await readRow(context))?.token !== expectedToken) {
        throw invalid("args", "phala.aci: credential changed during refresh", {
          message: messages.message("credentialChanged"),
        });
      }
      const url = modelCatalogEndpoint(PHALA_GATEWAY_BASE_URL);
      if (!url) throw new Error("Phala catalog endpoint is not trusted");
      const previous = await storage.getCatalog({ thing }, context);
      const matching = previous?.keyHash === apiKeyHash(apiKey) ? previous : undefined;
      const networkSignal = objectSignal
        ? AbortSignal.any([objectSignal, AbortSignal.timeout(REFRESH_TIMEOUT_MS)])
        : AbortSignal.timeout(REFRESH_TIMEOUT_MS);

      try {
        const result = await requestModelCatalog(url, apiKey, {
          signal: networkSignal,
          timeoutMs: REFRESH_TIMEOUT_MS,
          ...(matching?.etag ? { etag: matching.etag } : {}),
          supportedOnly: false,
        });
        const etag = result.etag ?? ("notModified" in result ? matching?.etag : undefined);
        const models = "notModified" in result
          ? matching ? modelsFromSnapshot(matching.models) : []
          : mapPhalaChatModels(result.raw);
        if (models.length === 0) throw new Error("Model catalog contains no valid entries");
        const checkedAt = Date.now();
        const data: Snapshot = {
          keyHash: apiKeyHash(apiKey),
          checkedAt,
          ...(etag ? { etag } : {}),
          models: models.map(definitionOf),
        };
        const persisted = await storage.putCatalogIfToken(
          { thing, token: expectedToken, data },
          context,
        );
        if (persisted && !networkSignal.aborted && selectedToken === expectedToken) {
          listing.set({
            signedIn: true,
            token: expectedToken,
            method: row.method,
            ...(row.username ? { username: row.username } : {}),
            ...(row.workspace ? { workspace: row.workspace } : {}),
            models,
            catalog: LISTED,
            refreshedAt: { kind: "refreshed", at: epochOf(checkedAt) },
          });
        }
      } catch (error) {
        const details = safeCatalogDetails(error);
        if (!networkSignal.aborted && selectedToken === expectedToken && listing.value.models.length === 0) {
          listing.set({
            ...listing.value,
            catalog: { kind: "failed", message: messages.message("catalogFailed"), details },
          });
        }
        throw new Error(details);
      }
    };

    const sharedRefresh = (token: string): Promise<unknown> => {
      if (inflight?.token === token) return inflight.done;
      const done = performRefresh(token).finally(() => {
        if (inflight?.done === done) inflight = undefined;
      });
      inflight = { token, done };
      return done;
    };

    const backgroundRefresh = (token: string): void => {
      void sharedRefresh(token).catch(() => undefined);
    };

    self.open(
      async (ctx) => {
        objectSignal = ctx.abortSignal;
        await restore(ctx);
      },
      () => {
        selectedToken = null;
      },
    );

    self.onLive(async () => {
      const token = selectedToken;
      if (!token) return;
      const refreshed = listing.value.refreshedAt;
      if (refreshed.kind !== "refreshed" || Date.now() - refreshed.at >= FRESH_CATALOG_MS) {
        await sharedRefresh(token).catch(() => undefined);
      }
    });

    return {
      summary: self.derive([listing], ([now]) => ({
        signedIn: now.signedIn,
        method: now.method,
        ...(now.username ? { username: now.username } : {}),
        ...(now.workspace ? { workspace: now.workspace } : {}),
      })),
      rows: modelRows(
        self,
        self.derive([listing], ([now]) => (now.signedIn ? now.models.map(modelInfo) : [])),
      ),
      catalog: self.derive([listing], ([now]) => now.catalog),
      refreshedAt: self.derive([listing], ([now]) => now.refreshedAt),
      reload: async (_args, ctx) => {
        await restore(ctx);
        return null;
      },
      refresh: async () => {
        const token = selectedToken;
        if (!token) throw notSignedInError();
        await sharedRefresh(token);
        return null;
      },
      definition: async ({ model }, ctx) => {
        const current = listing.value;
        if (!current.signedIn || current.token === null) return null;
        const row = await readRow(ctx);
        if (!row || row.token !== current.token || row.token !== selectedToken) return null;
        const found = current.models.find(({ id }) => id === model);
        return found ? definitionOf(found) : null;
      },
      requestAuth: async ({ e2ee }, ctx): Promise<RequestAuthValue> => {
        const row = await readRow(ctx);
        if (!row) throw notSignedInError();
        const auth = await withSecret(
          secrets,
          { thing, token: row.token },
          (bytes): RequestAuthValue => {
            const secret = secretKeyFromBytes(bytes);
            // Stream options cannot override auth.baseUrl. The fragment carries
            // an explicit mode and per-instance nonce; worker never sends it.
            return {
              auth: {
                apiKey: secret.apiKey,
                baseUrl: phalaAuthBaseUrl(e2ee, routeScope),
              },
              source: "Phala Cloud",
            };
          },
          ctx,
        );
        if ((await readRow(ctx))?.token !== row.token || selectedToken !== row.token) {
          throw invalid("args", "phala.aci: credential changed during authorization", {
            message: messages.message("credentialChanged"),
          });
        }
        return auth;
      },
      replaceCredential: (args, ctx) => serializeCredential(async () => {
        type Metadata = { method: "oauth" | "api_key"; username?: string; workspace?: string };
        const { token, metadata } = await saveSignInCredential<Metadata>(
          {
            person: args.person,
            attempt: args.attempt,
            flow: flowOf(PhalaAciModels),
            thing,
            binding: "unbound",
          },
          (candidate) => {
            const normalized = normalizePhalaCredential(candidate);
            const meta: Metadata = {
              method: normalized.secret.method,
              ...(normalized.secret.username ? { username: normalized.secret.username } : {}),
              ...(normalized.secret.workspace ? { workspace: normalized.secret.workspace } : {}),
            };
            return { value: normalized.json, metadata: meta };
          },
          ctx,
        );
        let oldToken: string | null = null;
        try {
          oldToken = await storage.putCredential({
            thing,
            token,
            method: metadata.method,
            ...(metadata.username ? { username: metadata.username } : {}),
            ...(metadata.workspace ? { workspace: metadata.workspace } : {}),
          }, ctx);
        } catch (error) {
          await secrets.remove({ thing, token }, ctx).catch(() => undefined);
          throw error;
        }
        if (oldToken && oldToken !== token) {
          await secrets.remove({ thing, token: oldToken }, ctx).catch(() => undefined);
        }
        await secrets.keepOnly({ thing, tokens: [token] }, ctx).catch(() => undefined);
        await restore(ctx);
        routeScope = randomUUID();
        if (args.refresh !== false) backgroundRefresh(token);
        return null;
      }),
      clearCredential: (_args, ctx) => serializeCredential(async () => {
        const row = await readRow(ctx);
        await storage.deleteCredential({ thing }, ctx);
        await secrets.keepOnly({ thing, tokens: [] }, ctx).catch(() => undefined);
        selectedToken = null;
        routeScope = randomUUID();
        listing.set(signedOutListing(row?.method ?? "oauth"));
        return null;
      }),
    };
  });
}

export { setPromptCache };
