// Pi Roam worker-side pi-ai provider for PhalaAciModels (`phala.aci.models`).
// Host-independent so offline tests drive the real provider without Pi Roam or
// network: worker.ts supplies pi-ai's functions from `/v1/worker` and stream types
// come from Roam's own `/v1/worker` exports. Per request, auth and security state
// arrive from the server (`authorize` -> RequestAuth), never from process.env,
// options.env, CLI auth.json or profile files:
//   - options.apiKey: server-resolved inference key (never env fallback)
//   - model.baseUrl: RequestAuth.auth.baseUrl, preserved verbatim by pi-ai
//     applyAuth and held-provider's plain branch, encoded via `phalaAuthBaseUrl`
//     as `https://inference.phala.com/v1#phala-v1:<tls|e2ee>:<scope-uuid>`
//     (fragment is never sent on the wire; codec and router get canonical baseUrl)
// Pinning, verified-serving (`provider.aci_verified`), no-fail-open and reviewed
// compose hashes are fixed here. Both security modes must be explicit; ordinary
// or malformed baseUrl values are rejected before any request is sent.

import { createHash } from "node:crypto";
import type {
  Api,
  AssistantMessageEvent,
  Model,
  Provider,
  SimpleStreamOptions,
  StreamOptions,
  TranscriptContext,
} from "@earendil-works/pi-roam/v1/worker";
import { PhalaInferenceRouter } from "./core/src/inference-router.ts";
import { streamAciInference, type InferenceStreamDeps } from "./core/src/inference-stream-core.ts";
import {
  parsePhalaAuthBaseUrl,
  PHALA_ACI_API,
  PHALA_DEFAULT_COMPOSE_HASHES,
  PHALA_GATEWAY_BASE_URL,
  PHALA_PROVIDER_ID,
} from "./roam-security.ts";

export interface PhalaWorkerProviderOptions {
  streamDeps: InferenceStreamDeps;
  /** Offline tests inject attestation/connect/fetch doubles here; production omits. */
  routerDeps?: RouterDeps;
  /** Maximum idle routers kept warm for reuse (never closes a router in flight). */
  maxIdleRouters?: number;
  /** Maximum simultaneous routers, each isolated by instance + credential + E2EE. */
  maxActiveRouters?: number;
}

type RouterDeps = ConstructorParameters<typeof PhalaInferenceRouter>[0];
type RoutingConfig = Parameters<PhalaInferenceRouter["configure"]>[0];

export type PhalaWorkerProvider = Provider & { close(): void };

interface RouterLease {
  transport: typeof fetch;
  release(): void;
}

interface PoolEntry {
  router: PhalaInferenceRouter;
  refs: number;
}

class RouterPool {
  private readonly entries = new Map<string, PoolEntry>();
  private closed = false;
  private readonly routerDeps: RouterDeps | undefined;
  private readonly maxIdle: number;
  private readonly maxTotal: number;

  constructor(routerDeps: RouterDeps | undefined, maxIdle: number, maxTotal: number) {
    this.routerDeps = routerDeps;
    this.maxIdle = maxIdle;
    this.maxTotal = maxTotal;
  }

  acquire(fingerprint: string, modelId: string, config: RoutingConfig): RouterLease {
    if (this.closed) throw new Error("Phala worker provider is closed. No inference request was sent.");
    const existing = this.entries.get(fingerprint);
    if (existing) {
      // Refresh LRU order without recreating the router.
      this.entries.delete(fingerprint);
      this.entries.set(fingerprint, existing);
      existing.refs++;
      return this.lease(existing, modelId, config);
    }
    // Never evict a router with an in-flight request: an unpooled router is
    // created for excess concurrency and closed as soon as it finishes.
    if (this.entries.size >= this.maxTotal) {
      const router = new PhalaInferenceRouter(this.routerDeps);
      router.configure(config);
      const transport = router.fetchForModel(modelId);
      let released = false;
      return {
        transport,
        release() {
          if (released) return;
          released = true;
          router.close();
        },
      };
    }
    const router = new PhalaInferenceRouter(this.routerDeps);
    router.configure(config);
    const entry = { router, refs: 1 };
    this.entries.set(fingerprint, entry);
    return this.lease(entry, modelId, config);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const { router } of this.entries.values()) router.close();
    this.entries.clear();
  }

  private lease(entry: PoolEntry, modelId: string, config: RoutingConfig): RouterLease {
    // Same fingerprint means identical instance, credential and E2EE mode, so
    // this is a no-op and keeps the verified state of that one route.
    entry.router.configure(config);
    const transport = entry.router.fetchForModel(modelId);
    let released = false;
    return {
      transport,
      release: () => {
        if (released) return;
        released = true;
        entry.refs--;
        if (!entry.refs) this.evictIdle();
      },
    };
  }

  private evictIdle(): void {
    let idle = 0;
    for (const entry of this.entries.values()) if (entry.refs === 0) idle++;
    for (const [key, entry] of this.entries) {
      if (idle <= this.maxIdle) break;
      if (entry.refs !== 0) continue;
      entry.router.close();
      this.entries.delete(key);
      idle--;
    }
  }
}

/** Redacts key/header values from persisted error messages (plain kinds in Roam don't run held-provider's redactor). */
function redactText(text: string, secrets: readonly string[]): string {
  let clean = text;
  for (const secret of secrets) clean = clean.replaceAll(secret, "[redacted]");
  return clean;
}

function secretsOf(options: SimpleStreamOptions | undefined): string[] {
  const values = new Set<string>();
  for (const value of [
    options?.apiKey,
    ...Object.values(options?.headers ?? {}).filter((v): v is string => typeof v === "string"),
  ]) {
    if (typeof value === "string" && value.length >= 4) {
      values.add(value);
      if (value.trim().length >= 4) values.add(value.trim());
    }
  }
  return [...values].sort((a, b) => b.length - a.length);
}

async function* redactEvents(
  stream: AsyncIterable<AssistantMessageEvent>,
  secrets: readonly string[],
): AsyncGenerator<AssistantMessageEvent> {
  for await (const event of stream) {
    if (event.type === "error" && event.error.errorMessage !== undefined && secrets.length > 0) {
      const errorMessage = redactText(event.error.errorMessage, secrets);
      if (errorMessage !== event.error.errorMessage) {
        yield { ...event, error: { ...event.error, errorMessage } };
        continue;
      }
    }
    yield event;
  }
}

function fingerprintOf(scope: string, apiKey: string, e2eeEnabled: boolean): string {
  return createHash("sha256").update(JSON.stringify([scope, apiKey, e2eeEnabled])).digest("hex");
}

/** Builds the pi-ai Provider contributed through ModelProviderCode. */
export function createPhalaAciWorkerProvider(options: PhalaWorkerProviderOptions): PhalaWorkerProvider {
  const pool = new RouterPool(
    options.routerDeps,
    options.maxIdleRouters ?? 8,
    options.maxActiveRouters ?? 32,
  );
  let closed = false;

  function run(
    model: Model<Api>,
    context: TranscriptContext,
    callOptions: SimpleStreamOptions | undefined,
    mode: "simple" | "full",
  ) {
    return options.streamDeps.lazyStream(model, async () => {
      if (closed) throw new Error("Phala worker provider is closed. No inference request was sent.");
      const apiKey = callOptions?.apiKey;
      if (typeof apiKey !== "string" || apiKey.length === 0 || !/^[\x21-\x7e]+$/.test(apiKey)) {
        // Never fall back to process.env credentials. Fixed, non-retryable text.
        throw new Error("Phala inference requires a valid server-authorized API key. No inference request was sent.");
      }
      let route: ReturnType<typeof parsePhalaAuthBaseUrl>;
      try {
        route = parsePhalaAuthBaseUrl(model.baseUrl);
      } catch (error) {
        throw new Error(error instanceof Error ? error.message : "Phala request route authorization is missing or invalid. No inference request was sent.");
      }
      const routing: RoutingConfig = {
        primary: {
          baseUrl: route.baseUrl,
          apiKey,
          ...(route.e2eeEnabled ? { acceptedComposeHashes: [...PHALA_DEFAULT_COMPOSE_HASHES] } : {}),
        },
        pinningEnabled: true,
        e2eeEnabled: route.e2eeEnabled,
        requireVerified: true,
        failOpenOnUnpinned: false,
      };
      // Always send the clean canonical HTTPS URL to the codec and router: the
      // `#phala-v1:` fragment is worker-local metadata and never leaves worker.
      const requestModel: Model<Api> = {
        ...model,
        baseUrl: route.baseUrl,
        provider: PHALA_PROVIDER_ID,
      };
      const forwardedOptions: SimpleStreamOptions = { ...callOptions, apiKey };
      const secrets = secretsOf(forwardedOptions);
      const lease = pool.acquire(fingerprintOf(route.scope, apiKey, route.e2eeEnabled), model.id, routing);
      let inner: ReturnType<typeof streamAciInference>;
      try {
        inner = streamAciInference(
          options.streamDeps,
          requestModel,
          context,
          forwardedOptions,
          lease.transport,
          {},
          mode,
        );
      } catch (error) {
        lease.release();
        throw error;
      }
      return (async function* () {
        try {
          yield* redactEvents(inner, secrets);
        } finally {
          lease.release();
        }
      })();
    }, undefined, callOptions?.signal);
  }

  const provider: PhalaWorkerProvider = {
    id: PHALA_PROVIDER_ID,
    name: "Phala Cloud Confidential AI",
    baseUrl: PHALA_GATEWAY_BASE_URL,
    chatApis: [PHALA_ACI_API as Api],
    auth: {
      // held-provider owns auth resolution via the thing's `authorize`; these
      // methods only satisfy pi-ai's Provider shape and never supply credentials.
      apiKey: {
        name: "Phala Cloud",
        resolve: async () => undefined,
      },
    },
    getModels: () => [],
    stream(model: Model<Api>, context: TranscriptContext, streamOptions?: StreamOptions) {
      return run(model, context, streamOptions, "full");
    },
    streamSimple(model: Model<Api>, context: TranscriptContext, streamOptions?: SimpleStreamOptions) {
      return run(model, context, streamOptions, "simple");
    },
    close() {
      if (closed) return;
      closed = true;
      pool.close();
    },
  };
  return provider;
}
