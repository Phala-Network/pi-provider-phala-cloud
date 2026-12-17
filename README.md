# pi-provider-phala-cloud

A [Pi](https://pi.dev) (`pi-coding-agent`) provider for Phala Cloud
Confidential AI. Phala requests go over a TLS connection pinned to an attested
key (SPKI pinning), with optional field-level end-to-end encryption (E2EE v2.1)
for defense in depth or relayed deployments.

What it does not do: responses are not verified against receipts automatically.
`/aci-receipt` and `/aci-session` fetch and summarize audit documents on
request. `/aci-evidence` exports those documents with the chat history so a later
`/aci-evidence-verify` (or `verifyChatEvidence`) can check who answered,
offline. Cryptographic checks use `@phala/aci-verifier`.

## Install

Persistent install (Pi clones the repo and installs runtime dependencies):

```bash
pi install git:github.com/Phala-Network/pi-provider-phala-cloud
# or pin a release:
pi install git:github.com/Phala-Network/pi-provider-phala-cloud@<tag-or-sha>
```

Try it from a clone:

```bash
git clone https://github.com/Phala-Network/pi-provider-phala-cloud
cd pi-provider-phala-cloud
npm install --omit=dev --legacy-peer-deps
pi -e .
```

The only runtime dependency is `@phala/aci-verifier` (it brings
`@phala/dcap-qvl` and a pinned `undici`). Pi loads the extension with jiti and
provides the `@earendil-works/pi-*` peer packages itself. Node.js 22.19 or
later is required.

## Use

Log in with OAuth device flow, or set an API key:

```bash
/login phala                          # inside Pi
# or
export PHALA_LLM_API_KEY=...
export PHALA_BASE_URL=https://...     # optional; default https://inference.phala.com/v1
```

You can also choose API key in Pi’s `/login` menu. The extension uses Pi’s
stored or runtime credentials or `PHALA_LLM_API_KEY`, not the `apiKey` of a
same-named provider in `models.json`. This keeps a key configured for another
gateway from being sent to Phala.

Then pick a model with `/model phala/<model-id>`.

Commands:

| Command | What it does |
|---|---|
| `/phala-settings` | Models, thinking, TLS pinning, E2EE, billing; refreshes the model catalog |
| `/attestation` | Current attestation status, without starting a new verification |
| `/aci-receipt [id]` | The latest (or given) receipt, as an audit trail; not verified |
| `/aci-session <id>` | An attested session document, as an audit trail |
| `/aci-evidence [path]` | Export receipts, attested sessions, and workload identity bound to this chat |
| `/aci-evidence-verify [path]` | Verify an exported evidence bundle against this chat history |

### Model catalog

- Startup uses the last good catalog for this gateway and account (or the
  bundled fallback list) without blocking; interactive Pi startup can also
  trigger a background catalog refresh when credentials are configured, even
  if another provider is selected.
- Opening `/model` or running `/login phala` refreshes the catalog through
  Pi's provider refresh hook whenever credentials are configured
  (unconfigured installs make zero requests and produce no `/model` errors).
- Failures during `/model` refresh silently fall back to the last good (or
  bundled fallback) list without disrupting other providers.
- `/phala-settings` displays catalog counts, refresh status/timestamp
  (including retry cooldown on failures), and authentication status on
  separate lines, and provides a **Refresh model catalog** action to
  force-refresh past the 30-minute freshness window.

## Attestation

Phala chat and classifier requests use their own attested, TLS-pinned
transport. Other providers never go through it and are never blocked by it.

- Without a verified connection, a Phala request is blocked before anything is
  sent. A failed proof or pin never falls back to plain HTTPS.
- A verified connection keeps serving while it renews. An expired identity, or
  a response that advertises a different workload keyset, is not used.
- A request that may already have been sent is never resubmitted
  automatically, including by Pi's retry and compact-and-retry paths.
- `verify.failOpenOnUnpinned` (off by default) allows plain HTTPS only when the
  very first attestation fetch fails with a transient error (network error,
  408, 429 or 5xx). It never applies after a proof failure, or once a
  connection has been verified.
- `pinning.enabled: false` turns TLS SPKI pinning off. With `e2ee.enabled: false`
  as well, Phala requests use plain HTTPS.

### End-to-end encryption (E2EE)

`e2ee.enabled` (off by default, or `PHALA_E2EE=true`) enables application-layer
encryption (`E2EE v2.1`, X25519 + AES-256-GCM + response MAC) independently of
TLS pinning:

- **Combined (`pinning.enabled: true`, `e2ee.enabled: true`)**: `/chat/completions`
  payloads are encrypted with E2EE v2.1 over the SPKI-pinned TLS connection;
  `/systemone` (which E2EE v2.1 does not cover) continues over SPKI-pinned TLS.
- **Relay/CDN mode (`pinning.enabled: false`, `e2ee.enabled: true`)**:
  `/chat/completions` verifies the gateway attestation and encrypts over ordinary
  HTTPS (supporting proxies/CDNs that terminate TLS). `/systemone` is blocked
  fail-closed because neither TLS pinning nor E2EE v2.1 protects it.
- **Compose hash pinning (`verify.acceptedComposeHashes`)**: E2EE requires at
  least one reviewed RTMR3 `app_compose` SHA-256 hash (`PHALA_ACCEPTED_COMPOSE_HASHES`).
  When omitted on `https://inference.phala.com`, the provider uses the bundled
  `gateway-stable` release hash; an explicit `[]` clears defaults.
- **TEE routing (`models.isTeeOnly`)**: when `true` (default), chat and
  classifier requests also inject `provider.aci_verified: true` (before E2EE
  encryption) so the gateway enforces verified TEE upstream routing.

**Gateway requirement.** `@phala/aci-verifier` checks the pinned channel with a
second `GET /v1/aci/attestation?nonce=...` that carries no `Authorization`
header. Every gateway (primary and backup) must serve that route without extra
ingress auth; keep the inference routes protected. If the probe is rejected,
the connection counts as unverified and Phala requests are blocked.

### Backup gateway

An operator can configure one independently hosted ACI gateway, with a
different origin and a different key, as a backup:

```bash
export PHALA_BACKUP_BASE_URL=https://backup.example.com/v1
export PHALA_BACKUP_LLM_API_KEY=...   # must differ from the primary key
export PHALA_BACKUP_MODEL_IDS=vendor/model-a,vendor/model-b
export PHALA_BACKUP_ACCEPTED_COMPOSE_HASHES=... # optional; required if E2EE is enabled
```

- List only model IDs the backup actually serves.
- The backup is used for those models only, only when the primary has no
  verified connection, and only after the backup's own attestation verifies.
- The choice is made before the request is sent, and the request carries the
  backup's own key.
- A chat request goes to the backup only if its `model` field still matches
  the selected model (other extensions can rewrite the payload).
- A second DNS name for the same service is not an independent backup.

## Chat evidence

Live pinning checks the endpoint before a request is sent. To re-check a past
conversation later, this provider exports the receipts and workload identity it
already obtained and binds them to the chat history.

```bash
/aci-evidence [path]          # default: ./aci-chat-evidence-<session>.json
/aci-evidence-verify [path]
```

The bundle is JSON (`aci-chat-evidence/1`): the conversation hash, each
signed receipt, any cited attested session, and the keyset that served those
turns (origin, compose hash, workload keyset digest). Verification is
offline — it does not contact the gateway. `verifyChatEvidence(bundle, history)`
is the same check for callers that already have the file.

A later verifier can tell who answered (compose hash + origin + keyset) and
whether the receipts still match that identity. Missing receipts, a chat
history that does not match the exported hash, or a signature that does not
verify are reported as failures.

## Usage and billing

`/phala-settings` can show today's usage (requests, tokens, spend) and the
workspace balance, and has a **Billing dashboard** item that opens the console
billing page in your browser.

This data comes from the Phala Cloud console API, which does not accept the
inference (`sk-...`) key. Create a workspace API token at
[cloud.phala.com](https://cloud.phala.com) → Settings → API Keys, then provide
it in either place:

```bash
export PHALA_CLOUD_API_KEY=...
# or in ~/.pi/providers/phala/config.json:
# { "billing": { "apiKey": "..." } }
```

- Without the token, the panel shows a hint line, and Billing dashboard opens
  `https://cloud.phala.com/cost`. With it, the link goes to
  `/<workspace-slug>/billing`.
- Data is fetched once when the panel opens and cached for 60 seconds, the same
  as the server-side cache.
- Granted and promotional credits are shown separately, because they cannot pay
  for Private AI inference.

## Configuration

Config is layered: defaults, `~/.pi/providers/phala/config.json`, project
`.pi/providers/phala/config.json` (only once the project is trusted),
environment, then programmatic runtime overrides. `/phala-settings` saves to
the home or project file. Supported keys:

| Key | Default | Meaning |
|---|---|---|
| `baseUrl` | `https://inference.phala.com/v1` | Inference gateway |
| `models.isTeeOnly` | `true` | Register only TEE models (`is_tee`) and enforce `provider.aci_verified: true` |
| `models.thinkingFormat` | | How Pi thinking levels map to provider parameters |
| `models.allowlist` | | Register only these model IDs |
| `models.defaultModel` | | Preferred default model |
| `models.overrides` | | Per-model compatibility patches (below) |
| `verify.failOpenOnUnpinned` | `false` | See [Attestation](#attestation) |
| `verify.acceptedComposeHashes` | | Reviewed `sha256(app_compose)` hashes (`PHALA_ACCEPTED_COMPOSE_HASHES`) |
| `pinning.enabled` | `true` | Require the attested TLS key |
| `e2ee.enabled` | `false` | Enable E2EE v2.1 (`PHALA_E2EE`) |
| `billing.apiKey` | | Console token for usage and billing |

`models.overrides` patches per-model compatibility on top of the built-in
quirk table in `core/src/models.ts`. Entries are keyed by catalog model ID and
merged key by key:

```json
{
  "models": {
    "overrides": {
      "some/model-id": {
        "supportsDeveloperRole": false,
        "maxTokens": 8192,
        "thinkingLevelMap": { "off": null, "minimal": "low", "xhigh": "high", "max": "high" }
      }
    }
  }
}
```

The built-in table currently records two quirks, both checked against
inference.phala.com in November 2026: five qwen3.x upstreams reject the
`developer` message role, and `openai/gpt-oss-120b` (Harmony) accepts only
low, medium or high `reasoning_effort`.

Catalog entries are routed by `output_modalities`:

- chat models register as Pi chat models;
- `decisions` models (for example `jaredpalmer/kev-4b`) register as Pi
  classifier models, served over the System One protocol (`POST /v1/systemone`);
- embedding, transcription and image models are skipped, since no matching Pi
  API sits behind this gateway.

## Development

```bash
npm install --include=dev
npm run check    # TypeScript and the host-import allowlist
npm test         # node --test tests/*.test.mjs
```

Layout:

```
index.ts         Phala brand entry: provider ID, defaults, OAuth device login
core/            provider core: config, model catalog, attested inference routing
tests/           node:test suites
scripts/         host-import check, release versioning
stubs/           empty stand-ins for SDKs that this provider never loads
docs/            design notes (aci-verifier migration)
SOURCE.json      provenance from the original generated release
```

## Provenance and maintenance

This repository started as a release artifact generated from
[Dstack-TEE/private-ai-gateway](https://github.com/Dstack-TEE/private-ai-gateway).
That project has since retired its Pi provider in favor of `pap`, and this
repository is now the maintained Pi extension.

| Part | Owned by | How to change it |
|---|---|---|
| `index.ts`, `core/**` | this repository | Open a PR here |
| `@phala/aci-verifier` | private-ai-gateway `clients/verifier-ts`, published to npm | Bump the dependency |

The package version is in `package.json`. `SOURCE.json` records the
private-ai-gateway commit and versions of the original generated release.

## License

MIT. Dependencies keep their own licenses; `@phala/aci-verifier` is
Apache-2.0.
