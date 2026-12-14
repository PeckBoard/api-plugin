# Peckboard Public API Plugin

A self-contained WebAssembly component plugin (Peckboard plugin SDK) that gives
Peckboard a public, **API-key-authenticated** HTTP surface over its data. Core
mounts a dedicated public prefix `/plugin-api/*` that is **not** behind the
`/api/*` auth middleware; this plugin owns authentication (scoped API keys) and
dispatch for its routes end to end. Core only routes the method + path patterns
`manifest.json` declares and adds its plugin-page Content-Security-Policy.

## Endpoints

All paths are under `/plugin-api/v1`. The scope in brackets is the API-key
scope the route requires (see [Authentication](#authentication)).

| Method & path      | Scope   | Backed by (host function, capability) | Description                                         |
| ------------------ | ------- | ------------------------------------- | --------------------------------------------------- |
| `GET    /health`   | —       | none                                  | Liveness. No auth.                                  |
| `GET    /projects` | `read`  | `list-projects` (`projects`)          | List all projects.                                  |
| `GET    /cards`    | `read`  | `list-cards` (`cards`)                | List cards. Optional `?project_id=&step=` filters.  |
| `POST   /cards`    | `write` | `create-card` (`cards`)               | Create a card. JSON body (see below).               |
| `GET    /keys`     | `admin` | own settings (`settings`)             | List managed keys (masked; no secret/hash).         |
| `POST   /keys`     | `admin` | own settings (`settings`)             | Mint a key `{label?, scopes}`; returns secret once. |
| `DELETE /keys/:id` | `admin` | own settings (`settings`)             | Revoke a key by id.                                 |

`POST /cards` body — `project_id` and `title` are required; the rest are
optional and forwarded to core, which validates priority/workflow and that the
project exists (inheriting the project's workflow when none is given):

```json
{
  "project_id": "<id>",
  "title": "My card",
  "description": "",
  "priority": 1,
  "step": "backlog",
  "workflow": "<id>",
  "model": null,
  "effort": null
}
```

Status codes: `200` (read), `201` (card / key created), `400` (missing/invalid
body or scope), `401` (missing/unknown key), `403` (key lacks the route's
scope), `404` (unknown project / key id, or a path no plugin claims), `500`
(host/data error, including a host function the operator did not grant).
Bodies are JSON; errors are `{ "error": "..." }`.

### Key management

Keys are **managed at runtime** and persisted in the plugin's own setting
`managed_keys` (declared `plugin_writable` and `hidden`: the plugin writes it,
the Settings form does not show it). All three `/keys` endpoints require the
`admin` scope; a plain `read`/`write` key gets `403`.

- `GET /keys` → `{ "keys": [ { "id", "label", "scopes", "created", "masked" } ] }`.
  Secrets and their hashes are **never** returned here — only `masked` (a short
  non-secret prefix like `pba_de72…`).
- `POST /keys` with body `{ "label"?: string, "scopes": ["read"|"write"|"admin", …] }`
  → `201` with the created key view **plus** the full secret in `key`. The
  secret is shown **exactly once** — it is stored only as a SHA-256 hash, so it
  can never be retrieved again. At least one known scope is required; unknown
  scopes are `400`.
- `DELETE /keys/:id` → `200 { "deleted": "<id>" }`, or `404` if no key has that
  id. The revoked key immediately stops authenticating.

Generated secrets look like `pba_` + 48 hex chars (24 random bytes from the
host's `wasi:random`).

## Authentication

Every endpoint except `GET /health` and the admin page's static files requires
a valid API key, presented as either header:

```
Authorization: Bearer <key>
X-API-Key: <key>
```

`Authorization: Bearer` wins if both are present. A missing or unknown key is
`401`; a known key that lacks the route's required scope is `403`. The
presented key is SHA-256-hashed and compared in constant time against the
stored hashes; the plaintext is never persisted and never logged.

Scopes are explicit — a key has exactly the scopes it was granted. `admin` does
**not** imply `read`/`write`: an `admin`-only key can manage keys but cannot
call the data routes, and a `read`/`write` key cannot manage keys. The one
exception is the bootstrap admin key, which carries full `[read, write, admin]`.

## Configuration

One operator setting, in Settings → Plugins → api → Settings:

- `bootstrap_admin_key` (secret) — optional break-glass admin key. It is
  **always** valid and grants full `[read, write, admin]`, so an operator can
  always reach the `/keys` management endpoints to mint or rotate keys: paste
  it on the API Keys page, create managed keys, then clear it. It is matched as
  plaintext on every request. The plugin reads it with the `secrets`
  capability; if the operator does not grant that secret, the plugin logs it
  and ignores the bootstrap key (managed keys keep working).

**Changed in 1.0.0.** Peckboard no longer passes `config.json` to plugins.
`plugins.api.config.bootstrap_admin_key` moves to the setting above, and
`plugins.api.config.keys` no longer seeds the key store: an install that
already ran 0.x keeps its seeded keys (`managed_keys` is read unchanged); a new
install starts with no keys and an operator mints them with the bootstrap key.

## Capabilities

`manifest.json` requests:

- `settings` — read and write its own settings (writes only to
  `managed_keys`, the one `plugin_writable` setting);
- `secrets` — read `bootstrap_admin_key`;
- `projects` — `list-projects`;
- `cards` — `list-cards`, `create-card`;

plus hook `http.request.before`, the public routes above, the admin page and
assets, `OPTIONS /plugin-api/v1/*rest` (CORS preflight), and one UI panel. No
network access. `concurrency` stays 1: creating and revoking keys is a
read-modify-write of one setting.

## Management UI Page

The plugin serves its **own** management page — a small static site (HTML +
three same-origin assets) that lets an operator connect with an `admin` key and
list / create / revoke API keys from the browser:

| Method & path                       | Description                               |
| ----------------------------------- | ----------------------------------------- |
| `GET /plugin-api/v1/admin`          | The management page (HTML).               |
| `GET /plugin-api/v1/admin.css`      | Stylesheet (linked, not inlined).         |
| `GET /plugin-api/v1/admin.js`       | Script (linked, not inlined).             |
| `GET /plugin-api/v1/admin-theme.js` | Theme boot stamp (linked, not inlined).   |
| `OPTIONS /plugin-api/v1/*`          | CORS preflight catch-all (returns `204`). |

The CSS/JS are **separate routes**, not inlined, on purpose: the page sets a
strict `script-src 'self'; style-src 'self'` CSP (no `'unsafe-inline'`), so
linked same-origin assets load but inline `<script>`/`<style>` would be
blocked. Core adds its own plugin-page policy (`connect-src 'self'`, …) on top.

**Where it shows up.** `manifest.json` declares a UI item of kind `panel`:

```json
{
  "kind": "panel",
  "id": "api-keys",
  "title": "API Keys",
  "path": "/plugin-api/v1/admin"
}
```

Peckboard surfaces it as a link in the **user dropdown menu** (test id
`user-menu-plugin-api-api-keys`). Selecting it opens a modal containing a
sandboxed `<iframe>` pointed at `/plugin-api/v1/admin`. The iframe is sandboxed
**without** `allow-same-origin`, so the page runs with an opaque origin: it
cannot read the host app's session, and its `fetch` calls back to
`/plugin-api/*` are cross-origin (hence the permissive, credential-free CORS
headers + the `OPTIONS` preflight route above). The page therefore asks the
operator to **paste an `admin` key** (or the bootstrap admin key), kept in
memory only, to authorize the `/plugin-api/v1/keys` calls. The management
**endpoints** also work from any HTTP client (`curl`, etc.).

## Build

A WebAssembly component for `wasm32-wasip2`, packed with `manifest.json` by
`peck-plugin` (from the Peckboard plugin SDK):

```bash
rustup target add wasm32-wasip2   # one-time
./build.sh                        # → dist/api.wasm (build, pack, check)
```

## CI

`.github/workflows/build.yml` runs on every push and pull request:
`cargo fmt --check`, `cargo clippy` (native and `wasm32-wasip2`) with
`-D warnings`, and `cargo test`. `.github/workflows/release.yml` calls the
SDK's reusable `build-plugin.yml` on pushes to `component-port` and on `v*`
tags: it builds, packs and checks `dist/api.wasm` and, for a tag, attaches it
to the GitHub release.

## Install

From the Peckboard plugin registry (Settings → Plugins) or the Plugins screen
with `dist/api.wasm`; grant it at consent. Then:

```bash
curl http://<host>:<port>/plugin-api/v1/health
# {"status":"ok","plugin":"api","version":"1.0.1"}
```

**Changed in 1.0.1.** `/health` is public, so it no longer reports `keys` (how
many managed keys exist) or `seeded` (whether the key store was ever written).

## Tests

`cargo test` runs the real dispatch against a fake host
(`peckboard_plugin_sdk::host::mock`): auth and scopes, key minting (stored
hashed), revocation, cards and projects, a denied host function, an ungranted
bootstrap secret, 0.x key-store data, every declared route, and the manifest.
`scripts/plugin-smoke/api.json` in the Peckboard repository runs the packed
component in a scratch Peckboard.

## Repository

This crate lives in its own repo (`git@github.com:PeckBoard/api-plugin.git`),
checked out as a sibling of the peckboard repo at
`peckboard/peck-plugins/api/`. It is intentionally **outside** the peckboard
Cargo workspace and self-contained: building it touches nothing in the peckboard
repo.
