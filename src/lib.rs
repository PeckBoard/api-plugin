//! Peckboard public API plugin (WebAssembly component).
//!
//! This crate compiles to a `wasm32-wasip2` component (Peckboard plugin SDK)
//! that owns a public, API-key-authenticated HTTP surface mounted by Peckboard
//! core under `/plugin-api/*`. Core does **no** authentication for that prefix
//! — this plugin owns auth (scoped API keys) and dispatch end to end.
//!
//! ## Plugin interface
//!
//! `manifest.json` (packed into the component by `peck-plugin pack`) declares
//! the hook `http.request.before`, the public routes (method + path patterns;
//! core only dispatches a request whose method and path match one), the
//! settings, the API Keys panel and the capabilities. The component exports
//! `handle`: for `http.request.before` the payload is the request and the
//! returned `Verdict::Allow` payload is the full HTTP response. There is no
//! setup or teardown, and `setup` no longer receives `config.json` values.
//!
//! ## Auth model
//!
//! Every endpoint except `GET /plugin-api/v1/health` and the admin page's
//! static files requires a valid API key, presented either as
//! `Authorization: Bearer <key>` or `X-API-Key: <key>`. A missing/unknown key
//! is `401`; a known key lacking the route's required scope (`read` / `write`
//! / `admin`) is `403`. Keys are compared in constant time and never logged.
//!
//! ## Key management (runtime, persisted)
//!
//! Keys are a *managed set* persisted in the plugin's own setting
//! [`SETTING_KEYS`] (`managed_keys`, declared `plugin_writable` and `hidden`:
//! the plugin writes it, the Settings form does not show it). Secrets are
//! stored **hashed** (SHA-256) — the plaintext is shown exactly once, on
//! create, and otherwise only as a short non-secret prefix. An unset store is
//! an empty set.
//!
//! The management surface lives under `/plugin-api/v1/keys` and requires the
//! `admin` scope (a plain `read`/`write` key cannot manage keys). The secret
//! setting [`SETTING_BOOTSTRAP`] (`bootstrap_admin_key`, set by an operator in
//! Settings) is an always-valid break-glass that grants full
//! `[read, write, admin]`, so an operator can never lock themselves out. It
//! used to come from `config.json`; components no longer read that file.
//!
//! ## Management UI page (embedded panel)
//!
//! The plugin also *serves its own* management page — a small static site of
//! HTML ([`ADMIN_HTML`]) plus three same-origin assets, the stylesheet
//! ([`ADMIN_CSS`], at `/plugin-api/v1/admin.css`), the script
//! ([`ADMIN_JS`], at `/plugin-api/v1/admin.js`) and the theme boot stamp
//! ([`ADMIN_THEME_JS`], at `/plugin-api/v1/admin-theme.js`), served at
//! `GET /plugin-api/v1/admin`. The page links the assets rather than inlining
//! them, so it loads under a strict `script-src 'self'; style-src 'self'` CSP
//! (no `'unsafe-inline'`). It is declared as a `ui.items` entry of kind
//! `panel`, so Peckboard lists it as a link in the **user dropdown menu** and
//! embeds it in a sandboxed iframe (core adds its own plugin-page CSP).
//!
//! That iframe is sandboxed **without** `allow-same-origin` and core forwards
//! no host session, so the page runs with an *opaque* origin: it cannot read
//! the host app's cookies/JWT, cannot use `localStorage`, and its `fetch`
//! calls back to `/plugin-api/*` are **cross-origin**. (The `'self'` CSP still
//! matches the page's *response-URL* origin, so the linked same-origin
//! static assets load fine — only scripting is opaque-origin.) Two
//! consequences this plugin handles: (1) every response carries permissive
//! CORS headers and an `OPTIONS /plugin-api/v1/*` catch-all answers the
//! browser's preflight ([`preflight`]); (2) the page asks the operator to
//! paste an `admin` key (or the bootstrap admin key), kept in memory only, to
//! authorize the `/plugin-api/v1/keys` calls. CORS is open (`*`) but
//! credential-free, so it cannot leak the host session — a caller still needs
//! a valid key.
//!
//! ## Host functions
//!
//! Through `peckboard_plugin_sdk::host`: `list-projects` (capability
//! `projects`), `list-cards` / `create-card` (`cards`),
//! `get-plugin-setting` / `set-plugin-setting` (`settings`; reading the
//! bootstrap key also needs `secrets`). They are generic and **not**
//! scope-aware — scope enforcement is this plugin's job. Randomness comes
//! from `wasi:random` (`getrandom`), the time from `wasi:clocks`.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use std::collections::BTreeMap;

use peckboard_plugin_sdk::host;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Scope required to read data.
const SCOPE_READ: &str = "read";
/// Scope required to mutate data.
const SCOPE_WRITE: &str = "write";
/// Scope required to manage API keys (list/create/revoke).
const SCOPE_ADMIN: &str = "admin";

/// The scopes a key may carry. Unknown scopes are rejected on create.
const KNOWN_SCOPES: &[&str] = &[SCOPE_READ, SCOPE_WRITE, SCOPE_ADMIN];

/// The self-storage setting key under which the managed key set is persisted
/// (a JSON array of [`StoredKey`]). Namespaced to this plugin by core.
const SETTING_KEYS: &str = "managed_keys";

/// Prefix on generated key secrets — "peckboard api". Purely cosmetic; helps
/// an operator recognise a Peckboard API key at a glance.
const KEY_PREFIX: &str = "pba_";

/// A managed key as persisted in its setting. The secret itself is **not**
/// stored — only its SHA-256 `hash` (hex) and a non-secret `prefix` for
/// masked display. `id` is the opaque handle used to revoke it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredKey {
    id: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    /// Hex SHA-256 of the secret. The plaintext is never persisted.
    hash: String,
    /// A short non-secret prefix of the secret, for masked display.
    #[serde(default)]
    prefix: String,
    /// Unix seconds the key was created/seeded.
    #[serde(default)]
    created: i64,
}

/// The authenticated identity a request resolved to: the scopes it may use.
struct Identity {
    scopes: Vec<String>,
}

impl Identity {
    fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}
/// The secret setting holding the break-glass admin key (written only by an
/// operator through Settings; read with capability `secrets`).
const SETTING_BOOTSTRAP: &str = "bootstrap_admin_key";

#[cfg(target_arch = "wasm32")]
mod entry {
    use peckboard_plugin_sdk::{Plugin, export_plugin};

    struct Api;

    impl Plugin for Api {
        fn handle(hook: String, payload: String) -> Result<String, String> {
            Ok(super::dispatch_hook(&hook, &payload))
        }
    }

    export_plugin!(Api);
}

/// `handle` — dispatch on hook name. Returns a `Verdict` JSON string.
fn dispatch_hook(hook: &str, payload: &str) -> String {
    match hook {
        "http.request.before" => match serde_json::from_str(payload) {
            Ok(payload) => serve_http(payload),
            Err(e) => error_response(400, format!("malformed request: {e}")),
        },
        // Any other hook: this plugin has no opinion.
        _ => serde_json::json!({ "verdict": "skip" }).to_string(),
    }
}

/// The break-glass admin key from Settings, if set and readable. An
/// ungranted secret (the operator may narrow the grant) or a failed read is
/// logged and treated as unset: managed keys keep working.
fn bootstrap_key() -> Option<String> {
    match host_get_setting(SETTING_BOOTSTRAP) {
        Ok(serde_json::Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Ok(_) => None,
        Err(e) => {
            host::log_at(
                "warn",
                &format!("api: '{SETTING_BOOTSTRAP}' could not be read, ignoring it: {e}"),
            );
            None
        }
    }
}

/// The plugin-served HTTP request (the `http.request.before` payload). Mirrors
/// core's `PluginHttpRequest` (`peckboard/src/plugin/hooks.rs`). Header keys
/// arrive lowercased.
#[derive(Debug, Default, Deserialize)]
struct HttpRequest {
    #[serde(default)]
    method: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    query: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: String,
    /// Path params core captured from the matched route pattern (e.g. the
    /// `:id` in `DELETE /plugin-api/v1/keys/:id`).
    #[serde(default)]
    params: BTreeMap<String, String>,
}

/// Serve a plugin-owned HTTP request: parse it, route on method+path,
/// enforce scoped API-key auth on everything but `/health`, and return a
/// `Verdict::Allow` carrying the HTTP response.
fn serve_http(payload: serde_json::Value) -> String {
    let req: HttpRequest = match serde_json::from_value(payload) {
        Ok(r) => r,
        Err(e) => return error_response(400, format!("malformed request: {e}")),
    };

    let method = req.method.to_ascii_uppercase();

    // CORS preflight: the admin page is embedded in a sandboxed iframe with an
    // opaque origin, so its management calls are cross-origin and arrive with
    // an `OPTIONS` preflight. Answer any preflight under our prefix uniformly,
    // before routing — no auth, no body.
    if method == "OPTIONS" {
        return preflight();
    }

    match (method.as_str(), req.path.as_str()) {
        ("GET", "/plugin-api/v1/health") => health(),
        ("GET", "/plugin-api/v1/admin") => admin_page(),
        ("GET", "/plugin-api/v1/admin.css") => admin_asset("text/css; charset=utf-8", ADMIN_CSS),
        ("GET", "/plugin-api/v1/admin.js") => {
            admin_asset("text/javascript; charset=utf-8", ADMIN_JS)
        }
        ("GET", "/plugin-api/v1/admin-theme.js") => {
            admin_asset("text/javascript; charset=utf-8", ADMIN_THEME_JS)
        }

        ("GET", "/plugin-api/v1/projects") => guard(&req, SCOPE_READ, |_| list_projects()),
        ("GET", "/plugin-api/v1/cards") => guard(&req, SCOPE_READ, list_cards),
        ("POST", "/plugin-api/v1/cards") => guard(&req, SCOPE_WRITE, create_card),

        // Key management — admin scope only.
        ("GET", "/plugin-api/v1/keys") => guard(&req, SCOPE_ADMIN, |_| list_keys()),
        ("POST", "/plugin-api/v1/keys") => guard(&req, SCOPE_ADMIN, create_key),
        ("DELETE", path) if is_key_item_path(path) => guard(&req, SCOPE_ADMIN, delete_key),

        // Core only routes declared methods/paths here, so this is defensive.
        _ => error_response(404, "not found"),
    }
}

/// Does `path` address a single managed key (`/plugin-api/v1/keys/<id>`)? Used
/// to dispatch the `DELETE /plugin-api/v1/keys/:id` route, whose dynamic
/// segment can't be matched by a literal tuple arm.
fn is_key_item_path(path: &str) -> bool {
    matches!(
        path.strip_prefix("/plugin-api/v1/keys/"),
        Some(rest) if !rest.is_empty() && !rest.contains('/')
    )
}

/// Authenticate + scope-check, then run `handler`. Centralizes the 401/403
/// policy so every protected route enforces it identically. Loads the managed
/// key set and the bootstrap key for the auth check.
fn guard(
    req: &HttpRequest,
    required_scope: &str,
    handler: impl FnOnce(&HttpRequest) -> String,
) -> String {
    let bootstrap = bootstrap_key();
    let keys = match load_keys() {
        Ok(k) => k,
        Err(e) => return error_response(500, format!("key store error: {e}")),
    };
    let identity = match authenticate(bootstrap.as_deref(), &keys, &req.headers) {
        Some(id) => id,
        None => return unauthorized(),
    };
    if !identity.has_scope(required_scope) {
        return error_response(
            403,
            format!("api key is not authorized for scope '{required_scope}'"),
        );
    }
    handler(req)
}

/// Resolve the API key a request presents, if any, to an [`Identity`].
///
/// <key>`. The `bootstrap_admin_key` setting (plaintext) is checked first and
/// <key>`. The config `bootstrap_admin_key` (plaintext) is checked first and
/// grants full `[read, write, admin]`; otherwise the presented key is hashed
/// and matched against the managed set's stored hashes. Returns `None` when
/// no key is presented or it matches nothing. Comparisons are constant time
/// and do not short-circuit across the set.
fn authenticate(
    bootstrap: Option<&str>,
    keys: &[StoredKey],
    headers: &BTreeMap<String, String>,
) -> Option<Identity> {
    let presented = presented_key(headers)?;

    // Break-glass bootstrap admin: a plaintext, always-valid full-access key.
    if let Some(admin) = bootstrap {
        let admin = admin.trim();
        if !admin.is_empty() && constant_time_eq(admin.as_bytes(), presented.as_bytes()) {
            return Some(Identity {
                scopes: vec![
                    SCOPE_READ.to_string(),
                    SCOPE_WRITE.to_string(),
                    SCOPE_ADMIN.to_string(),
                ],
            });
        }
    }

    let presented_hash = sha256_hex(presented.as_bytes());
    let presented_hash = presented_hash.as_bytes();
    let mut matched: Option<&StoredKey> = None;
    for k in keys {
        if constant_time_eq(k.hash.as_bytes(), presented_hash) {
            matched = Some(k);
        }
    }
    matched.map(|k| Identity {
        scopes: k.scopes.clone(),
    })
}

/// Extract the raw key a request presents from its headers (lowercased keys),
/// preferring `Authorization: Bearer <key>` over `X-API-Key: <key>`. Returns
/// `None` for a missing/blank value.
fn presented_key(headers: &BTreeMap<String, String>) -> Option<String> {
    if let Some(auth) = headers.get("authorization")
        && let Some((scheme, rest)) = auth.trim().split_once(' ')
        && scheme.eq_ignore_ascii_case("bearer")
        && !rest.trim().is_empty()
    {
        return Some(rest.trim().to_string());
    }
    if let Some(key) = headers.get("x-api-key") {
        let key = key.trim();
        if !key.is_empty() {
            return Some(key.to_string());
        }
    }
    None
}

/// Length-checked constant-time byte comparison. Differing lengths return
/// `false` immediately (a key's length is not a meaningful secret); equal
/// lengths are compared without an early exit so timing does not reveal how
/// many leading bytes matched.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---- Endpoint handlers ----------------------------------------------------

/// `GET /plugin-api/v1/health` — liveness, no auth.
///
/// Reports how many managed keys exist and whether the key store has been
/// written yet (`seeded`; kept for clients of the 0.x plugin, which seeded the
/// store from `config.json`). Side-effect free: an unauthenticated request
/// never triggers a write.
fn health() -> String {
    let (keys, seeded) = match host_get_setting(SETTING_KEYS) {
        Ok(serde_json::Value::Array(arr)) => (arr.len(), true),
        _ => (0, false),
    };
    ok_response(serde_json::json!({
        "status": "ok",
        "plugin": "api",
        "version": env!("CARGO_PKG_VERSION"),
        "keys": keys,
        "seeded": seeded,
    }))
}

// ---- Key management -------------------------------------------------------

/// `GET /plugin-api/v1/keys` [admin] — list managed keys. Never returns a
/// secret or its hash, only the masked prefix and metadata.
fn list_keys() -> String {
    let keys = match load_keys() {
        Ok(k) => k,
        Err(e) => return error_response(500, format!("key store error: {e}")),
    };
    let out: Vec<serde_json::Value> = keys.iter().map(stored_key_view).collect();
    ok_response(serde_json::json!({ "keys": out }))
}

/// Body of `POST /plugin-api/v1/keys`.
#[derive(Debug, Default, Deserialize)]
struct CreateKeyBody {
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
}

/// `POST /plugin-api/v1/keys` [admin] — mint a new key. Generates the secret,
/// stores only its hash, and returns the **full secret once** in the response.
fn create_key(req: &HttpRequest) -> String {
    let trimmed = req.body.trim();
    let body: CreateKeyBody = if trimmed.is_empty() {
        CreateKeyBody::default()
    } else {
        match serde_json::from_str(trimmed) {
            Ok(b) => b,
            Err(e) => return error_response(400, format!("invalid JSON body: {e}")),
        }
    };

    // Validate scopes: at least one, all known. Dedupe while preserving order.
    let mut scopes: Vec<String> = Vec::new();
    for s in &body.scopes {
        let s = s.trim();
        if !KNOWN_SCOPES.contains(&s) {
            return error_response(
                400,
                format!("unknown scope '{s}' (allowed: read, write, admin)"),
            );
        }
        if !scopes.iter().any(|e| e == s) {
            scopes.push(s.to_string());
        }
    }
    if scopes.is_empty() {
        return error_response(
            400,
            "scopes is required (one or more of read, write, admin)",
        );
    }

    let label = body
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let mut keys = match load_keys() {
        Ok(k) => k,
        Err(e) => return error_response(500, format!("key store error: {e}")),
    };

    let secret = match gen_secret() {
        Some(s) => s,
        None => return error_response(500, "failed to generate key material"),
    };
    let id = match gen_id(&keys) {
        Some(id) => id,
        None => return error_response(500, "failed to generate key id"),
    };

    let stored = StoredKey {
        id,
        label,
        scopes,
        hash: sha256_hex(secret.as_bytes()),
        prefix: mask(&secret),
        created: now_unix_secs(),
    };
    keys.push(stored.clone());
    if let Err(e) = save_keys(&keys) {
        return error_response(500, format!("failed to persist key: {e}"));
    }

    // Return the full secret exactly once, alongside the stored view.
    let mut view = stored_key_view(&stored);
    if let serde_json::Value::Object(map) = &mut view {
        map.insert("key".to_string(), serde_json::json!(secret));
    }
    response(201, view)
}

/// `DELETE /plugin-api/v1/keys/:id` [admin] — revoke a key by id.
fn delete_key(req: &HttpRequest) -> String {
    let id = req
        .params
        .get("id")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        // Fall back to parsing the path if core didn't supply the param.
        .or_else(|| {
            req.path
                .strip_prefix("/plugin-api/v1/keys/")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let id = match id {
        Some(id) => id,
        None => return error_response(400, "missing key id"),
    };

    let mut keys = match load_keys() {
        Ok(k) => k,
        Err(e) => return error_response(500, format!("key store error: {e}")),
    };
    let before = keys.len();
    keys.retain(|k| k.id != id);
    if keys.len() == before {
        return error_response(404, format!("no key with id '{id}'"));
    }
    if let Err(e) = save_keys(&keys) {
        return error_response(500, format!("failed to persist key set: {e}"));
    }
    ok_response(serde_json::json!({ "deleted": id }))
}

/// The non-secret JSON view of a managed key (no secret, no hash).
fn stored_key_view(k: &StoredKey) -> serde_json::Value {
    serde_json::json!({
        "id": k.id,
        "label": k.label,
        "scopes": k.scopes,
        "created": format_unix_utc(k.created),
        "masked": k.prefix,
    })
}

/// `GET /plugin-api/v1/projects` [read].
fn list_projects() -> String {
    match host::raw::list_projects("{}") {
        Ok(out) => host_read_response(out),
        Err(e) => error_response(500, format!("host error: {e}")),
    }
}

/// `GET /plugin-api/v1/cards?project_id=&step=` [read].
fn list_cards(req: &HttpRequest) -> String {
    let params = parse_query(&req.query);
    let mut body = serde_json::Map::new();
    if let Some(pid) = params.get("project_id") {
        body.insert("project_id".to_string(), serde_json::json!(pid));
    }
    if let Some(step) = params.get("step") {
        body.insert("step".to_string(), serde_json::json!(step));
    }
    let input = serde_json::Value::Object(body).to_string();

    match host::raw::list_cards(&input) {
        Ok(out) => host_read_response(out),
        Err(e) => error_response(500, format!("host error: {e}")),
    }
}

/// `POST /plugin-api/v1/cards` [write] — validate the JSON body, then create.
fn create_card(req: &HttpRequest) -> String {
    let body: serde_json::Value = match serde_json::from_str(req.body.trim()) {
        Ok(v @ serde_json::Value::Object(_)) => v,
        Ok(_) => return error_response(400, "request body must be a JSON object"),
        Err(e) => return error_response(400, format!("invalid JSON body: {e}")),
    };

    let title = field_str(&body, "title");
    if title.is_empty() {
        return error_response(400, "title is required");
    }
    let project_id = field_str(&body, "project_id");
    if project_id.is_empty() {
        return error_response(400, "project_id is required");
    }

    match host::raw::create_card(&body.to_string()) {
        Ok(out) => create_card_response(out),
        Err(e) => error_response(500, format!("host error: {e}")),
    }
}

/// Read a top-level string field, trimmed; `""` if absent or non-string.
fn field_str(obj: &serde_json::Value, key: &str) -> String {
    obj.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string()
}

/// Map a read host-fn result (`{"projects"|"cards": ...}` or `{"error": ...}`)
/// to an HTTP response: data → 200, error envelope → 500 (these reads take no
/// client input that could be at fault), invalid JSON → 500.
fn host_read_response(out: String) -> String {
    match serde_json::from_str::<serde_json::Value>(&out) {
        Ok(v) if v.get("error").is_some() => response(500, v),
        Ok(v) => response(200, v),
        Err(e) => error_response(500, format!("host returned invalid json: {e}")),
    }
}

/// Map `peckboard_create_card`'s result to an HTTP response: `{"card": ...}` →
/// 201; an `{"error": ...}` envelope → 404 for a missing project, else 400
/// (the errors are client-caused: bad priority/workflow/title); invalid JSON
/// → 500.
fn create_card_response(out: String) -> String {
    match serde_json::from_str::<serde_json::Value>(&out) {
        Ok(v) => {
            if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
                let status = if err.contains("not found") { 404 } else { 400 };
                error_response(status, err)
            } else {
                response(201, v)
            }
        }
        Err(e) => error_response(500, format!("host returned invalid json: {e}")),
    }
}

// ---- Query parsing --------------------------------------------------------

/// Parse a raw `a=1&b=2` query string into a map, percent- and `+`-decoding
/// keys and values. Later duplicates win. Keys without `=` map to `""`.
fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(percent_decode(k), percent_decode(v));
    }
    out
}

/// Minimal `application/x-www-form-urlencoded` decode: `+` → space and
/// `%XX` → byte; a malformed `%` escape is left verbatim. Lossy UTF-8.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push((hi * 16 + lo) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---- Key store (own settings) ----------------------------------------------

/// Load the managed key set.
///
/// Reads the [`SETTING_KEYS`] setting. A `null` (unset) value is an empty set
/// (nothing is written until a key is created); otherwise the stored JSON
/// array is parsed. Data written by the 0.x plugin is read unchanged.
fn load_keys() -> Result<Vec<StoredKey>, String> {
    let value = host_get_setting(SETTING_KEYS)?;
    if value.is_null() {
        return Ok(Vec::new());
    }
    serde_json::from_value(value).map_err(|e| format!("corrupt managed key store: {e}"))
}

/// Persist the managed key set (the setting is `plugin_writable`). With
/// `concurrency` 1 there is one instance, so this read-modify-write never
/// races another call of this plugin.
fn save_keys(keys: &[StoredKey]) -> Result<(), String> {
    let value = serde_json::to_value(keys).map_err(|e| format!("serialize key set: {e}"))?;
    host_set_setting(SETTING_KEYS, value)
}

/// Read one of this plugin's own settings; returns the inner value (or
/// `Value::Null` when unset). A denial or an `{"error": ...}` reply is `Err`.
fn host_get_setting(key: &str) -> Result<serde_json::Value, String> {
    let v = host::get_plugin_setting(&serde_json::json!({ "key": key }))?;
    Ok(v.get("value").cloned().unwrap_or(serde_json::Value::Null))
}

/// Write one of this plugin's own settings. A denial or an `{"error": ...}`
/// reply is `Err`.
fn host_set_setting(key: &str, value: serde_json::Value) -> Result<(), String> {
    host::set_plugin_setting(&serde_json::json!({ "key": key, "value": value }))?;
    Ok(())
}

// ---- Crypto / entropy / time ----------------------------------------------

/// Hex-encode bytes (lowercase).
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Hex SHA-256 of `input`.
fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex(hasher.finalize().as_slice())
}

/// A short, non-secret prefix of a secret for masked display. Takes the first
/// 8 characters and appends `…` when the secret is longer.
fn mask(secret: &str) -> String {
    let head: String = secret.chars().take(8).collect();
    if secret.chars().nth(8).is_some() {
        format!("{head}…")
    } else {
        head
    }
}

/// `n` cryptographically secure random bytes from the host (`wasi:random`),
/// or `None` if the RNG reports an error (so callers fail closed rather than
/// emit a predictable key).
fn random_bytes(n: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).ok()?;
    Some(buf)
}

/// Generate a new key secret: `pba_` + 24 random bytes (192 bits) as hex.
fn gen_secret() -> Option<String> {
    let bytes = random_bytes(24)?;
    Some(format!("{KEY_PREFIX}{}", hex(&bytes)))
}

/// Generate an opaque key id (8 random bytes, hex) not colliding with an
/// existing key. Retries a few times before giving up.
fn gen_id(existing: &[StoredKey]) -> Option<String> {
    for _ in 0..8 {
        let id = hex(&random_bytes(8)?);
        if !existing.iter().any(|k| k.id == id) {
            return Some(id);
        }
    }
    None
}

/// Current Unix time in seconds from the host's wall clock (`wasi:clocks`);
/// `0` if it reads before the epoch (`created` is display-only, so this
/// degrades to the epoch rather than failing the request).
fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Format Unix seconds as an RFC 3339 / ISO 8601 UTC string
/// (`YYYY-MM-DDTHH:MM:SSZ`). Pure date arithmetic (Howard Hinnant's
/// `civil_from_days`) so the plugin needs no date-library dependency.
fn format_unix_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (hh, mm, ss) = (rem / 3_600, (rem % 3_600) / 60, rem % 60);

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

// ---- Response helpers -----------------------------------------------------

/// Wrap an HTTP response (`status` + JSON `body`) as a `Verdict::Allow`
/// payload, the shape core's `serve_http` expects.
///
/// Every response carries `access-control-allow-origin: *` so the embedded
/// admin page (a sandboxed, opaque-origin iframe) can read it cross-origin.
/// This is safe: there are no credentials (cookies) in play, so `*` cannot
/// leak the host session — a caller still needs a valid API key.
fn response(status: u16, body: serde_json::Value) -> String {
    serde_json::json!({
        "verdict": "allow",
        "payload": {
            "status": status,
            "headers": {
                "content-type": "application/json",
                "access-control-allow-origin": "*",
            },
            "body": body,
        },
    })
    .to_string()
}

/// Answer a CORS preflight (`OPTIONS`) for the plugin-owned prefix: `204` with
/// the methods and headers the admin page's cross-origin calls use. No auth.
fn preflight() -> String {
    serde_json::json!({
        "verdict": "allow",
        "payload": {
            "status": 204,
            "headers": {
                "access-control-allow-origin": "*",
                "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
                "access-control-allow-headers": "authorization, content-type, x-api-key",
                "access-control-max-age": "600",
            },
            "body": "",
        },
    })
    .to_string()
}

/// `GET /plugin-api/v1/admin` — serve the management UI page.
///
/// No auth: the page itself holds no secrets; it asks the operator to paste an
/// `admin` key, then drives the `/plugin-api/v1/keys` endpoints. A strict CSP
/// limits it to loading its own `admin.css`/`admin.js` (`script-src 'self';
/// style-src 'self'`, no `'unsafe-inline'`) and talking only to its own origin
/// (`connect-src 'self'`) — defense in depth for an embedded page. The `'self'`
/// sources match the page's response-URL origin, so the linked same-origin
/// assets load even though the sandboxed iframe's scripting origin is opaque.
fn admin_page() -> String {
    serde_json::json!({
        "verdict": "allow",
        "payload": {
            "status": 200,
            "headers": {
                "content-type": "text/html; charset=utf-8",
                "access-control-allow-origin": "*",
                "x-content-type-options": "nosniff",
                // Core exempts /plugin-api from its own security headers, so
                // this plugin owns its page's CSP — including framing:
                // `frame-ancestors 'self'` lets Peckboard embed the page in its
                // same-origin panel iframe while forbidding any foreign framer.
                "content-security-policy":
                    "default-src 'none'; connect-src 'self'; style-src 'self'; \
                     script-src 'self'; base-uri 'none'; form-action 'none'; \
                     frame-ancestors 'self'",
            },
            "body": ADMIN_HTML,
        },
    })
    .to_string()
}

/// Serve one of the admin page's same-origin static assets (`admin.css` /
/// `admin.js`) with the given `content_type`. No auth — these hold no secrets;
/// `nosniff` keeps the browser from re-interpreting the declared type.
fn admin_asset(content_type: &str, body: &str) -> String {
    serde_json::json!({
        "verdict": "allow",
        "payload": {
            "status": 200,
            "headers": {
                "content-type": content_type,
                "access-control-allow-origin": "*",
                "x-content-type-options": "nosniff",
            },
            "body": body,
        },
    })
    .to_string()
}

/// A 200 response carrying `body`.
fn ok_response(body: serde_json::Value) -> String {
    response(200, body)
}

/// A JSON `{"error": ...}` response with the given status.
fn error_response(status: u16, message: impl std::fmt::Display) -> String {
    response(status, serde_json::json!({ "error": message.to_string() }))
}

/// A 401 with a `WWW-Authenticate` challenge. Built directly (not via
/// [`response`]) so it can carry the extra header.
fn unauthorized() -> String {
    serde_json::json!({
        "verdict": "allow",
        "payload": {
            "status": 401,
            "headers": {
                "content-type": "application/json",
                "access-control-allow-origin": "*",
                "www-authenticate": "Bearer realm=\"plugin-api\""
            },
            "body": { "error": "missing or invalid API key" },
        },
    })
    .to_string()
}

/// The management UI page markup served at `GET /plugin-api/v1/admin`.
///
/// Markup only — the stylesheet ([`ADMIN_CSS`]), script ([`ADMIN_JS`]) and
/// theme boot stamp ([`ADMIN_THEME_JS`]) are linked as same-origin assets
/// (`admin.css` / `admin.js` / `admin-theme.js`, resolved relative
/// to this page's path) rather than inlined, so the page loads under the
/// strict `script-src 'self'; style-src 'self'` CSP from [`admin_page`] with
/// no `'unsafe-inline'`. The script keeps the operator's admin key in memory
/// only (the opaque-origin iframe cannot use `localStorage`) and talks to the
/// `/plugin-api/v1/keys` endpoints to list, create (show-once secret), and
/// revoke keys.
const ADMIN_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Peckboard API Keys</title>
<script src="admin-theme.js"></script>
<link rel="stylesheet" href="admin.css">
</head>
<body>
<h1>Peckboard API Keys</h1>
<p class="sub">Manage scoped API keys for the public <code>/plugin-api</code> surface.</p>

<div class="card">
  <div class="row">
    <div>
      <label for="adminKey">Admin key</label>
      <input id="adminKey" type="password" placeholder="A key with the admin scope, or the bootstrap admin key" autocomplete="off" spellcheck="false">
    </div>
    <button id="connect" class="primary">Connect</button>
  </div>
  <p class="muted hint">Kept in memory only &mdash; re-enter it if you reload this page.</p>
  <div id="authStatus" class="status"></div>
</div>

<div id="main" class="hidden">
  <div class="card">
    <h2>Create a Key</h2>
    <div class="row">
      <div>
        <label for="label">Label (optional)</label>
        <input id="label" type="text" placeholder="e.g. CI read-only" autocomplete="off">
      </div>
    </div>
    <label class="mt10">Scopes</label>
    <div class="checks">
      <label><input type="checkbox" class="scope" value="read"> read</label>
      <label><input type="checkbox" class="scope" value="write"> write</label>
      <label><input type="checkbox" class="scope" value="admin"> admin</label>
    </div>
    <button id="create" class="primary">Create key</button>
    <div id="createStatus" class="status"></div>
    <div id="secretBox" class="secret-box hidden">
      <label>New secret &mdash; copy it now</label>
      <div class="row">
        <div><input id="secret" type="text" readonly></div>
        <button id="copy">Copy</button>
      </div>
      <p class="warn">Shown once and not retrievable again (only its hash is stored). Save it somewhere safe.</p>
    </div>
  </div>

  <div class="card">
    <div class="row row-center">
      <h2 class="h2-flush">Keys</h2>
      <button id="refresh">Refresh</button>
    </div>
    <div id="listStatus" class="status"></div>
    <div id="keysWrap"></div>
  </div>
</div>

<script src="admin.js"></script>
</body>
</html>
"##;

/// The management page's stylesheet, served verbatim at
/// `GET /plugin-api/v1/admin.css` (linked by [`ADMIN_HTML`]). All colors are
/// custom properties: light is the default, the dark palette applies via an
/// explicit `<html data-theme="dark">` stamp (see [`ADMIN_THEME_JS`]) or,
/// absent a stamp, via `prefers-color-scheme`.
const ADMIN_CSS: &str = r##":root{--bg:#f5f6f8;--panel:#ffffff;--input-bg:#ffffff;--btn-bg:#eef1f5;--border:#d7dce4;--fg:#1a1f2b;--muted:#5a6472;--accent:#2563eb;--accent-fg:#ffffff;--danger:#b42318;--danger-bg:rgba(180,35,24,.08);--ok:#1a7f37;--ok-bg:rgba(26,127,55,.08);--secret-bg:rgba(26,127,55,.05);color-scheme:light}
:root[data-theme="dark"]{--bg:#0f1115;--panel:#1a1d24;--input-bg:#0c0e12;--btn-bg:#222734;--border:#2a2f3a;--fg:#e6e9ef;--muted:#9aa3b2;--accent:#4f8cff;--accent-fg:#ffffff;--danger:#e5534b;--danger-bg:rgba(229,83,75,.15);--ok:#3fb950;--ok-bg:rgba(63,185,80,.12);--secret-bg:rgba(63,185,80,.08);color-scheme:dark}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#0f1115;--panel:#1a1d24;--input-bg:#0c0e12;--btn-bg:#222734;--border:#2a2f3a;--fg:#e6e9ef;--muted:#9aa3b2;--accent:#4f8cff;--accent-fg:#ffffff;--danger:#e5534b;--danger-bg:rgba(229,83,75,.15);--ok:#3fb950;--ok-bg:rgba(63,185,80,.12);--secret-bg:rgba(63,185,80,.08);color-scheme:dark}}
*{box-sizing:border-box}
html,body{margin:0}
body{font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg);padding:16px}
h1{font-size:18px;margin:0 0 4px}
h2{font-size:15px;margin:0 0 12px}
.sub{color:var(--muted);margin:0 0 16px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:16px}
label{display:block;font-size:12px;color:var(--muted);margin-bottom:4px}
input[type=text],input[type=password]{width:100%;padding:8px 10px;background:var(--input-bg);border:1px solid var(--border);border-radius:6px;color:var(--fg);font:inherit}
.row{display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap}
.row>div{flex:1;min-width:160px}
button{padding:8px 14px;border:1px solid var(--border);border-radius:6px;background:var(--btn-bg);color:var(--fg);font:inherit;cursor:pointer}
button.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-fg)}
button.danger{background:transparent;border-color:var(--danger);color:var(--danger)}
button:disabled{opacity:.5;cursor:not-allowed}
table{width:100%;border-collapse:collapse;margin-top:8px}
th,td{text-align:left;padding:8px;border-bottom:1px solid var(--border);font-size:13px;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.04em}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.scopes span{display:inline-block;padding:1px 6px;border:1px solid var(--border);border-radius:4px;margin-right:4px;font-size:11px}
.status{padding:8px 10px;border-radius:6px;margin-top:8px;font-size:13px;display:none}
.status.err{display:block;background:var(--danger-bg);border:1px solid var(--danger)}
.status.ok{display:block;background:var(--ok-bg);border:1px solid var(--ok)}
.checks{display:flex;gap:14px;flex-wrap:wrap;margin:4px 0 12px}
.checks label{display:flex;align-items:center;gap:6px;color:var(--fg);font-size:13px;margin:0}
.secret-box{margin-top:12px;padding:12px;border:1px dashed var(--ok);border-radius:6px;background:var(--secret-bg)}
.secret-box .warn{color:var(--muted);font-size:12px;margin:6px 0 0}
.muted{color:var(--muted)}
.hint{margin:8px 0 0;font-size:12px}
.hidden{display:none}
.empty{color:var(--muted);padding:12px 0}
.mt10{margin-top:10px}
.row-center{align-items:center}
.h2-flush{margin:0;flex:1}
"##;

/// Theme boot stamp, served at `GET /plugin-api/v1/admin-theme.js` and loaded
/// as a blocking classic script in [`ADMIN_HTML`]'s `<head>` — external, not
/// inline, because the page's CSP has no `'unsafe-inline'`; a head script
/// still runs before first paint. Copies an explicit `?theme=light|dark` from
/// the iframe URL onto `<html data-theme>`, which wins over the OS
/// `prefers-color-scheme`; with no param the media query in [`ADMIN_CSS`]
/// decides.
const ADMIN_THEME_JS: &str = r##"(function(){
  "use strict";
  var t = new URLSearchParams(location.search).get("theme");
  if (t === "dark" || t === "light") document.documentElement.dataset.theme = t;
})();
"##;

/// The management page's behaviour, served verbatim at
/// `GET /plugin-api/v1/admin.js` (loaded by [`ADMIN_HTML`]). Keeps the
/// operator's admin key in memory only and drives the `/plugin-api/v1/keys`
/// endpoints (list / create show-once secret / revoke).
const ADMIN_JS: &str = r##"(function(){
  "use strict";
  var BASE = "/plugin-api/v1";
  var adminKey = "";

  function $(id){ return document.getElementById(id); }
  function show(el){ el.classList.remove("hidden"); }
  function hide(el){ el.classList.add("hidden"); }
  function setStatus(el, msg, kind){
    el.textContent = msg || "";
    el.className = "status" + (msg ? " " + kind : "");
  }
  function esc(s){
    return String(s == null ? "" : s).replace(/[&<>"']/g, function(c){
      return {"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c];
    });
  }

  async function api(method, path, body){
    var headers = { "Authorization": "Bearer " + adminKey };
    if (body) headers["Content-Type"] = "application/json";
    var opts = { method: method, headers: headers };
    if (body) opts.body = JSON.stringify(body);
    var res, data = null;
    try {
      res = await fetch(BASE + path, opts);
    } catch (e) {
      return { status: 0, ok: false, data: null, neterr: true };
    }
    try { data = await res.json(); } catch (e) { /* e.g. 204, empty body */ }
    return { status: res.status, ok: res.ok, data: data };
  }

  function errMsg(r, fallback){
    if (r.neterr) return "Network error reaching the API.";
    if (r.data && r.data.error) return r.data.error;
    if (r.status === 401) return "Invalid admin key.";
    if (r.status === 403) return "This key lacks the admin scope.";
    return fallback || ("Request failed (" + r.status + ").");
  }

  async function connect(){
    adminKey = $("adminKey").value.trim();
    if (!adminKey){ setStatus($("authStatus"), "Enter an admin key.", "err"); return; }
    setStatus($("authStatus"), "Connecting…", "ok");
    var r = await api("GET", "/keys");
    if (!r.ok){ hide($("main")); setStatus($("authStatus"), errMsg(r), "err"); return; }
    setStatus($("authStatus"), "Connected.", "ok");
    show($("main"));
    renderKeys((r.data && r.data.keys) || []);
  }

  async function refresh(){
    var r = await api("GET", "/keys");
    if (!r.ok){ setStatus($("listStatus"), errMsg(r), "err"); return; }
    setStatus($("listStatus"), "", "");
    renderKeys((r.data && r.data.keys) || []);
  }

  function renderKeys(keys){
    var wrap = $("keysWrap");
    if (!keys.length){ wrap.innerHTML = '<div class="empty">No keys yet. Create one above.</div>'; return; }
    var rows = keys.map(function(k){
      var scopes = (k.scopes || []).map(function(s){ return '<span>' + esc(s) + '</span>'; }).join("");
      return '<tr>' +
        '<td>' + (k.label ? esc(k.label) : '<span class="muted">—</span>') + '</td>' +
        '<td class="scopes">' + (scopes || '<span class="muted">—</span>') + '</td>' +
        '<td><code>' + esc(k.masked) + '</code></td>' +
        '<td class="muted">' + esc(k.created) + '</td>' +
        '<td><button class="danger" data-id="' + esc(k.id) + '">Revoke</button></td>' +
      '</tr>';
    }).join("");
    wrap.innerHTML = '<table><thead><tr><th>Label</th><th>Scopes</th><th>Key</th><th>Created</th><th></th></tr></thead><tbody>' + rows + '</tbody></table>';
    Array.prototype.forEach.call(wrap.querySelectorAll("button[data-id]"), function(btn){
      btn.addEventListener("click", function(){ revoke(btn.getAttribute("data-id")); });
    });
  }

  async function create(){
    var label = $("label").value.trim();
    var scopes = Array.prototype.map.call(document.querySelectorAll(".scope:checked"), function(c){ return c.value; });
    if (!scopes.length){ setStatus($("createStatus"), "Select at least one scope.", "err"); return; }
    hide($("secretBox"));
    var body = { scopes: scopes };
    if (label) body.label = label;
    var r = await api("POST", "/keys", body);
    if (r.status !== 201){ setStatus($("createStatus"), errMsg(r, "Could not create key."), "err"); return; }
    setStatus($("createStatus"), "Key created.", "ok");
    $("secret").value = (r.data && r.data.key) || "";
    show($("secretBox"));
    $("label").value = "";
    Array.prototype.forEach.call(document.querySelectorAll(".scope"), function(c){ c.checked = false; });
    refresh();
  }

  async function revoke(id){
    if (!window.confirm("Revoke this key? Any client using it will immediately stop working.")) return;
    var r = await api("DELETE", "/keys/" + encodeURIComponent(id));
    if (!r.ok){ setStatus($("listStatus"), errMsg(r, "Could not revoke key."), "err"); return; }
    setStatus($("listStatus"), "Key revoked.", "ok");
    refresh();
  }

  function copySecret(){
    var input = $("secret");
    input.focus(); input.select();
    var done = function(){
      var b = $("copy"); var t = b.textContent;
      b.textContent = "Copied"; setTimeout(function(){ b.textContent = t; }, 1200);
    };
    if (navigator.clipboard && navigator.clipboard.writeText){
      navigator.clipboard.writeText(input.value).then(done, function(){
        try { document.execCommand("copy"); done(); } catch (e) {}
      });
    } else {
      try { document.execCommand("copy"); done(); } catch (e) {}
    }
  }

  document.addEventListener("DOMContentLoaded", function(){
    $("connect").addEventListener("click", connect);
    $("adminKey").addEventListener("keydown", function(e){ if (e.key === "Enter") connect(); });
    $("create").addEventListener("click", create);
    $("refresh").addEventListener("click", refresh);
    $("copy").addEventListener("click", copySecret);
  });
})();
"##;

#[cfg(test)]
mod tests;
