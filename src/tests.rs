//! Native tests: the real dispatch against a fake host
//! (`peckboard_plugin_sdk::host::mock`), plus checks on `manifest.json`.

use super::*;
use peckboard_plugin_sdk::host::mock;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

const BOOTSTRAP: &str = "pk_bootstrap_0123456789";

/// What the fake host holds and saw.
#[derive(Default)]
struct Fake {
    settings: HashMap<String, serde_json::Value>,
    /// Host functions that answer with a capability denial.
    denied: BTreeSet<&'static str>,
    calls: Vec<(String, serde_json::Value)>,
}

fn fake(setup: impl FnOnce(&mut Fake)) -> Rc<RefCell<Fake>> {
    let state = Rc::new(RefCell::new(Fake::default()));
    setup(&mut state.borrow_mut());
    let s = state.clone();
    mock::set(move |name, input| {
        let req: serde_json::Value = serde_json::from_str(input).unwrap();
        let mut f = s.borrow_mut();
        f.calls.push((name.to_string(), req.clone()));
        if f.denied.contains(name) {
            return Err(format!("denied: capability for '{name}' is not granted"));
        }
        let reply = match name {
            "get_plugin_setting" => {
                let v = f.settings.get(req["key"].as_str().unwrap()).cloned();
                serde_json::json!({ "value": v })
            }
            "set_plugin_setting" => {
                let key = req["key"].as_str().unwrap().to_string();
                assert_eq!(key, SETTING_KEYS, "the only setting the plugin writes");
                f.settings.insert(key, req["value"].clone());
                serde_json::json!({ "ok": true })
            }
            "list_projects" => serde_json::json!({ "projects": [{"id": "p1", "name": "One"}] }),
            "list_cards" => serde_json::json!({ "cards": [{"id": "c1", "input": req}] }),
            "create_card" => {
                if req["project_id"] == "missing" {
                    serde_json::json!({ "error": "project not found" })
                } else {
                    serde_json::json!({ "card": {"id": "c2", "title": req["title"]} })
                }
            }
            "log" => return Ok(String::new()),
            other => panic!("unexpected host function {other}"),
        };
        Ok(reply.to_string())
    });
    state
}

/// Serve one request; returns `(status, headers, body)`.
fn call(
    method: &str,
    path: &str,
    key: Option<&str>,
    body: &str,
) -> (u16, serde_json::Value, serde_json::Value) {
    let mut headers = serde_json::Map::new();
    if let Some(k) = key {
        headers.insert("authorization".into(), format!("Bearer {k}").into());
    }
    let payload = serde_json::json!({
        "method": method, "path": path, "query": "", "headers": headers, "body": body,
    });
    let out: serde_json::Value =
        serde_json::from_str(&dispatch_hook("http.request.before", &payload.to_string())).unwrap();
    assert_eq!(out["verdict"], "allow", "{out}");
    let p = &out["payload"];
    (
        p["status"].as_u64().unwrap() as u16,
        p["headers"].clone(),
        p["body"].clone(),
    )
}

fn with_bootstrap(f: &mut Fake) {
    f.settings
        .insert(SETTING_BOOTSTRAP.into(), BOOTSTRAP.into());
}

#[test]
fn health_is_public_and_touches_no_setting() {
    let state = fake(|_| {});
    let (status, _, body) = call("GET", "/plugin-api/v1/health", None, "");
    assert_eq!(status, 200);
    assert_eq!(
        body,
        serde_json::json!({
            "status": "ok",
            "plugin": "api",
            "version": env!("CARGO_PKG_VERSION"),
        })
    );
    assert!(state.borrow().calls.is_empty(), "health made a host call");
    mock::clear();
}

#[test]
fn bootstrap_key_mints_a_scoped_key_stored_hashed() {
    let state = fake(with_bootstrap);
    assert_eq!(call("GET", "/plugin-api/v1/projects", None, "").0, 401);

    let (status, _, created) = call(
        "POST",
        "/plugin-api/v1/keys",
        Some(BOOTSTRAP),
        r#"{"label":"ci","scopes":["read"]}"#,
    );
    assert_eq!(status, 201, "{created}");
    let secret = created["key"].as_str().unwrap().to_string();
    assert!(
        secret.starts_with(KEY_PREFIX) && secret.len() == 4 + 48,
        "{secret}"
    );

    let stored = state.borrow().settings[SETTING_KEYS].clone();
    assert!(!stored.to_string().contains(&secret), "plaintext stored");
    assert_eq!(stored[0]["hash"], sha256_hex(secret.as_bytes()));
    assert!(stored[0]["created"].as_i64().unwrap() > 1_700_000_000);

    let (status, _, body) = call("GET", "/plugin-api/v1/projects", Some(&secret), "");
    assert_eq!(
        (status, body["projects"][0]["id"].as_str()),
        (200, Some("p1"))
    );
    let (status, _, _) = call(
        "POST",
        "/plugin-api/v1/cards",
        Some(&secret),
        r#"{"title":"t","project_id":"p1"}"#,
    );
    assert_eq!(status, 403, "a read key cannot write");
    assert_eq!(call("GET", "/plugin-api/v1/keys", Some(&secret), "").0, 403);

    let (status, _, health) = call("GET", "/plugin-api/v1/health", None, "");
    assert_eq!(status, 200);
    let health = health.as_object().unwrap();
    assert!(
        !health.contains_key("keys") && !health.contains_key("seeded"),
        "health discloses the key store: {health:?}"
    );
    mock::clear();
}

#[test]
fn cards_are_listed_created_and_host_errors_mapped() {
    fake(with_bootstrap);
    let (status, _, body) = call("GET", "/plugin-api/v1/cards", Some(BOOTSTRAP), "");
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = call(
        "POST",
        "/plugin-api/v1/cards",
        Some(BOOTSTRAP),
        r#"{"title":"Ship it","project_id":"p1"}"#,
    );
    assert_eq!(
        (status, body["card"]["title"].as_str()),
        (201, Some("Ship it"))
    );
    let (status, _, _) = call(
        "POST",
        "/plugin-api/v1/cards",
        Some(BOOTSTRAP),
        r#"{"title":"x","project_id":"missing"}"#,
    );
    assert_eq!(status, 404);
    let (status, _, _) = call(
        "POST",
        "/plugin-api/v1/cards",
        Some(BOOTSTRAP),
        r#"{"title":"x"}"#,
    );
    assert_eq!(status, 400);
    mock::clear();
}

#[test]
fn a_denied_capability_is_a_500_with_the_reason() {
    fake(|f| {
        with_bootstrap(f);
        f.denied.insert("create_card");
    });
    let (status, _, body) = call(
        "POST",
        "/plugin-api/v1/cards",
        Some(BOOTSTRAP),
        r#"{"title":"t","project_id":"p1"}"#,
    );
    assert_eq!(status, 500);
    assert!(body["error"].as_str().unwrap().contains("denied"), "{body}");
    mock::clear();
}

#[test]
fn an_ungranted_bootstrap_secret_is_logged_and_managed_keys_still_work() {
    let secret = "pba_existing_key_from_0x";
    let state = fake(|f| {
        f.denied.insert("get_plugin_setting");
    });
    // A denied settings read fails the key store too: a 500, not a 401.
    assert_eq!(
        call("GET", "/plugin-api/v1/projects", Some(secret), "").0,
        500
    );
    mock::clear();
    drop(state);

    // Only the secret is ungranted: the store (data written by 0.x) works.
    let stored = serde_json::json!([{
        "id": "0011223344556677", "label": "old", "scopes": ["read", "write"],
        "hash": sha256_hex(secret.as_bytes()), "prefix": "pba_exis…", "created": 1_760_000_000
    }]);
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let seen = calls.clone();
    mock::set(move |name, input| {
        seen.borrow_mut().push(name.to_string());
        let req: serde_json::Value = serde_json::from_str(input).unwrap();
        match (name, req["key"].as_str()) {
            ("get_plugin_setting", Some(SETTING_BOOTSTRAP)) => {
                Err("denied: secret setting 'bootstrap_admin_key' is not granted".into())
            }
            ("get_plugin_setting", Some(SETTING_KEYS)) => {
                Ok(serde_json::json!({ "value": stored }).to_string())
            }
            ("log", _) => {
                assert_eq!(req["level"], "warn");
                Ok(String::new())
            }
            ("list_projects", _) => Ok(r#"{"projects":[]}"#.into()),
            other => panic!("unexpected {other:?}"),
        }
    });
    assert_eq!(
        call("GET", "/plugin-api/v1/projects", Some(secret), "").0,
        200
    );
    assert_eq!(
        call("GET", "/plugin-api/v1/projects", Some(BOOTSTRAP), "").0,
        401
    );
    assert!(calls.borrow().iter().any(|n| n == "log"));
    mock::clear();
}

#[test]
fn keys_are_listed_masked_and_revoked() {
    let state = fake(with_bootstrap);
    let (_, _, created) = call(
        "POST",
        "/plugin-api/v1/keys",
        Some(BOOTSTRAP),
        r#"{"scopes":["read","admin"]}"#,
    );
    let secret = created["key"].as_str().unwrap().to_string();
    let id = created["id"].as_str().unwrap().to_string();
    let (status, _, list) = call("GET", "/plugin-api/v1/keys", Some(&secret), "");
    assert_eq!(status, 200);
    assert!(!list.to_string().contains(&secret));
    assert!(!list.to_string().contains("hash"), "{list}");
    let (status, _, _) = call(
        "DELETE",
        &format!("/plugin-api/v1/keys/{id}"),
        Some(BOOTSTRAP),
        "",
    );
    assert_eq!(status, 200);
    assert_eq!(
        call("GET", "/plugin-api/v1/projects", Some(&secret), "").0,
        401
    );
    assert_eq!(state.borrow().settings[SETTING_KEYS], serde_json::json!([]));
    mock::clear();
}

#[test]
fn preflight_page_and_assets_need_no_key() {
    fake(|_| {});
    let (status, headers, _) = call("OPTIONS", "/plugin-api/v1/keys", None, "");
    assert_eq!(status, 204);
    assert_eq!(headers["access-control-allow-origin"], "*");
    for (path, ty) in [
        ("/plugin-api/v1/admin", "text/html"),
        ("/plugin-api/v1/admin.css", "text/css"),
        ("/plugin-api/v1/admin.js", "text/javascript"),
        ("/plugin-api/v1/admin-theme.js", "text/javascript"),
    ] {
        let (status, headers, _) = call("GET", path, None, "");
        assert_eq!(status, 200, "{path}");
        assert!(
            headers["content-type"].as_str().unwrap().starts_with(ty),
            "{path}"
        );
    }
    mock::clear();
}

#[test]
fn other_hooks_are_skipped() {
    assert_eq!(dispatch_hook("timer.tick", "{}"), r#"{"verdict":"skip"}"#);
}

// ---- manifest.json ----------------------------------------------------------

const MANIFEST: &str = include_str!("../manifest.json");

fn manifest() -> serde_json::Value {
    serde_json::from_str(MANIFEST).expect("manifest.json is JSON")
}

#[test]
fn manifest_identity_capabilities_and_settings() {
    let m = manifest();
    assert_eq!(m["id"], "api");
    assert_eq!(m["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(m["concurrency"], 1);
    assert_eq!(m["hooks"], serde_json::json!(["http.request.before"]));
    assert_eq!(
        m["capabilities"],
        serde_json::json!(["settings", "secrets", "cards", "projects"])
    );
    assert_eq!(m["secrets"], serde_json::json!([SETTING_BOOTSTRAP]));
    assert!(
        m.get("network").is_none(),
        "the plugin makes no outbound requests"
    );
    let settings = m["settings"].as_array().unwrap();
    let store = settings.iter().find(|s| s["id"] == SETTING_KEYS).unwrap();
    assert_eq!(
        (&store["plugin_writable"], &store["hidden"]),
        (&serde_json::json!(true), &serde_json::json!(true))
    );
    let boot = settings
        .iter()
        .find(|s| s["id"] == SETTING_BOOTSTRAP)
        .unwrap();
    assert_eq!(boot["secret"], true);
    assert_eq!(
        m["ui"]["items"],
        serde_json::json!([{ "kind": "panel", "id": "api-keys", "title": "API Keys",
                             "path": "/plugin-api/v1/admin" }])
    );
}

#[test]
fn every_declared_route_is_served() {
    fake(with_bootstrap);
    let m = manifest();
    let routes = m["routes"]["public"].as_array().unwrap();
    assert_eq!(routes.len(), 12);
    for r in routes {
        let method = r["method"].as_str().unwrap();
        let path = r["path"]
            .as_str()
            .unwrap()
            .replace(":id", "nope")
            .replace("*rest", "keys");
        let body = if method == "POST" { "{}" } else { "" };
        let (status, _, out) = call(method, &path, Some(BOOTSTRAP), body);
        assert!(
            !(status == 404 && out["error"] == "not found"),
            "{method} {path} is declared but not dispatched"
        );
    }
    mock::clear();
}
