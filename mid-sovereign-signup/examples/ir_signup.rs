//! ir_signup: instruction-count driver for the signup server's request paths,
//! through the real router in-process (no socket, no outside service).
//!
//! Forty people sign up (start, then verify with the mailed code), and each
//! then reads their record twice, fetches two attestations, updates their
//! metadata, refreshes their session and checks a username.
//!
//! Run under the measurement shim: it pins `getrandom` (codes, tokens, row
//! nonces) and the wall clock, so every run does the same work. Prints
//! work-parity anchors: statuses and an FNV over every response body.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use mid_sovereign_signup::server::{
    router, Clock, KeyDidResolver, Server, ServerConfig, ServiceIdentity, SnapshotTier, SystemClock,
};
use mid_sovereign_signup::{OsEntropy, Pepper, SignupStore, StubMailer, Tenant, TenantId};
use serde_json::{json, Value};
use tower::ServiceExt;

struct CountingTier(AtomicU64);
impl SnapshotTier for CountingTier {
    fn posture(&self) -> String {
        "ir-driver".into()
    }
    fn height(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn failures(&self) -> u64 {
        0
    }
    fn land(&self, _now: u64) -> Result<Option<u64>, String> {
        Ok(Some(self.0.fetch_add(1, Ordering::SeqCst) + 1))
    }
}

struct Fnv(u64);
impl Fnv {
    fn eat(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 ^= *b as u64;
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}

fn main() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(run());
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22).await.unwrap();
    (status, bytes.to_vec())
}

fn req(method: &str, uri: &str, bearer: Option<&str>, body: Option<Value>) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = bearer {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&v).unwrap()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

async fn run() {
    let store = SignupStore::in_memory(Pepper::from_bytes([3; 32]))
        .unwrap()
        .with_limits(mid_sovereign_signup::Limits::NONE);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut tenant = Tenant::new(
        TenantId::parse("acme").unwrap(),
        "Acme",
        vec!["https://app.acme.com".into()],
        clock.now_secs(),
        &mut OsEntropy,
    )
    .unwrap();
    tenant.members.clear();
    store.create_tenant(&tenant).unwrap();
    let mail = Arc::new(StubMailer::new());
    let server = Arc::new(Server::new(
        Arc::new(store),
        mail.clone(),
        Arc::new(ServiceIdentity::from_secret([5; 32]).unwrap()),
        Arc::new(KeyDidResolver),
        Arc::new(CountingTier(AtomicU64::new(0))),
        clock,
        ServerConfig::default(),
    ));
    let app = router(server);
    let p = |path: &str| format!("/v1/p/{}{}", tenant.public_id, path);

    let mut fnv = Fnv(0xcbf2_9ce4_8422_2325);
    let (mut ok, mut other) = (0u64, 0u64);
    let mut note = |s: StatusCode, b: &[u8], fnv: &mut Fnv| {
        if s.is_success() {
            ok += 1;
        } else {
            other += 1;
        }
        fnv.eat(&s.as_u16().to_be_bytes());
        fnv.eat(b);
    };

    for u in 0..40u32 {
        let email = format!("person{u}@example.com");
        let (s, b) = call(&app, req("POST", &p("/signup/start"), None, Some(json!({ "email": email })))).await;
        note(s, &b, &mut fnv);
        let code = mail.take().last().expect("a code was mailed").code.as_str().to_string();
        let (s, b) = call(
            &app,
            req("POST", &p("/signup/verify"), None, Some(json!({ "email": email, "code": code }))),
        )
        .await;
        note(s, &b, &mut fnv);
        let body: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
        let Some(token) = body["session"]["token"].as_str().map(str::to_string) else {
            continue;
        };
        let refresh = body["session"]["refresh"].as_str().unwrap_or("").to_string();
        for _ in 0..2 {
            let (s, b) = call(&app, req("GET", &p("/users/me"), Some(&token), None)).await;
            note(s, &b, &mut fnv);
            let (s, b) = call(&app, req("GET", &p("/attestation"), Some(&token), None)).await;
            note(s, &b, &mut fnv);
        }
        let (s, b) = call(
            &app,
            req(
                "PATCH",
                &p("/users/me"),
                Some(&token),
                Some(json!({ "metadata": { "plan": "pro", "seats": u, "region": "us-west" } })),
            ),
        )
        .await;
        note(s, &b, &mut fnv);
        let (s, b) = call(&app, req("POST", &p("/session/refresh"), None, Some(json!({ "refresh": refresh })))).await;
        note(s, &b, &mut fnv);
        let (s, b) = call(
            &app,
            req("POST", &p("/username/check"), None, Some(json!({ "username": format!("person_{u}") }))),
        )
        .await;
        note(s, &b, &mut fnv);
    }
    drop(note);
    println!("signup ok {ok} other {other} fnv {:016x}", fnv.0);
}
