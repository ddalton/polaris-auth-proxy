//! Auth-injecting reverse proxy.
//!
//! Sits between a caller that authenticates with one scheme (e.g. plore, carrying an AWC/Knox JWT
//! validated by the gateway in front of this proxy) and an upstream that requires a DIFFERENT auth
//! (e.g. Apache Polaris, which wants its own OAuth2 `client_credentials` bearer token). For every
//! request it: drops the inbound `Authorization`, obtains (and caches) an upstream token via the
//! OAuth2 client-credentials grant, injects it as `Authorization: Bearer …`, and forwards the
//! request verbatim to the upstream, streaming the response back.
//!
//! It validates nothing itself — auth on the *inbound* side is the gateway's job (Knox ext-authz).
//! This proxy only translates credentials for ONE upstream; run one instance per upstream/auth pair.
//!
//! Config (env): UPSTREAM_URL, TOKEN_URL, CLIENT_ID, CLIENT_SECRET, [SCOPE], [LISTEN_ADDR].

use std::{
    env,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::Response,
    Router,
};
use serde::Deserialize;
use tokio::sync::Mutex;

struct Config {
    upstream: String,
    token_url: String,
    client_id: String,
    client_secret: String,
    scope: Option<String>,
}

struct App {
    cfg: Config,
    http: reqwest::Client,
    /// Cached upstream token + the instant it should be re-minted.
    token: Mutex<Option<(String, Instant)>>,
}

#[derive(Deserialize)]
struct TokenResp {
    access_token: String,
    #[serde(default = "default_expires")]
    expires_in: u64,
}
fn default_expires() -> u64 {
    3600
}

/// Headers we never forward (auth/host we set ourselves; hop-by-hop per RFC 7230; content-length is
/// recomputed by the client/server). Compared against the lowercase canonical header name.
const STRIP: &[&str] = &[
    "authorization",
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

impl App {
    /// A valid upstream bearer token, minted on demand and cached until shortly before expiry.
    async fn token(&self) -> Result<String, String> {
        {
            let guard = self.token.lock().await;
            if let Some((tok, exp)) = guard.as_ref() {
                if Instant::now() < *exp {
                    return Ok(tok.clone());
                }
            }
        }
        let mut form = vec![
            ("grant_type", "client_credentials".to_string()),
            ("client_id", self.cfg.client_id.clone()),
            ("client_secret", self.cfg.client_secret.clone()),
        ];
        if let Some(s) = &self.cfg.scope {
            form.push(("scope", s.clone()));
        }
        let resp = self
            .http
            .post(&self.cfg.token_url)
            .form(&form)
            .send()
            .await
            .map_err(|e| format!("token request failed: {e}"))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format!("token endpoint {status}: {}", &body[..body.len().min(200)]));
        }
        let tr: TokenResp =
            serde_json::from_str(&body).map_err(|e| format!("token parse failed: {e}"))?;
        // Re-mint 60s early (min 30s lifetime) to avoid using a token the upstream sees as expired.
        let ttl = tr.expires_in.saturating_sub(60).max(30);
        let mut guard = self.token.lock().await;
        *guard = Some((tr.access_token.clone(), Instant::now() + Duration::from_secs(ttl)));
        Ok(tr.access_token)
    }
}

/// Catch-all handler: forward any method/path to the upstream with an injected bearer token.
async fn proxy(
    State(app): State<Arc<App>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let token = match app.token().await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("upstream token error: {e}");
            return err(StatusCode::BAD_GATEWAY, format!("could not obtain upstream token: {e}"));
        }
    };

    let path_q = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let url = format!("{}{}", app.cfg.upstream.trim_end_matches('/'), path_q);

    let mut req = app.http.request(method, &url);
    for (name, value) in headers.iter() {
        if !STRIP.contains(&name.as_str()) {
            req = req.header(name.clone(), value.clone());
        }
    }
    req = req.bearer_auth(&token).body(body);

    match req.send().await {
        Ok(up) => {
            let status = up.status();
            let up_headers = up.headers().clone();
            let mut builder = Response::builder().status(status);
            for (name, value) in up_headers.iter() {
                if !STRIP.contains(&name.as_str()) {
                    builder = builder.header(name.clone(), value.clone());
                }
            }
            let bytes = up.bytes().await.unwrap_or_default();
            builder.body(axum::body::Body::from(bytes)).unwrap()
        }
        Err(e) => {
            tracing::error!("upstream request failed: {e}");
            err(StatusCode::BAD_GATEWAY, format!("upstream request failed: {e}"))
        }
    }
}

fn err(status: StatusCode, msg: String) -> Response {
    Response::builder()
        .status(status)
        .body(axum::body::Body::from(format!("polaris-auth-proxy: {msg}")))
        .unwrap()
}

fn required(key: &str) -> String {
    env::var(key).unwrap_or_else(|_| panic!("required env var {key} is not set"))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cfg = Config {
        upstream: required("UPSTREAM_URL"),
        token_url: required("TOKEN_URL"),
        client_id: required("CLIENT_ID"),
        client_secret: required("CLIENT_SECRET"),
        scope: env::var("SCOPE").ok().filter(|s| !s.is_empty()),
    };
    let listen = env::var("LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());

    // Upstream may be plain HTTP in-cluster, or HTTPS with an internal-CA cert; accept invalid certs
    // so an https upstream (Polaris behind its own TLS) doesn't require the CA in this image.
    let http = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(60))
        .build()
        .expect("build http client");

    let app = Arc::new(App { cfg, http, token: Mutex::new(None) });
    let router = Router::new().fallback(proxy).with_state(app);

    let listener = tokio::net::TcpListener::bind(&listen).await.expect("bind listener");
    tracing::info!("polaris-auth-proxy listening on {listen}");
    axum::serve(listener, router).await.expect("serve");
}
