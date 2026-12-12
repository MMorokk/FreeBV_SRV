//! Calls Anthropic's Messages API with the server's key.
//!
//! The request body, reply parsing and error names come from FreeBV's
//! `freebv-ai` crate, so the server builds exactly what the app would with
//! its own key.

use std::sync::Arc;
use std::time::Duration;

use freebv_ai::anthropic::{self, API_VERSION, FALLBACK_BETA};
use freebv_ai::{AiError, HttpReply, Request, Response};

/// Attempts per turn for overloads, rate limits and server errors.
const ATTEMPTS: u32 = 3;

/// An HTTPS client trusting the Mozilla root certificates (built in, so it
/// works in minimal containers without a system store).
pub fn http() -> Result<reqwest::Client, String> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(cfg)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(280))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("FreeBV_SRV/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())
}

/// One model call, retried on overloads and rate limits.
pub async fn send(
    http: &reqwest::Client,
    url: &str,
    key: &str,
    req: &Request,
) -> Result<Response, AiError> {
    let body = anthropic::body(req).to_string();
    let mut attempt = 0;
    loop {
        attempt += 1;
        let mut r = http
            .post(url)
            .header("x-api-key", key)
            .header("anthropic-version", API_VERSION)
            .header("content-type", "application/json")
            .body(body.clone());
        if req.model.server_fallback {
            r = r.header("anthropic-beta", FALLBACK_BETA);
        }
        let res = r.send().await.map_err(|e| {
            // Never echo the request (it holds the key in a header).
            AiError::Network(if e.is_timeout() {
                "timed out".into()
            } else {
                "could not reach the AI service".into()
            })
        })?;
        let status = res.status().as_u16();
        let retry_after = res
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        let text = res
            .text()
            .await
            .map_err(|_| AiError::Network("the answer was cut off".into()))?;
        if (200..300).contains(&status) {
            return anthropic::parse(&text);
        }
        let err = anthropic::error(&HttpReply {
            status,
            body: text,
            retry_after,
        });
        if !err.retryable() || attempt >= ATTEMPTS {
            return Err(err);
        }
        let wait = retry_after.unwrap_or(2 << attempt).min(20);
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}
