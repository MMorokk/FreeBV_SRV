//! Calls Anthropic's Messages API with the server's key.
//!
//! The request body, reply parsing and error names come from FreeBV's
//! `freebv-ai` crate, so the server builds exactly what the app would with
//! its own key.

use std::sync::Arc;
use std::time::Duration;

use freebv_ai::anthropic::{self, API_VERSION};
use freebv_ai::stream::Accumulator;
use freebv_ai::{AiError, HttpReply, Request, Response, Usage};

/// Attempts per turn for overloads, rate limits and server errors.
const ATTEMPTS: u32 = 3;

/// Longest line of an answer's event stream.
const MAX_LINE: usize = 4 << 20;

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

/// The AI service's answer didn't arrive; never echoes the request (it
/// holds the key in a header).
fn network(e: &reqwest::Error) -> AiError {
    AiError::Network(if e.is_timeout() {
        "timed out".into()
    } else {
        "could not reach the AI service".into()
    })
}

/// One model call. Hands the answer's text to `on_text` as it is written.
/// Retried on overloads, rate limits and server errors, but not once any
/// text has been handed out. A failure comes with the tokens that were used
/// up all the same.
pub async fn stream(
    http: &reqwest::Client,
    url: &str,
    key: &str,
    req: &Request,
    mut on_text: impl FnMut(String),
) -> Result<Response, (AiError, Usage)> {
    let body = anthropic::stream_body(req).to_string();
    let mut attempt = 0;
    loop {
        attempt += 1;
        let f = match once(http, url, key, req, &body, &mut on_text).await {
            Ok(r) => return Ok(r),
            Err(f) => f,
        };
        if f.shown || !f.err.retryable() || attempt >= ATTEMPTS {
            return Err((f.err, f.usage));
        }
        let wait = f.retry_after.unwrap_or(2 << attempt).min(20);
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

/// A failed attempt.
struct Failed {
    err: AiError,
    /// Seconds the service asked to wait.
    retry_after: Option<u64>,
    /// Some text was handed out.
    shown: bool,
    usage: Usage,
}

impl Failed {
    /// Failed before an answer started.
    fn early(err: AiError, retry_after: Option<u64>) -> Self {
        Self {
            err,
            retry_after,
            shown: false,
            usage: Usage::default(),
        }
    }

    fn midway(err: AiError, acc: &Accumulator) -> Self {
        Self {
            err,
            retry_after: None,
            shown: acc.shown(),
            usage: acc.usage(),
        }
    }
}

async fn once(
    http: &reqwest::Client,
    url: &str,
    key: &str,
    req: &Request,
    body: &str,
    on_text: &mut impl FnMut(String),
) -> Result<Response, Failed> {
    let mut r = http
        .post(url)
        .header("x-api-key", key)
        .header("anthropic-version", API_VERSION)
        .header("content-type", "application/json")
        .body(body.to_owned());
    if let Some(b) = anthropic::beta(req) {
        r = r.header("anthropic-beta", b);
    }
    let mut res = r
        .send()
        .await
        .map_err(|e| Failed::early(network(&e), None))?;
    let status = res.status().as_u16();
    if !(200..300).contains(&status) {
        let retry_after = res
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        let body = res.text().await.unwrap_or_default();
        let err = anthropic::error(&HttpReply {
            status,
            body,
            retry_after,
        });
        return Err(Failed::early(err, retry_after));
    }
    let mut acc = Accumulator::new();
    let mut buf: Vec<u8> = Vec::new();
    while !acc.is_done() {
        let chunk = match res.chunk().await {
            Ok(Some(c)) => c,
            Ok(None) => break,
            Err(e) => return Err(Failed::midway(network(&e), &acc)),
        };
        let mut from = buf.len();
        buf.extend_from_slice(&chunk);
        let mut start = 0;
        while let Some(n) = buf[from..].iter().position(|b| *b == b'\n') {
            let line = String::from_utf8_lossy(&buf[start..from + n]).into_owned();
            from += n + 1;
            start = from;
            match acc.line(line.trim_end_matches('\r')) {
                Ok(Some(t)) => on_text(t),
                Ok(None) => {}
                Err(e) => return Err(Failed::midway(e, &acc)),
            }
        }
        buf.drain(..start);
        if buf.len() > MAX_LINE {
            let e = AiError::Parse("a line is too long".into());
            return Err(Failed::midway(e, &acc));
        }
    }
    let (shown, usage) = (acc.shown(), acc.usage());
    acc.finish().map_err(|err| Failed {
        err,
        retry_after: None,
        shown,
        usage,
    })
}
