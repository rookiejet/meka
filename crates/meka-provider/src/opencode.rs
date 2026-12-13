//! The OpenCode Go gateway: the request facts its endpoints require, and the usage endpoint
//! `meka account usage` reads.
//!
//! One place for every fact Meka sends to or reads from `opencode.ai`, so the three backends that
//! reach it cannot drift. The session header is the product's own requirement, enforced by its
//! gateway, so it is a constant here rather than a config key.

use meka_base::error::{MekaError, Result};

use crate::{AccountUsage, Attribution, UsageWindow};

/// The two wire facts an OpenCode Go backend carries that its generic protocol sibling does not.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Gateway {
    /// The header every inference request must carry: a stable per-conversation id, so the gateway
    /// can route and prompt-cache the session.
    pub(crate) session_header: &'static str,
    /// The user agent every request carries: Meka's own name, not a generic HTTP library's.
    pub(crate) user_agent: &'static str,
}

impl Gateway {
    /// The one gateway Meka knows: OpenCode Go.
    pub(crate) const GO: Gateway = Gateway {
        session_header: "x-opencode-session",
        user_agent: concat!("meka/", env!("CARGO_PKG_VERSION")),
    };
}

/// Stamp the configured request headers and the gateway's own facts onto `request`.
///
/// Nothing is removed: a generic backend passes `None` and sends exactly what it sent before
/// the gateway existed. A gateway request without an `attribution.session_id` is refused rather
/// than sent bare, since the gateway requires the header on every inference request. Configured
/// headers are added here rather than
/// at each builder, so every wire the gateway rides takes the same path to the request. Each one
/// is appended rather than merged, so a name the builder also writes goes out beside its value
/// instead of replacing it; a configured name may never be one the builder writes, which the
/// config door refuses before a request is built.
pub(crate) fn apply_request_headers(
    mut request: reqwest::RequestBuilder,
    attribution: &Attribution,
    gateway: Option<Gateway>,
    headers: &reqwest::header::HeaderMap,
) -> Result<reqwest::RequestBuilder> {
    for (name, value) in headers {
        request = request.header(name.clone(), value.clone());
    }
    let Some(gateway) = gateway else {
        return Ok(request);
    };
    let Some(session_id) = attribution.session_id else {
        return Err(MekaError::Provider(format!(
            "an OpenCode Go request needs the session id in `{}`; none is recorded for this turn",
            gateway.session_header
        )));
    };
    Ok(request
        .header(gateway.session_header, session_id.to_string())
        .header(reqwest::header::USER_AGENT, gateway.user_agent))
}

/// Fetch an OpenCode Go account's usage: the three dollar-budget windows the subscription has.
///
/// The same API key the inference requests carry; a missing or expired key is the endpoint's
/// 401/403, surfaced like any other provider HTTP error. `url` is the full usage endpoint, which
/// each driver derives from the base URL it stores (the Messages driver keeps its base without a
/// trailing `/v1`, so it re-appends one here).
pub(crate) async fn fetch_usage(
    client: &reqwest::Client,
    url: String,
    api_key: &str,
    gateway: Gateway,
) -> Result<AccountUsage> {
    let response = client
        .get(url)
        .header("Authorization", meka_base::text::bearer(api_key))
        .header(reqwest::header::USER_AGENT, gateway.user_agent)
        .send()
        .await
        .map_err(|error| {
            meka_base::error::provider_transport_error(
                "opencode usage request failed",
                &error,
                None,
            )
        })?;
    let status = response.status();
    let body = meka_base::error::read_whole_reply(
        response,
        None,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .map_err(|error| {
        MekaError::Provider(format!(
            "failed to read the OpenCode Go usage response: {error}"
        ))
    })?;
    if !status.is_success() {
        return Err(meka_base::error::provider_http_error(
            status,
            &body,
            None,
            meka_base::error::ProviderRequest::Auxiliary,
            None,
        ));
    }
    serde_json::from_str::<UsageWire>(&body)
        .map(UsageWire::into_account_usage)
        .map_err(|error| MekaError::Provider(format!("invalid OpenCode Go usage JSON: {error}")))
}

/// One usage window as OpenCode reports it: how much of a dollar-budget window is spent, and when
/// the window resets. The `status` field is not modeled: a `rate-limited` status is exactly what a
/// 100% `percent` says, and the reset time is what a user acts on.
#[derive(Debug, serde::Deserialize)]
struct WindowWire {
    /// Percent of the window's dollar limit consumed.
    percent: f64,
    /// When the window resets, RFC 3339.
    #[serde(rename = "resetsAt")]
    resets_at: String,
}

/// The `GET /zen/go/v1/usage` body: the three windows the Go subscription is metered on.
#[derive(Debug, serde::Deserialize)]
struct UsageWire {
    usage: UsageWindowsWire,
}

#[derive(Debug, serde::Deserialize)]
struct UsageWindowsWire {
    rolling: WindowWire,
    weekly: WindowWire,
    monthly: WindowWire,
}

impl UsageWire {
    fn into_account_usage(self) -> AccountUsage {
        let window = |label: &str, wire: WindowWire| UsageWindow {
            label: label.to_string(),
            used_percent: wire.percent,
            // Unparseable reset times degrade to `None`, never an error: the percentage is the
            // number a user acts on, and a wrong reset only misplaces the countdown.
            resets_at: chrono::DateTime::parse_from_rfc3339(&wire.resets_at)
                .ok()
                .map(|when| when.timestamp()),
        };
        AccountUsage {
            windows: vec![
                window("5-hour (rolling)", self.usage.rolling),
                window("Weekly", self.usage.weekly),
                window("Monthly", self.usage.monthly),
            ],
            extra_usage: None,
            note: None,
        }
    }
}

/// A mock endpoint that captures the head of the one request it receives, lowercased, and refuses
/// it with a 400: the request is the point of the tests that use it, not an answer.
#[cfg(test)]
pub(crate) async fn mock_endpoint_capturing_the_head()
-> (std::net::SocketAddr, tokio::sync::oneshot::Receiver<String>) {
    mock_endpoint_answering(
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await
}

/// A mock endpoint that answers `response` and captures the head of the one request it receives,
/// lowercased. Shared by the driver tests that assert what an OpenCode Go request carries, and by
/// the usage-fetch tests, which need a real answer.
#[cfg(test)]
pub(crate) async fn mock_endpoint_answering(
    response: &'static str,
) -> (std::net::SocketAddr, tokio::sync::oneshot::Receiver<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a mock endpoint");
    let local = listener.local_addr().expect("local addr");
    let (head_sender, head_receiver) = tokio::sync::oneshot::channel::<String>();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut buffer = Vec::with_capacity(4096);
        loop {
            let mut chunk = [0u8; 2048];
            let read = match socket.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            buffer.extend_from_slice(&chunk[..read]);
            if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let end = buffer
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap_or(buffer.len());
        let head = String::from_utf8_lossy(&buffer[..end]).to_ascii_lowercase();
        if socket.write_all(response.as_bytes()).await.is_err() {
            return;
        }
        if socket.shutdown().await.is_err() {
            return;
        }
        if head_sender.send(head).is_err() {
            tracing::debug!("the test dropped its receiver before the head arrived");
        }
    });
    (local, head_receiver)
}

#[cfg(test)]
mod tests;
