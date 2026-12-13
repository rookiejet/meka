use uuid::Uuid;

use super::*;

#[test]
fn session_header_rides_the_attribution_and_user_agent_always_rides() {
    let session_id = Uuid::new_v4();
    let request = apply_request_headers(
        reqwest::Client::new().post("http://localhost/chat/completions"),
        &Attribution {
            session_id: Some(session_id),
            ..Default::default()
        },
        Some(Gateway::GO),
        &reqwest::header::HeaderMap::new(),
    )
    .expect("a sessioned turn applies")
    .build()
    .expect("the request should build");
    let headers = request.headers();
    assert!(
        headers
            .get("x-opencode-session")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value == session_id.to_string().as_str()),
        "the request must carry the session under the gateway's header name"
    );
    assert!(
        headers
            .get(reqwest::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ua| ua.starts_with("meka/"))
    );
}

#[test]
fn a_turn_without_a_session_is_refused_rather_than_sent_bare() {
    let refused = apply_request_headers(
        reqwest::Client::new().post("http://localhost/chat/completions"),
        &Attribution::default(),
        Some(Gateway::GO),
        &reqwest::header::HeaderMap::new(),
    )
    .expect_err("no session, no send");
    assert!(
        refused.to_string().contains("x-opencode-session"),
        "{refused}"
    );
}

#[test]
fn a_generic_backend_adds_nothing() {
    let request = apply_request_headers(
        reqwest::Client::new().post("http://localhost/chat/completions"),
        &Attribution::default(),
        None,
        &reqwest::header::HeaderMap::new(),
    )
    .expect("a generic backend applies")
    .build()
    .expect("the request should build");
    let headers = request.headers();
    assert!(headers.get("x-opencode-session").is_none());
    assert!(headers.get(reqwest::header::USER_AGENT).is_none());
}

#[test]
fn usage_windows_map_name_percent_and_reset() {
    let wire: UsageWire = serde_json::from_str(
        r#"{"usage":{
            "rolling":{"status":"ok","percent":41.5,"resetsAt":"2026-09-15T17:00:00.000000+00:00"},
            "weekly":{"status":"ok","percent":12.0,"resetsAt":"2026-09-20T00:00:00+00:00"},
            "monthly":{"status":"rate-limited","percent":100.0,"resetsAt":"2026-09-30T23:59:59+00:00"}
        }}"#,
    )
    .expect("the wire shape should parse");
    let usage = wire.into_account_usage();
    assert_eq!(usage.windows.len(), 3);
    assert_eq!(usage.windows[0].label, "5-hour (rolling)");
    assert_eq!(usage.windows[0].used_percent, 41.5);
    assert_eq!(usage.windows[1].label, "Weekly");
    assert_eq!(usage.windows[1].used_percent, 12.0);
    assert_eq!(usage.windows[2].label, "Monthly");
    assert_eq!(usage.windows[2].used_percent, 100.0);
    assert_eq!(
        usage.windows[0].resets_at,
        chrono::DateTime::parse_from_rfc3339("2026-09-15T17:00:00.000000+00:00")
            .map(|when| when.timestamp())
            .ok()
    );
    assert!(usage.extra_usage.is_none());
    assert!(usage.note.is_none());
}

#[test]
fn an_unparseable_reset_time_degrades_to_none() {
    let wire: UsageWire = serde_json::from_str(
        r#"{"usage":{
            "rolling":{"status":"ok","percent":1.0,"resetsAt":"not-a-date"},
            "weekly":{"status":"ok","percent":2.0,"resetsAt":"2026-09-20T00:00:00+00:00"},
            "monthly":{"status":"ok","percent":3.0,"resetsAt":"2026-09-30T23:59:59+00:00"}
        }}"#,
    )
    .expect("the wire shape should parse");
    let usage = wire.into_account_usage();
    assert_eq!(usage.windows[0].resets_at, None);
    assert_eq!(usage.windows[0].used_percent, 1.0);
}

/// The usage GET carries the inference key and Meka's user agent, and nothing else: the
/// endpoint is account-level, so there is no session to name.
#[tokio::test]
async fn fetch_usage_reads_the_windows_over_the_bearer_key() {
    let (local, head_receiver) = mock_endpoint_answering(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n\
         {\"usage\":{\
         \"rolling\":{\"status\":\"ok\",\"percent\":41.5,\"resetsAt\":\"2026-09-15T17:00:00.000000+00:00\"},\
         \"weekly\":{\"status\":\"ok\",\"percent\":12.0,\"resetsAt\":\"2026-09-20T00:00:00+00:00\"},\
         \"monthly\":{\"status\":\"rate-limited\",\"percent\":100.0,\"resetsAt\":\"2026-09-30T23:59:59+00:00\"}}}",
    )
    .await;
    let usage = fetch_usage(
        &reqwest::Client::new(),
        format!("http://{local}/usage"),
        "test-key",
        Gateway::GO,
    )
    .await
    .expect("the usage should fetch");
    assert_eq!(usage.windows[0].label, "5-hour (rolling)");
    assert_eq!(usage.windows[0].used_percent, 41.5);
    assert_eq!(usage.windows[1].used_percent, 12.0);
    assert_eq!(usage.windows[2].used_percent, 100.0);
    let head = head_receiver.await.expect("the mock saw the request");
    assert!(
        head.lines()
            .any(|line| line == "authorization: bearer test-key"),
        "the usage request must carry the inference key; head:\n{head}"
    );
    assert!(
        head.lines()
            .any(|line| line.starts_with("user-agent: meka/")),
        "the usage request must carry meka's user agent; head:\n{head}"
    );
    assert!(
        !head.contains("x-opencode-session"),
        "the usage request is account-level and must not name a session; head:\n{head}"
    );
}

/// A 403 (no active subscription) surfaces as an error rather than an empty usage.
#[tokio::test]
async fn a_refused_usage_fetch_is_an_error() {
    let (local, _head_receiver) = mock_endpoint_answering(
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    let result = fetch_usage(
        &reqwest::Client::new(),
        format!("http://{local}/usage"),
        "test-key",
        Gateway::GO,
    )
    .await;
    assert!(result.is_err(), "a 403 must not read as empty usage");
}
