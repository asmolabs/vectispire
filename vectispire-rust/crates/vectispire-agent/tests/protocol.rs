//! The hello against a fake control plane: what is sent, and how each answer is read.

#![allow(clippy::expect_used)]

use axum::Json;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use vectispire_agent::config::AgentConfig;
use vectispire_agent::protocol::{Client, Hello, ProtocolError};

async fn serve(status: StatusCode, answer: Value) -> (String, Arc<Mutex<Vec<(HeaderMap, Value)>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = seen.clone();
    let app = axum::Router::new().route(
        "/api/v1/agent/hello",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let recorded = recorded.clone();
            let answer = answer.clone();
            async move {
                recorded.lock().expect("lock").push((headers, body));
                (status, Json(answer))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    (format!("http://{address}"), seen)
}

fn client(url: &str) -> Client {
    let vars = [
        ("VECTISPIRE_AGENT_URL", url.to_owned()),
        ("VECTISPIRE_AGENT_TOKEN", "agent-key".to_owned()),
    ];
    let config = AgentConfig::from_lookup(
        &|n| vars.iter().find(|(k, _)| *k == n).map(|(_, v)| v.clone()),
        &|_| None,
    )
    .expect("config");
    Client::new(&config).expect("client")
}

fn hello() -> Hello<'static> {
    Hello {
        contract_version: "1".into(),
        hostname: "h",
        platform: "linux",
        scanner_engine: "none",
        sealing_public_key: "",
        version: "1.0.0",
    }
}

#[tokio::test]
async fn the_hello_carries_the_contract_and_the_bearer() {
    let (url, seen) = serve(
        StatusCode::OK,
        json!({"id": "a", "name": "agent", "maxConcurrent": 2, "contractVersion": "1"}),
    )
    .await;
    let identity = client(&url).hello(&hello()).await.expect("accepted");
    assert_eq!(identity.max_concurrent, 2);
    let (headers, body) = seen.lock().expect("lock")[0].clone();
    assert_eq!(headers["authorization"], "Bearer agent-key");
    assert_eq!(body["contract_version"], "1");
}

#[tokio::test]
async fn a_contract_mismatch_and_a_refused_token_are_named() {
    let (url, _) = serve(StatusCode::CONFLICT, json!({"detail": "Update the agent."})).await;
    assert!(
        matches!(client(&url).hello(&hello()).await, Err(ProtocolError::ContractMismatch(d)) if d == "Update the agent.")
    );
    let (url, _) = serve(StatusCode::UNAUTHORIZED, json!({})).await;
    assert!(matches!(
        client(&url).hello(&hello()).await,
        Err(ProtocolError::Unauthorized)
    ));
}
