use async_trait::async_trait;
#[cfg(feature = "_aws-lc-rs")]
use aws_lc_rs::{digest, hmac};
#[cfg(feature = "_ring")]
use ring::{digest, hmac};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use pgwire::{
    api::{
        auth::{
            sasl::{scram::ScramAuth, SASLState},
            AuthSource, LoginInfo, Password,
        },
        ClientInfo, DefaultClient,
    },
    error::PgWireResult,
    messages::startup::{Authentication, PasswordMessageFamily, SASLInitialResponse, SASLResponse},
};
use std::sync::Arc;
const SALTED: [u8; 32] = [7; 32];
#[derive(Debug)]
struct Source;
#[async_trait]
impl AuthSource for Source {
    async fn get_password(&self, _: &LoginInfo) -> PgWireResult<Password> {
        Ok(Password::from_salted_password(
            b"test salt".to_vec(),
            &SALTED,
        ))
    }
}
fn mac(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
        .as_ref()
        .to_vec()
}
async fn exchange() -> (ScramAuth, DefaultClient<()>, SASLState, String) {
    let auth = ScramAuth::new(Arc::new(Source));
    let mut client = DefaultClient::new("127.0.0.1:5555".parse().unwrap(), false);
    client
        .metadata_mut()
        .insert("user".into(), "fixture".into());
    let first = PasswordMessageFamily::SASLInitialResponse(SASLInitialResponse::new(
        "SCRAM-SHA-256".into(),
        Some(Bytes::from_static(b"n,,n=fixture,r=client-nonce")),
    ));
    let (reply, state) = auth
        .process_scram_message(&client, first, &SASLState::ScramClientFirstReceived)
        .await
        .unwrap();
    let Authentication::SASLContinue(data) = reply else {
        panic!("missing server first")
    };
    (
        auth,
        client,
        state,
        String::from_utf8(data.to_vec()).unwrap(),
    )
}
fn final_message(
    server_first: &str,
    nonce: &str,
    binding: &str,
    change: impl FnOnce(&mut Vec<u8>),
) -> PasswordMessageFamily {
    let without = format!("c={binding},r={nonce}");
    let transcript = format!("n=fixture,r=client-nonce,{server_first},{without}");
    let key = mac(&SALTED, b"Client Key");
    let stored = digest::digest(&digest::SHA256, &key);
    let sig = mac(stored.as_ref(), transcript.as_bytes());
    let mut proof: Vec<u8> = key.iter().zip(sig.iter()).map(|(a, b)| a ^ b).collect();
    change(&mut proof);
    PasswordMessageFamily::SASLResponse(SASLResponse::new(Bytes::from(format!(
        "{without},p={}",
        STANDARD.encode(proof)
    ))))
}
fn nonce(first: &str) -> &str {
    first.split(',').next().unwrap().strip_prefix("r=").unwrap()
}
#[tokio::test]
async fn valid_proof_and_server_signature() {
    let (auth, client, state, first) = exchange().await;
    let (reply, next) = auth
        .process_scram_message(
            &client,
            final_message(&first, nonce(&first), "biws", |_| {}),
            &state,
        )
        .await
        .unwrap();
    assert!(matches!(next, SASLState::Finished));
    let Authentication::SASLFinal(data) = reply else {
        panic!("missing server final")
    };
    let transcript = format!(
        "n=fixture,r=client-nonce,{first},c=biws,r={}",
        nonce(&first)
    );
    assert_eq!(
        data.as_ref(),
        format!(
            "v={}",
            STANDARD.encode(mac(&mac(&SALTED, b"Server Key"), transcript.as_bytes()))
        )
        .as_bytes()
    );
}
#[tokio::test]
async fn trailing_proof_bytes_rejected() {
    for len in [33, 64, 4096] {
        let (auth, client, state, first) = exchange().await;
        let msg = final_message(&first, nonce(&first), "biws", |p| p.resize(len, 0));
        assert!(
            auth.process_scram_message(&client, msg, &state)
                .await
                .is_err(),
            "accepted trailing proof bytes"
        );
    }
}
#[tokio::test]
async fn wrong_nonce_even_with_correct_password_rejected() {
    for n in ["", "client-nonce", "unrelated-nonce"] {
        let (auth, client, state, first) = exchange().await;
        let msg = final_message(&first, n, "biws", |_| {});
        assert!(
            auth.process_scram_message(&client, msg, &state)
                .await
                .is_err(),
            "accepted a nonce other than server challenge"
        );
    }
}
#[tokio::test]
async fn truncated_and_incorrect_proofs_rejected() {
    for len in [0, 1, 31, 32] {
        let (auth, client, state, first) = exchange().await;
        let msg = final_message(&first, nonce(&first), "biws", |p| {
            p.truncate(len);
            if len == 32 {
                p[0] ^= 1;
            }
        });
        assert!(auth
            .process_scram_message(&client, msg, &state)
            .await
            .is_err());
    }
}
#[tokio::test]
async fn incorrect_channel_binding_rejected() {
    let (auth, client, state, first) = exchange().await;
    let msg = final_message(&first, nonce(&first), "eSws", |_| {});
    assert!(auth
        .process_scram_message(&client, msg, &state)
        .await
        .is_err());
}
