use async_trait::async_trait;
#[cfg(feature = "_aws-lc-rs")]
use aws_lc_rs::{digest, hmac};
#[cfg(feature = "_ring")]
use ring::{digest, hmac};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use futures::{poll, Sink};
use pgwire::{
    api::{
        auth::{
            sasl::{scram::ScramAuth, SASLAuthStartupHandler},
            AuthSource, LoginInfo, Password, ServerParameterProvider, StartupHandler,
        },
        ClientInfo, DefaultClient, PgWireConnectionState,
    },
    error::{PgWireError, PgWireResult},
    messages::{
        response::TransactionStatus,
        startup::{
            Authentication, PasswordMessageFamily, SASLInitialResponse, SASLResponse, SecretKey,
            Startup,
        },
        PgWireBackendMessage as Back, PgWireFrontendMessage as Front, ProtocolVersion,
    },
};
use rustls_pki_types::CertificateDer;
use std::{
    collections::HashMap,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::Semaphore;
const SALTED: [u8; 32] = [7; 32];
#[derive(Debug)]
struct Source {
    gate: Semaphore,
    calls: AtomicUsize,
    active: Arc<AtomicUsize>,
    fail: bool,
}
impl Source {
    fn new(permits: usize, fail: bool) -> Arc<Self> {
        Arc::new(Self {
            gate: Semaphore::new(permits),
            calls: AtomicUsize::new(0),
            active: Arc::new(AtomicUsize::new(0)),
            fail,
        })
    }
}
struct Active(Arc<AtomicUsize>);
impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
#[async_trait]
impl AuthSource for Source {
    async fn get_password(&self, _: &LoginInfo) -> PgWireResult<Password> {
        Ok(Password::from_salted_password(
            b"test salt".to_vec(),
            &SALTED,
        ))
    }
    async fn on_scram_authenticated(&self, login: &LoginInfo) -> PgWireResult<()> {
        assert_eq!(login.user(), Some("fixture"));
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.active.fetch_add(1, Ordering::SeqCst);
        let _active = Active(self.active.clone());
        self.gate.acquire().await.unwrap().forget();
        if self.fail {
            Err(PgWireError::InvalidPassword("fixture".into()))
        } else {
            Ok(())
        }
    }
}
struct Params;
impl ServerParameterProvider for Params {
    fn server_parameters<C: ClientInfo>(&self, _: &C) -> Option<HashMap<String, String>> {
        None
    }
}
struct Client {
    inner: DefaultClient<()>,
    output: Arc<Mutex<Vec<Back>>>,
}
impl Client {
    fn new() -> Self {
        Self {
            inner: DefaultClient::new("127.0.0.1:5555".parse().unwrap(), false),
            output: Arc::new(Mutex::new(vec![])),
        }
    }
}
impl ClientInfo for Client {
    fn socket_addr(&self) -> std::net::SocketAddr {
        self.inner.socket_addr()
    }
    fn is_secure(&self) -> bool {
        self.inner.is_secure()
    }
    fn protocol_version(&self) -> ProtocolVersion {
        self.inner.protocol_version()
    }
    fn set_protocol_version(&mut self, v: ProtocolVersion) {
        self.inner.set_protocol_version(v)
    }
    fn pid_and_secret_key(&self) -> (i32, SecretKey) {
        self.inner.pid_and_secret_key()
    }
    fn set_pid_and_secret_key(&mut self, p: i32, k: SecretKey) {
        self.inner.set_pid_and_secret_key(p, k)
    }
    fn state(&self) -> PgWireConnectionState {
        self.inner.state()
    }
    fn set_state(&mut self, s: PgWireConnectionState) {
        self.inner.set_state(s)
    }
    fn transaction_status(&self) -> TransactionStatus {
        self.inner.transaction_status()
    }
    fn set_transaction_status(&mut self, s: TransactionStatus) {
        self.inner.set_transaction_status(s)
    }
    fn metadata(&self) -> &HashMap<String, String> {
        self.inner.metadata()
    }
    fn metadata_mut(&mut self) -> &mut HashMap<String, String> {
        self.inner.metadata_mut()
    }
    fn client_certificates<'a>(&self) -> Option<&[CertificateDer<'a>]> {
        None
    }
}
impl Sink<Back> for Client {
    type Error = std::io::Error;
    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn start_send(self: Pin<&mut Self>, msg: Back) -> Result<(), Self::Error> {
        self.output.lock().unwrap().push(msg);
        Ok(())
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}
async fn send(
    h: &SASLAuthStartupHandler<Params>,
    c: &mut Client,
    message: Front,
) -> PgWireResult<()> {
    tokio::time::timeout(Duration::from_secs(1), h.on_startup(c, message))
        .await
        .expect("handshake test exceeded its bounded wait")
}
fn mac(key: &[u8], msg: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), msg)
        .as_ref()
        .to_vec()
}
fn final_message(first: &str, bad: bool) -> Front {
    let nonce = first.split(',').next().unwrap().strip_prefix("r=").unwrap();
    let without = format!("c=biws,r={nonce}");
    let transcript = format!("n=fixture,r=client-nonce,{first},{without}");
    let key = mac(&SALTED, b"Client Key");
    let stored = digest::digest(&digest::SHA256, &key);
    let sig = mac(stored.as_ref(), transcript.as_bytes());
    let mut proof: Vec<u8> = key.iter().zip(sig.iter()).map(|(a, b)| a ^ b).collect();
    if bad {
        proof[0] ^= 1;
    }
    Front::PasswordMessageFamily(PasswordMessageFamily::SASLResponse(SASLResponse::new(
        Bytes::from(format!("{without},p={}", STANDARD.encode(proof))),
    )))
}
fn success_count(out: &Arc<Mutex<Vec<Back>>>) -> usize {
    out.lock()
        .unwrap()
        .iter()
        .filter(|m| {
            matches!(
                m,
                Back::Authentication(Authentication::Ok | Authentication::SASLFinal(_))
                    | Back::ReadyForQuery(_)
            )
        })
        .count()
}
async fn start(source: Arc<Source>) -> (SASLAuthStartupHandler<Params>, Client, String) {
    let h =
        SASLAuthStartupHandler::new(Arc::new(Params)).with_scram(ScramAuth::new(source.clone()));
    let mut c = Client::new();
    let mut startup = Startup::new();
    startup.parameters.insert("user".into(), "fixture".into());
    send(&h, &mut c, Front::Startup(startup)).await.unwrap();
    assert_eq!(source.calls.load(Ordering::SeqCst), 0);
    send(
        &h,
        &mut c,
        Front::PasswordMessageFamily(PasswordMessageFamily::SASLInitialResponse(
            SASLInitialResponse::new(
                "SCRAM-SHA-256".into(),
                Some(Bytes::from_static(b"n,,n=fixture,r=client-nonce")),
            ),
        )),
    )
    .await
    .unwrap();
    assert_eq!(source.calls.load(Ordering::SeqCst), 0);
    assert_eq!(success_count(&c.output), 0);
    let first = c
        .output
        .lock()
        .unwrap()
        .iter()
        .find_map(|m| {
            if let Back::Authentication(Authentication::SASLContinue(b)) = m {
                Some(String::from_utf8(b.to_vec()).unwrap())
            } else {
                None
            }
        })
        .unwrap();
    (h, c, first)
}
#[tokio::test]
async fn success_waits_for_application_completion() {
    let s = Source::new(0, false);
    let (h, mut c, first) = start(s.clone()).await;
    let out = c.output.clone();
    {
        let f = send(&h, &mut c, final_message(&first, false));
        tokio::pin!(f);
        assert!(poll!(&mut f).is_pending());
        assert_eq!(s.calls.load(Ordering::SeqCst), 1);
        assert_eq!(success_count(&out), 0);
        s.gate.add_permits(1);
        f.await.unwrap();
    }
    assert_eq!(success_count(&out), 3);
    assert!(matches!(c.state(), PgWireConnectionState::ReadyForQuery));
    assert_eq!(s.active.load(Ordering::SeqCst), 0);
    let before = out.lock().unwrap().len();
    assert!(h
        .on_startup(&mut c, final_message(&first, false))
        .await
        .is_err());
    assert_eq!(out.lock().unwrap().len(), before);
    assert_eq!(s.calls.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn application_failure_prevents_success_and_ready() {
    let s = Source::new(1, true);
    let (h, mut c, first) = start(s.clone()).await;
    assert!(h
        .on_startup(&mut c, final_message(&first, false))
        .await
        .is_err());
    assert_eq!(success_count(&c.output), 0);
    assert!(matches!(
        c.state(),
        PgWireConnectionState::AuthenticationInProgress
    ));
    assert_eq!(s.calls.load(Ordering::SeqCst), 1);
    assert_eq!(s.active.load(Ordering::SeqCst), 0);
    s.gate.add_permits(1);
    assert!(h
        .on_startup(&mut c, final_message(&first, false))
        .await
        .is_err());
    assert_eq!(s.calls.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn wrong_proof_never_calls_application_completion() {
    let s = Source::new(1, false);
    let (h, mut c, first) = start(s.clone()).await;
    assert!(h
        .on_startup(&mut c, final_message(&first, true))
        .await
        .is_err());
    assert_eq!(s.calls.load(Ordering::SeqCst), 0);
    assert_eq!(success_count(&c.output), 0);
}
#[tokio::test]
async fn cancelling_completion_does_not_publish_ready() {
    let s = Source::new(0, false);
    let (h, mut c, first) = start(s.clone()).await;
    let out = c.output.clone();
    {
        let f = send(&h, &mut c, final_message(&first, false));
        tokio::pin!(f);
        assert!(poll!(&mut f).is_pending());
        assert_eq!(s.active.load(Ordering::SeqCst), 1);
    }
    assert_eq!(s.active.load(Ordering::SeqCst), 0);
    assert_eq!(success_count(&out), 0);
    assert!(matches!(
        c.state(),
        PgWireConnectionState::AuthenticationInProgress
    ));
    // A cancelled completion is terminal for this handshake. Retrying the same
    // valid proof must not rerun application setup or publish partial authority.
    s.gate.add_permits(1);
    assert!(h
        .on_startup(&mut c, final_message(&first, false))
        .await
        .is_err());
    assert_eq!(s.calls.load(Ordering::SeqCst), 1);
    assert_eq!(success_count(&out), 0);
}
#[tokio::test]
async fn one_pending_login_does_not_block_another_connection() {
    let a = Source::new(0, false);
    let b = Source::new(1, false);
    let (ha, mut ca, fa) = start(a.clone()).await;
    let (hb, mut cb, fb) = start(b.clone()).await;
    let oa = ca.output.clone();
    {
        let pending = send(&ha, &mut ca, final_message(&fa, false));
        tokio::pin!(pending);
        assert!(poll!(&mut pending).is_pending());
        tokio::time::timeout(
            Duration::from_secs(1),
            send(&hb, &mut cb, final_message(&fb, false)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(success_count(&cb.output), 3);
        assert_eq!(success_count(&oa), 0);
        a.gate.add_permits(1);
        pending.await.unwrap();
    }
    assert_eq!(a.calls.load(Ordering::SeqCst), 1);
    assert_eq!(b.calls.load(Ordering::SeqCst), 1);
    assert_eq!(success_count(&oa), 3);
}
