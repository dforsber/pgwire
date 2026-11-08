//! Transport causality only. Real authority tests belong to the application's
//! completed SCRAM/native-session fixture; this sink creates no identity proof.
use super::*;
use crate::messages::response::CommandComplete;
use futures::{FutureExt, task::AtomicWaker};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

#[derive(Default)]
struct State {
    ready: AtomicBool,
    retired: AtomicBool,
    cancelled: AtomicBool,
    auth_calls: AtomicUsize,
    frames: AtomicUsize,
    ready_waker: AtomicWaker,
    cancel_waker: AtomicWaker,
}
struct TestSink(Arc<State>);
impl Sink<PgWireBackendMessage> for TestSink {
    type Error = std::io::Error;
    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.ready_waker.register(cx.waker());
        if self.0.ready.load(Ordering::Acquire) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
    fn start_send(self: Pin<&mut Self>, _: PgWireBackendMessage) -> Result<(), Self::Error> {
        assert!(self.0.ready.load(Ordering::Acquire));
        self.0.frames.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}
struct Guard(Arc<State>);
fn refusal() -> PgWireError {
    PgWireError::IoError(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "fixture retired",
    ))
}
#[async_trait]
impl PublicationGuard for Guard {
    async fn before_enqueue(&self, _: PublicationPoint) -> PgWireResult<()> {
        self.0.auth_calls.fetch_add(1, Ordering::AcqRel);
        tokio::task::yield_now().await;
        Ok(())
    }
    fn check_enqueue(&self, _: PublicationPoint) -> PgWireResult<()> {
        if self.0.retired.load(Ordering::Acquire) {
            Err(refusal())
        } else {
            Ok(())
        }
    }
    async fn cancelled(&self, _: PublicationPoint) -> PgWireError {
        future::poll_fn(|cx| {
            self.0.cancel_waker.register(cx.waker());
            if self.0.cancelled.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        refusal()
    }
}
fn frame() -> PgWireBackendMessage {
    PgWireBackendMessage::CommandComplete(CommandComplete::new("SELECT 1".into()))
}

#[tokio::test]
async fn sink_backpressure_precedes_original_validation_and_enqueue() {
    let state = Arc::new(State::default());
    let mut sink = TestSink(state.clone());
    let guard = Guard(state.clone());
    let send = feed_guarded(&mut sink, frame(), PublicationPoint::DataRow, Some(&guard));
    tokio::pin!(send);
    assert!(send.as_mut().now_or_never().is_none());
    assert_eq!(state.auth_calls.load(Ordering::Acquire), 0);
    state.retired.store(true, Ordering::Release);
    state.ready.store(true, Ordering::Release);
    state.ready_waker.wake();
    assert!(send.await.is_err());
    assert_eq!(state.auth_calls.load(Ordering::Acquire), 1);
    assert_eq!(state.frames.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn final_passive_check_follows_async_validation_for_every_publication_kind() {
    for point in [
        PublicationPoint::DescribeParameters,
        PublicationPoint::DescribeSchema,
        PublicationPoint::QuerySchema,
        PublicationPoint::DataRow,
        PublicationPoint::CopyData,
        PublicationPoint::QueryCompletion,
        PublicationPoint::MutationCompletion,
    ] {
        let state = Arc::new(State::default());
        state.ready.store(true, Ordering::Release);
        let mut sink = TestSink(state.clone());
        let guard = Guard(state.clone());
        let send = send_guarded(&mut sink, frame(), point, Some(&guard));
        tokio::pin!(send);
        assert!(send.as_mut().now_or_never().is_none());
        assert_eq!(state.auth_calls.load(Ordering::Acquire), 1);
        state.retired.store(true, Ordering::Release);
        assert!(send.await.is_err());
        assert_eq!(state.frames.load(Ordering::Acquire), 0);
    }
}

#[tokio::test]
async fn cancellation_wakes_blocked_transport_and_default_guard_still_sends() {
    let state = Arc::new(State::default());
    let mut sink = TestSink(state.clone());
    let guard = Guard(state.clone());
    {
        let send = send_guarded(&mut sink, frame(), PublicationPoint::DataRow, Some(&guard));
        tokio::pin!(send);
        assert!(send.as_mut().now_or_never().is_none());
        state.cancelled.store(true, Ordering::Release);
        state.cancel_waker.wake();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), send)
                .await
                .unwrap()
                .is_err()
        );
    }
    assert_eq!(state.frames.load(Ordering::Acquire), 0);
    assert_eq!(state.auth_calls.load(Ordering::Acquire), 0);
    state.ready.store(true, Ordering::Release);
    send_guarded(&mut sink, frame(), PublicationPoint::DataRow, None)
        .await
        .unwrap();
    assert_eq!(state.frames.load(Ordering::Acquire), 1);
}
