//! Optional response-lifetime checks for cancellation, deadlines and cleanup.
//! Admit authorization before query execution. These hooks must not resolve
//! policies or read credential/catalog-grant stores while results drain.
use crate::{
    error::{PgWireError, PgWireResult},
    messages::PgWireBackendMessage,
};
use async_trait::async_trait;
use futures::{future, Sink, SinkExt};
use std::{fmt::Debug, pin::Pin};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationPoint {
    DescribeParameters,
    DescribeSchema,
    QuerySchema,
    DataRow,
    CopyData,
    QueryCompletion,
    MutationCompletion,
}

#[async_trait]
pub trait PublicationGuard: Send + Sync {
    /// Local lifecycle work after transport capacity is available; no authority I/O.
    async fn before_enqueue(&self, point: PublicationPoint) -> PgWireResult<()>;
    /// Passive cancellation/deadline check. No await follows this check before
    /// start_send; never resolve or install a successor authority here.
    fn check_enqueue(&self, point: PublicationPoint) -> PgWireResult<()>;
    /// Interrupt a blocked transport waiter without requiring socket progress.
    async fn cancelled(&self, _point: PublicationPoint) -> PgWireError {
        future::pending().await
    }
}

pub async fn feed_guarded<C>(
    client: &mut C,
    message: PgWireBackendMessage,
    point: PublicationPoint,
    guard: Option<&dyn PublicationGuard>,
) -> PgWireResult<()>
where
    C: Sink<PgWireBackendMessage> + Unpin + Send,
    C::Error: Debug,
    PgWireError: From<C::Error>,
{
    if let Some(guard) = guard {
        // Exclusive &mut ownership keeps the capacity reservation valid while
        // lifecycle hooks run. No other writer can consume readiness.
        let ready = future::poll_fn(|cx| Pin::new(&mut *client).poll_ready(cx));
        tokio::select! {
            biased;
            error = guard.cancelled(point) => return Err(error),
            result = ready => result?,
        }
        guard.before_enqueue(point).await?;
        guard.check_enqueue(point)?;
        Pin::new(client).start_send(message)?;
        Ok(())
    } else {
        client.feed(message).await.map_err(PgWireError::from)
    }
}

pub async fn send_guarded<C>(
    client: &mut C,
    message: PgWireBackendMessage,
    point: PublicationPoint,
    guard: Option<&dyn PublicationGuard>,
) -> PgWireResult<()>
where
    C: Sink<PgWireBackendMessage> + Unpin + Send,
    C::Error: Debug,
    PgWireError: From<C::Error>,
{
    feed_guarded(client, message, point, guard).await?;
    if let Some(guard) = guard {
        tokio::select! {
            biased;
            error = guard.cancelled(point) => Err(error),
            result = client.flush() => result.map_err(PgWireError::from),
        }
    } else {
        client.flush().await.map_err(PgWireError::from)
    }
}

#[cfg(test)]
#[path = "publication_tests.rs"]
mod tests;
