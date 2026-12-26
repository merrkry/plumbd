use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::sync::broadcast;

/// A bounded event subscription. A lag error reports how many events this
/// receiver missed. Use the corresponding snapshot to reconcile after a gap.
pub struct EventSubscription<T> {
    pub(crate) rx: broadcast::Receiver<T>,
    pub(crate) skipped: Arc<AtomicU64>,
}

impl<T: Clone> EventSubscription<T> {
    pub async fn recv(&mut self) -> Result<T, broadcast::error::RecvError> {
        let result = self.rx.recv().await;
        if let Err(broadcast::error::RecvError::Lagged(n)) = result {
            self.skipped.fetch_add(n, Ordering::Relaxed);
        }
        result
    }

    pub fn try_recv(&mut self) -> Result<T, broadcast::error::TryRecvError> {
        let result = self.rx.try_recv();
        if let Err(broadcast::error::TryRecvError::Lagged(n)) = result {
            self.skipped.fetch_add(n, Ordering::Relaxed);
        }
        result
    }

    pub fn is_empty(&self) -> bool {
        self.rx.is_empty()
    }
}
