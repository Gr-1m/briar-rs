use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use bramble_api::{Event, EventBus, EventListener, Subscription};

struct EventBusInner {
    next_id: AtomicU64,
    listeners: RwLock<Vec<(u64, Arc<dyn EventListener>)>>,
}

/// In-process synchronous event bus.
#[derive(Clone)]
pub struct BroadcastEventBus {
    inner: Arc<EventBusInner>,
}

impl BroadcastEventBus {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(EventBusInner {
                next_id: AtomicU64::new(1),
                listeners: RwLock::new(Vec::new()),
            }),
        }
    }
}

impl Default for BroadcastEventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus for BroadcastEventBus {
    fn subscribe(&self, listener: Arc<dyn EventListener>) -> Subscription {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        self.inner
            .listeners
            .write()
            .expect("event listener lock poisoned")
            .push((id, listener));
        let inner = Arc::clone(&self.inner);
        Subscription::new(move || {
            inner
                .listeners
                .write()
                .expect("event listener lock poisoned")
                .retain(|(listener_id, _)| *listener_id != id);
        })
    }

    fn broadcast(&self, event: Arc<dyn Event>) {
        let listeners: Vec<_> = self
            .inner
            .listeners
            .read()
            .expect("event listener lock poisoned")
            .iter()
            .map(|(_, listener)| Arc::clone(listener))
            .collect();
        for listener in listeners {
            listener.event_occurred(event.as_ref());
        }
    }
}
