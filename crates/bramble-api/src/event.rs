use std::any::Any;
use std::sync::Arc;

/// Marker trait for events that can cross the core event bus.
pub trait Event: Any + Send + Sync {
    fn as_any(&self) -> &dyn Any;
}

impl<T: Any + Send + Sync> Event for T {
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Receives events from an [`EventBus`].
pub trait EventListener: Send + Sync {
    fn event_occurred(&self, event: &dyn Event);
}

/// A subscription that removes its listener when dropped or unsubscribed.
pub struct Subscription {
    unsubscribe: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl Subscription {
    pub fn new(unsubscribe: impl FnOnce() + Send + Sync + 'static) -> Self {
        Self {
            unsubscribe: Some(Box::new(unsubscribe)),
        }
    }

    pub fn unsubscribe(mut self) {
        if let Some(unsubscribe) = self.unsubscribe.take() {
            unsubscribe();
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(unsubscribe) = self.unsubscribe.take() {
            unsubscribe();
        }
    }
}

/// Thread-safe event bus contract.
pub trait EventBus: Send + Sync {
    fn subscribe(&self, listener: Arc<dyn EventListener>) -> Subscription;
    fn broadcast(&self, event: Arc<dyn Event>);
}
