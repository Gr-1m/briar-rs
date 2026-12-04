/// Wall-clock source used by the core.
pub trait Clock: Send + Sync {
    /// Returns milliseconds since the Unix epoch.
    fn current_time_millis(&self) -> u64;
}
