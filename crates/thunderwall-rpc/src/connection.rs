//! Connection policies shared by the RPC service and the L2 client.

use std::time::Duration;

/// Bounded exponential delay for reconnecting a telemetry stream or reverse tunnel.
#[derive(Debug)]
pub struct ReconnectBackoff(Duration);

impl Default for ReconnectBackoff {
    fn default() -> Self {
        Self(Duration::from_millis(250))
    }
}

impl ReconnectBackoff {
    /// Current delay, for diagnostics before a retry.
    pub const fn delay(&self) -> Duration {
        self.0
    }

    /// Returns the delay for this retry and prepares the next one.
    pub fn next_delay(&mut self) -> Duration {
        let delay = self.0;
        self.0 = (delay * 2).min(Duration::from_secs(5));
        delay
    }

    /// Start a new retry sequence after a successful connection.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// HTTP/1 request limits for the metrics and webhook listeners.
#[cfg(feature = "http1")]
pub mod http1 {
    use super::Duration;
    use hyper::server::conn::http1::Builder;
    use hyper_util::rt::TokioTimer;

    /// Time allowed for each request read phase (headers, then body when applicable).
    pub const READ_TIMEOUT: Duration = Duration::from_secs(5);

    /// Serve one request per connection with a bounded header buffer and read deadline.
    pub fn single_request() -> Builder {
        let mut builder = Builder::new();
        builder
            .max_buf_size(8 * 1024)
            .header_read_timeout(READ_TIMEOUT)
            .timer(TokioTimer::new())
            .keep_alive(false);
        builder
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_delays_double_until_capped_and_reset_on_success() {
        let mut retry = ReconnectBackoff::default();
        for ms in [250, 500, 1_000, 2_000, 4_000, 5_000, 5_000] {
            let delay = retry.delay();
            assert_eq!(retry.next_delay(), delay);
            assert_eq!(delay, Duration::from_millis(ms));
        }
        retry.reset();
        assert_eq!(retry.next_delay(), Duration::from_millis(250));
    }
}
