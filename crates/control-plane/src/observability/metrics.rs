//! Lock-free Prometheus latency histogram buckets shared across HTTP requests and tunnel RPCs.

use core::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Standard Prometheus HTTP/RPC latency upper bounds in seconds (`+Inf` tracked in slot `10`).
pub const LATENCY_BUCKETS_SECS: [f64; 10] =
    [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0];

const BUCKET_LABELS: [&str; 10] = [
    "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5",
];

const LATENCY_BUCKETS_MICROS: [u64; 10] = [
    5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000, 5_000_000,
];

/// Fixed-bucket lock-free histogram (`10` bounded buckets + `+Inf` overflow + `sum` + `count`).
#[derive(Debug)]
pub struct LatencyHistogram {
    slot_counts: [AtomicU64; 11],
    count: AtomicU64,
    sum_micros: AtomicU64,
}

impl LatencyHistogram {
    pub fn new() -> Self {
        Self {
            slot_counts: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            count: AtomicU64::new(0),
            sum_micros: AtomicU64::new(0),
        }
    }

    /// Records a single observation with 1 atomic increment in its exact bucket slot.
    pub fn observe(&self, elapsed: Duration) {
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let mut slot = LATENCY_BUCKETS_MICROS.len();
        for (idx, bound) in LATENCY_BUCKETS_MICROS.iter().enumerate() {
            if micros <= *bound {
                slot = idx;
                break;
            }
        }
        self.slot_counts[slot].fetch_add(1, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
    }

    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// Appends Prometheus `histogram` exposition lines (`_bucket`, `_sum`, `_count`).
    pub fn write_prometheus(&self, out: &mut String, name: &str, help: &str) {
        let _w1 = writeln!(out, "# HELP {name} {help}");
        let _w2 = writeln!(out, "# TYPE {name} histogram");

        let mut cumulative = 0_u64;
        for (idx, label) in BUCKET_LABELS.iter().enumerate() {
            cumulative = cumulative.saturating_add(self.slot_counts[idx].load(Ordering::Relaxed));
            let _wb = writeln!(out, "{name}_bucket{{le=\"{label}\"}} {cumulative}");
        }
        let inf_total = cumulative.saturating_add(self.slot_counts[10].load(Ordering::Relaxed));
        let _winf = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {inf_total}");

        let sum_secs = (self.sum_micros.load(Ordering::Relaxed) as f64) / 1_000_000.0;
        let count = self.count.load(Ordering::Relaxed);
        let _ws = writeln!(out, "{name}_sum {sum_secs:.6}");
        let _wc = writeln!(out, "{name}_count {count}");
    }
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}
