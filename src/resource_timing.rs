//! Reports resource timing for this client's loads using browser rules. Uses measured phases
//! where available and fingerprint estimates when only a total duration was measured.

use std::time::Duration;

use serde::Deserialize;

use crate::performance_clock::{PerformanceClock, Resolution};

/// Estimated header bytes added to the encoded body size for transfer size.
const ASSUMED_HEADER_BYTES: u64 = 300;
/// The protocol this client fetches over, which resource timing reports as `nextHopProtocol`.
pub(crate) const NEXT_HOP_PROTOCOL: &str = "h2";

/// The fractions of a fetch's duration a browser reports as waiting for the first byte
/// (`request`) and receiving the body (`response`), for fetches this client times only as a
/// whole.
#[derive(Clone, Copy, Debug, Deserialize)]
pub(crate) struct Phases {
    pub request: f64,
    pub response: f64,
}

/// How the browser reports the iframe's own navigation, which this client times only from the
/// request to the last byte of the document.
#[derive(Clone, Copy, Debug, Deserialize)]
pub(crate) struct NavigationReporting {
    /// The fractions of the document fetch reported as waiting for the first byte (`request`)
    /// and receiving the body (`response`). The rest precedes `requestStart`. iOS Safari reports
    /// the whole fetch as receiving, with `requestStart` and `responseStart` at zero.
    #[serde(flatten)]
    pub phases: Phases,
    /// The time from the document's last byte to the end of its load event, which ends the
    /// navigation entry's `duration`.
    pub load_ms: f64,
}

/// Settings from the fingerprint's `resource_timing` section. Estimate fetch phases when this
/// client measures only total duration.
#[derive(Clone, Copy, Debug, Deserialize)]
pub(crate) struct Reporting {
    /// The phases of a script, image or POST.
    pub phases: Phases,
    /// The iframe's document navigation.
    pub navigation: NavigationReporting,
    /// How long after a measured fetch starts the browser reports its `requestStart`, at most
    /// the time measured before the response.
    pub request_lead_ms: f64,
    /// Whether a cross-origin script that allows timing also reports its sizes.
    pub sizes_exposed: bool,
}

/// One fetch, as the browser's resource timing would report it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct ResourceMeasurement {
    /// Total fetch duration, in milliseconds.
    pub duration: f64,
    /// `responseStart - requestStart`.
    pub request: f64,
    /// `responseEnd - responseStart`.
    pub response: f64,
    pub transfer_size: u64,
    pub body_size: u64,
}

impl ResourceMeasurement {
    /// Estimates the `phases` and header overhead from the measured duration and body size.
    #[must_use]
    pub(crate) fn estimated(duration: f64, body_size: u64, phases: Phases) -> Self {
        Self {
            duration,
            request: duration * phases.request,
            response: duration * phases.response,
            transfer_size: body_size + ASSUMED_HEADER_BYTES,
            body_size,
        }
    }

    /// Builds a restricted entry for a cross-origin fetch without `Timing-Allow-Origin`.
    /// Request and response start times are zero, so the reported response interval runs from
    /// zero to `end`. Omits sizes.
    #[must_use]
    pub(crate) fn restricted(duration: f64, end: f64) -> Self {
        Self {
            duration,
            request: 0.0,
            response: end,
            transfer_size: 0,
            body_size: 0,
        }
    }
}

/// A load the session made, timed as resource timing reports it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct LoadTiming {
    pub url: String,
    /// When it was sent, in whole epoch milliseconds as `Date.now()` reads it.
    pub started_ms: i64,
    /// The part of the send time below a millisecond, which `started_ms` drops.
    pub started_sub_ms: f64,
    pub duration_ms: f64,
    pub waiting_ms: f64,
    pub receiving_ms: f64,
    pub body_bytes: u64,
}

impl LoadTiming {
    #[must_use]
    pub(crate) fn ended_ms(&self) -> f64 {
        self.started_ms as f64 + self.duration_ms
    }

    /// Returns timing for this load using its measured phases.
    #[must_use]
    pub(crate) fn measurement(&self) -> ResourceMeasurement {
        ResourceMeasurement {
            duration: self.duration_ms,
            request: self.waiting_ms,
            response: self.receiving_ms,
            transfer_size: self.body_bytes + ASSUMED_HEADER_BYTES,
            body_size: self.body_bytes,
        }
    }
}

/// A load's resource timing entry as the iframe reports it. Times are in milliseconds from the
/// iframe's time origin, read at its clock's resolution.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Reported {
    pub name: String,
    pub start: f64,
    pub request_start: f64,
    pub response_start: f64,
    pub response_end: f64,
    /// `responseEnd - startTime`, or for a navigation the end of its load event.
    pub duration: f64,
    pub transfer_size: u64,
    pub body_size: u64,
}

/// Reports the iframe's loads on its own performance clock.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timeline {
    /// The iframe's navigation start, in epoch milliseconds.
    pub origin_ms: i64,
    clock: PerformanceClock,
    reporting: Reporting,
}

impl Timeline {
    #[must_use]
    pub(crate) fn new(origin_ms: i64, resolution: Resolution, reporting: Reporting) -> Self {
        Self {
            origin_ms,
            clock: PerformanceClock::from_epoch_origin(origin_ms, resolution),
            reporting,
        }
    }

    /// The reported time `elapsed_ms` after the time origin.
    #[must_use]
    pub(crate) fn at(&self, elapsed_ms: f64) -> f64 {
        let elapsed = Duration::from_secs_f64(elapsed_ms.max(0.0) / 1000.0);
        self.clock.after(elapsed)
    }

    /// The reported time of `epoch_ms`.
    #[must_use]
    pub(crate) fn stamp(&self, epoch_ms: f64) -> f64 {
        self.at(epoch_ms - self.origin_ms as f64)
    }

    /// Reports a fetch with measured phases. The browser starts the request shortly after the
    /// fetch, within the time measured before the response.
    #[must_use]
    pub(crate) fn resource(&self, load: &LoadTiming) -> Reported {
        let started = load.started_ms as f64 + load.started_sub_ms;
        let lead = self
            .reporting
            .request_lead_ms
            .clamp(0.0, load.waiting_ms.max(0.0));
        let (start, ended) = (self.stamp(started), self.stamp(started + load.duration_ms));
        Reported {
            name: load.url.clone(),
            start,
            request_start: self.stamp(started + lead),
            response_start: self.stamp(started + load.waiting_ms),
            response_end: ended,
            duration: ended - start,
            transfer_size: load.body_bytes + ASSUMED_HEADER_BYTES,
            body_size: load.body_bytes,
        }
    }

    /// Reports the iframe's navigation, `document`, which starts at the time origin. This client
    /// measures the fetch through the document's last byte, which the browser reports as
    /// `responseEnd`.
    #[must_use]
    pub(crate) fn navigation(&self, document: &LoadTiming) -> Reported {
        let navigation = self.reporting.navigation;
        let fetched = document.duration_ms;
        let response_start = fetched * (1.0 - navigation.phases.response);
        let request_start = response_start - fetched * navigation.phases.request;
        Reported {
            name: document.url.clone(),
            start: 0.0,
            request_start: self.at(request_start),
            response_start: self.at(response_start),
            response_end: self.at(fetched),
            duration: self.at(fetched + navigation.load_ms),
            transfer_size: document.body_bytes + ASSUMED_HEADER_BYTES,
            body_size: document.body_bytes,
        }
    }
}
