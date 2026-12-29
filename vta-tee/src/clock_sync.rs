//! Keeps a Nitro enclave's wall clock on the hypervisor's time.
//!
//! An enclave's clock is set once, when the enclave starts, and then runs
//! free: it has no network and no time service. Every attestation document
//! from `/dev/nsm` carries a millisecond `timestamp` written by the Nitro
//! hypervisor, which the parent instance cannot set. This module samples it
//! and corrects `CLOCK_REALTIME` through `adjtimex(2)`: one step at boot,
//! then the kernel's phase-locked loop, which also learns the drift rate.
//!
//! [`start`] returns only once the clock has been measured against the
//! hypervisor and is within the measurement's error bound of it. Every round
//! then reports what it measured, as one log line and as gauges.
//!
//! The document's signature is not checked: it comes from the enclave's own
//! device, so no untrusted party is in the path.
//!
//! The method follows nitro-timesync (MIT OR Apache-2.0).

// Only the Linux half calls the measurement code; elsewhere the tests do.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use ciborium::Value;

use vti_common::error::{AppError, tee_attestation_error};

const NS_PER_MS: i64 = 1_000_000;

/// Earliest timestamp accepted (2026-01-01T00:00:00Z). Anything earlier is a
/// zero or corrupt value and must never move the clock.
const MIN_TIMESTAMP_MS: u64 = 1_767_225_600_000;
/// Latest timestamp accepted (2100-01-01T00:00:00Z).
const MAX_TIMESTAMP_MS: u64 = 4_102_444_800_000;

/// After boot, a measurement bounded more loosely than this never adjusts the
/// clock: the clock is already within a few milliseconds, so it would be noise.
const MAX_UNCERTAINTY_NS: i64 = 10 * NS_PER_MS;
/// At boot the clock may be up to half a second off, so stepping it on any
/// measurement tighter than that is an improvement; later rounds tighten it.
/// A cap at the steady-state bound would refuse to boot on a host whose NSM
/// device is merely slow to sign.
const BOOT_MAX_UNCERTAINTY_NS: i64 = 100 * NS_PER_MS;
/// After boot, step only above the largest offset the kernel can slew at once.
const STEP_NS: i64 = 500 * NS_PER_MS;
/// Consecutive rounds such an offset must persist before the step.
const STEP_CONFIRM_ROUNDS: u32 = 5;

/// Hypervisor time minus enclave time, in seconds (gauge).
pub const OFFSET_SECONDS: &str = "enclave_clock_offset_seconds";
/// Bound on the error of the measured offset, in seconds (gauge).
pub const ERROR_BOUND_SECONDS: &str = "enclave_clock_error_bound_seconds";
/// The kernel's learned rate correction, in parts per million (gauge).
pub const FREQUENCY_PPM: &str = "enclave_clock_frequency_ppm";
/// Seconds since the clock was last measured (gauge), set every round whether
/// or not it measured anything, so it grows while measurement fails.
pub const MEASUREMENT_AGE_SECONDS: &str = "enclave_clock_measurement_age_seconds";
/// Times the clock was stepped (counter).
pub const STEPS_TOTAL: &str = "enclave_clock_steps_total";

/// One attestation request bracketed by two reads of the local clock.
#[derive(Debug, Clone, Copy)]
struct Sample {
    before_ns: i64,
    after_ns: i64,
    timestamp_ms: u64,
}

/// What a sample says about the local clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Measurement {
    /// Hypervisor time minus local time. Positive: the local clock is behind.
    offset_ns: i64,
    /// Bound on the error of `offset_ns`.
    uncertainty_ns: i64,
}

/// What survives from one round to the next.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct State {
    /// A round has corrected or verified the clock. Until then every round is
    /// the boot round.
    synced: bool,
    /// Consecutive measurements above `STEP_NS`.
    over_step: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// Jump the clock by this many nanoseconds.
    Step(i64),
    /// Hand this offset to the kernel's phase-locked loop.
    Slew(i64),
    /// Leave the clock alone this round.
    Hold,
}

impl Sample {
    /// The timestamp was taken somewhere inside the request, so it is compared
    /// with the request's midpoint and is off by at most half the round trip,
    /// plus half a millisecond because the timestamp is truncated.
    fn measure(&self) -> Result<Measurement, AppError> {
        if !(MIN_TIMESTAMP_MS..=MAX_TIMESTAMP_MS).contains(&self.timestamp_ms) {
            return Err(tee_attestation_error(format!(
                "implausible attestation timestamp {} ms",
                self.timestamp_ms
            )));
        }
        let round_trip_ns = self.after_ns.saturating_sub(self.before_ns);
        if round_trip_ns < 0 {
            return Err(tee_attestation_error(format!(
                "attestation round trip of {round_trip_ns} ns is unusable"
            )));
        }
        // Bounded by MAX_TIMESTAMP_MS, so neither the cast nor the product overflows.
        let hypervisor_ns = self.timestamp_ms as i64 * NS_PER_MS + NS_PER_MS / 2;
        Ok(Measurement {
            offset_ns: hypervisor_ns.saturating_sub(self.before_ns + round_trip_ns / 2),
            uncertainty_ns: round_trip_ns / 2 + NS_PER_MS / 2,
        })
    }
}

/// At boot, step whenever the offset exceeds its own error bound: nothing has
/// yet run long enough to be hurt. Later, slew; an offset too large to slew
/// is an anomaly, and is stepped only once it has persisted.
fn decide(state: State, m: Measurement) -> (Action, State) {
    let cap = if state.synced {
        MAX_UNCERTAINTY_NS
    } else {
        BOOT_MAX_UNCERTAINTY_NS
    };
    if m.uncertainty_ns > cap {
        return (Action::Hold, state);
    }
    // The part of the offset that its error bound cannot explain.
    let certain_ns = m.offset_ns.saturating_abs() - m.uncertainty_ns;
    let synced = State {
        synced: true,
        over_step: 0,
    };
    if !state.synced {
        let action = if certain_ns > 0 {
            Action::Step(m.offset_ns)
        } else {
            Action::Slew(m.offset_ns)
        };
        return (action, synced);
    }
    if certain_ns <= STEP_NS {
        return (Action::Slew(m.offset_ns), synced);
    }
    let over_step = state.over_step + 1;
    if over_step >= STEP_CONFIRM_ROUNDS {
        (Action::Step(m.offset_ns), synced)
    } else {
        let waiting = State {
            synced: true,
            over_step,
        };
        (Action::Hold, waiting)
    }
}

/// What a round did to the clock, as reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Step,
    Slew,
    Hold,
    /// The kernel refused the adjustment; the clock was only measured.
    Refused,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Outcome::Step => "step",
            Outcome::Slew => "slew",
            Outcome::Hold => "hold",
            Outcome::Refused => "refused",
        }
    }
}

/// The state a round leaves. A step the kernel refused leaves the clock where it
/// was, so the round that asked for it is still owed: at boot the clock is
/// still unverified, and later the persisting offset steps again next round
/// rather than counting its confirmation rounds from zero.
fn settle(state: State, next: State, action: Action, outcome: Outcome) -> State {
    if outcome == Outcome::Refused && matches!(action, Action::Step(_)) {
        state
    } else {
        next
    }
}

/// The kernel reports its rate correction in parts per million scaled by 2^16.
fn frequency_ppb(scaled_ppm: i64) -> i64 {
    scaled_ppm.saturating_mul(1_000) / 65_536
}

/// Report one round: the line the skew alarm is derived from, and the gauges.
///
/// `steps_total` is set, not incremented: the boot round runs before the
/// service installs its metrics recorder, and the next round's report then
/// still counts the boot step.
fn report(m: Measurement, frequency_ppb: i64, outcome: Outcome, boot: bool, steps_total: u64) {
    metrics::gauge!(OFFSET_SECONDS).set(m.offset_ns as f64 / 1e9);
    metrics::gauge!(ERROR_BOUND_SECONDS).set(m.uncertainty_ns as f64 / 1e9);
    metrics::gauge!(FREQUENCY_PPM).set(frequency_ppb as f64 / 1e3);
    metrics::gauge!(MEASUREMENT_AGE_SECONDS).set(0.0);
    metrics::counter!(STEPS_TOTAL).absolute(steps_total);
    let (offset_us, uncertainty_us) = (m.offset_ns / 1_000, m.uncertainty_ns / 1_000);
    let action = outcome.as_str();
    if outcome == Outcome::Step && !boot {
        tracing::warn!(
            offset_us,
            uncertainty_us,
            frequency_ppb,
            action,
            "enclave clock sync"
        );
    } else {
        tracing::info!(
            offset_us,
            uncertainty_us,
            frequency_ppb,
            action,
            "enclave clock sync"
        );
    }
}

/// Read `timestamp` (milliseconds since the Unix epoch) from an attestation
/// document: a COSE_Sign1 array whose third element is the CBOR payload map.
fn document_timestamp_ms(document: &[u8]) -> Result<u64, AppError> {
    let malformed = |what: &str| tee_attestation_error(format!("attestation document: {what}"));
    let envelope: Value =
        ciborium::from_reader(document).map_err(|_| malformed("not valid CBOR"))?;
    let envelope = match envelope {
        Value::Tag(_, inner) => *inner,
        other => other,
    };
    let Value::Array(parts) = envelope else {
        return Err(malformed("not a COSE_Sign1 array"));
    };
    let Some(Value::Bytes(payload)) = parts.get(2) else {
        return Err(malformed("no payload"));
    };
    let Ok(Value::Map(fields)) = ciborium::from_reader(payload.as_slice()) else {
        return Err(malformed("payload is not a map"));
    };
    fields
        .iter()
        .find_map(|(key, value)| match (key, value) {
            (Value::Text(key), Value::Integer(ms)) if key == "timestamp" => u64::try_from(*ms).ok(),
            _ => None,
        })
        .ok_or_else(|| malformed("no timestamp"))
}

/// Bring the clock onto the hypervisor's time, then keep it there from a
/// background thread. Call before anything stamps, signs or checks a time.
///
/// In a Nitro enclave this returns `Ok` only once the clock has been measured
/// and is within the measurement's error bound of the hypervisor's time; the
/// first measurement is retried every second for 30 s. Outside an enclave it
/// does nothing.
pub fn start() -> Result<(), AppError> {
    #[cfg(target_os = "linux")]
    if std::path::Path::new("/dev/nsm").exists() {
        return kernel::start();
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod kernel {
    use std::io;
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use tracing::warn;

    use super::{
        Action, MEASUREMENT_AGE_SECONDS, Measurement, Outcome, Sample, State, decide,
        document_timestamp_ms, frequency_ppb, report, settle,
    };
    use crate::nitro::request_nsm_attestation;
    use vti_common::error::AppError;

    const INTERVAL: Duration = Duration::from_secs(60);
    const BOOT_RETRY: Duration = Duration::from_secs(1);
    const BOOT_LIMIT: Duration = Duration::from_secs(30);
    const FAILURE_LOG_INTERVAL: Duration = Duration::from_secs(3600);
    /// The longest one round's requests may take. The deadline and the age
    /// gauge must not depend on the NSM ioctl returning.
    const MEASURE_TIMEOUT: Duration = Duration::from_secs(5);
    /// Requests per round; the one with the tightest bound is used.
    const SAMPLES: usize = 3;
    /// Kernel loop time constant matching `INTERVAL` (2^6 s), as ntpd pairs them.
    const PLL_TIME_CONSTANT: libc::c_long = 6;
    /// The kernel accepts at most this offset in one update.
    const MAX_SLEW_NS: i64 = 500_000_000;
    /// `STA_UNSYNC` stays set so the kernel never writes the time to an RTC.
    const STATUS: libc::c_int = libc::STA_PLL | libc::STA_UNSYNC;

    fn realtime_ns() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
    }

    fn sample() -> Result<Measurement, AppError> {
        let before_ns = realtime_ns();
        let document = request_nsm_attestation(&[], &[])?;
        let after_ns = realtime_ns();
        Sample {
            before_ns,
            after_ns,
            timestamp_ms: document_timestamp_ms(&document)?,
        }
        .measure()
    }

    fn best_sample() -> Result<Measurement, AppError> {
        let mut best = sample();
        for _ in 1..SAMPLES {
            best = match (best, sample()) {
                (Ok(a), Ok(b)) if b.uncertainty_ns < a.uncertainty_ns => Ok(b),
                (Err(_), next) => next,
                (kept, _) => kept,
            };
        }
        best
    }

    /// A request that changes nothing and reads the kernel's state.
    fn read_request() -> libc::timex {
        // SAFETY: `timex` is a plain C struct for which all-zero is valid.
        #[allow(unsafe_code)]
        unsafe {
            std::mem::zeroed()
        }
    }

    /// A request that feeds `offset_ns` to the kernel's phase-locked loop.
    fn pll_request(offset_ns: i64) -> libc::timex {
        let mut tx = read_request();
        tx.modes = libc::ADJ_OFFSET | libc::ADJ_STATUS | libc::ADJ_TIMECONST | libc::ADJ_NANO;
        tx.status = STATUS;
        tx.constant = PLL_TIME_CONSTANT;
        tx.offset = offset_ns.clamp(-MAX_SLEW_NS, MAX_SLEW_NS) as libc::c_long;
        tx
    }

    /// Apply `action` and return the kernel's rate correction, in its own unit.
    fn adjust(action: Action) -> io::Result<i64> {
        let mut tx = match action {
            Action::Hold => read_request(),
            Action::Slew(offset_ns) => pll_request(offset_ns),
            // `ADJ_SETOFFSET` adds the delta inside the kernel, so no time
            // passes between reading the clock and writing it. The zero offset
            // restarts the loop from the new time and keeps its learned rate.
            Action::Step(delta_ns) => {
                let mut tx = pll_request(0);
                tx.modes |= libc::ADJ_SETOFFSET;
                // The sub-second part must be non-negative; seconds carry the sign.
                tx.time.tv_sec = delta_ns.div_euclid(1_000_000_000) as libc::time_t;
                tx.time.tv_usec = delta_ns.rem_euclid(1_000_000_000) as libc::suseconds_t;
                tx
            }
        };
        // SAFETY: `tx` is a valid, exclusively borrowed `timex`.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::adjtimex(&mut tx) };
        // A non-negative return is the clock state, not an error.
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // `c_long` is 32 bits on some Linux targets.
        #[allow(clippy::useless_conversion)]
        Ok(i64::from(tx.freq))
    }

    /// Takes measurements on a thread of its own, so a wedged NSM ioctl costs
    /// that one thread and never the caller: [`Meter::measure`] gives up after
    /// a timeout, and asks again only once the stuck request has returned.
    struct Meter {
        requests: Sender<()>,
        results: Receiver<Result<Measurement, AppError>>,
        in_flight: bool,
    }

    impl Meter {
        fn spawn() -> Result<Self, AppError> {
            let (requests, rx) = mpsc::channel::<()>();
            let (tx, results) = mpsc::channel();
            std::thread::Builder::new()
                .name("clock-measure".into())
                .spawn(move || {
                    while rx.recv().is_ok() {
                        if tx.send(best_sample()).is_err() {
                            break;
                        }
                    }
                })
                .map_err(|e| clock_error(format!("measurement thread: {e}")))?;
            Ok(Self {
                requests,
                results,
                in_flight: false,
            })
        }

        fn measure(&mut self) -> Result<Measurement, AppError> {
            if self.in_flight {
                // A result that arrives after its round gave up is stale: the
                // clock may have been adjusted since. Discard it and ask again.
                match self.results.try_recv() {
                    Ok(_stale) => self.in_flight = false,
                    Err(TryRecvError::Empty) => {
                        return Err(clock_error(
                            "the previous attestation request has not returned",
                        ));
                    }
                    Err(TryRecvError::Disconnected) => {
                        return Err(clock_error("the measurement thread has stopped"));
                    }
                }
            }
            self.requests
                .send(())
                .map_err(|_| clock_error("the measurement thread has stopped"))?;
            self.in_flight = true;
            match self.results.recv_timeout(MEASURE_TIMEOUT) {
                Ok(result) => {
                    self.in_flight = false;
                    result
                }
                Err(RecvTimeoutError::Timeout) => Err(clock_error(format!(
                    "attestation request did not return within {MEASURE_TIMEOUT:?}"
                ))),
                Err(RecvTimeoutError::Disconnected) => {
                    Err(clock_error("the measurement thread has stopped"))
                }
            }
        }
    }

    fn clock_error(msg: impl std::fmt::Display) -> AppError {
        AppError::Internal(format!("enclave clock sync: {msg}"))
    }

    struct Sync {
        meter: Meter,
        state: State,
        measured_at: Instant,
        steps_total: u64,
        refusal_logged_at: Option<Instant>,
        failure_logged_at: Option<Instant>,
    }

    /// `true` when nothing was logged at `at` within the interval.
    fn due(at: Option<Instant>) -> bool {
        at.is_none_or(|at| at.elapsed() >= FAILURE_LOG_INTERVAL)
    }

    impl Sync {
        /// Measure, correct and report. `Err` when nothing could be measured.
        fn round(&mut self) -> Result<(), AppError> {
            let m = self.meter.measure()?;
            let boot = !self.state.synced;
            let (action, next) = decide(self.state, m);
            let (outcome, scaled_ppm) = match (adjust(action), action) {
                (Ok(scaled_ppm), Action::Step(_)) => (Outcome::Step, scaled_ppm),
                (Ok(scaled_ppm), Action::Slew(_)) => (Outcome::Slew, scaled_ppm),
                (Ok(scaled_ppm), Action::Hold) => (Outcome::Hold, scaled_ppm),
                (Err(e), _) => {
                    if due(self.refusal_logged_at) {
                        warn!(error = %e, "enclave clock sync: the kernel refused the adjustment; measuring only");
                        self.refusal_logged_at = Some(Instant::now());
                    }
                    (Outcome::Refused, adjust(Action::Hold).unwrap_or(0))
                }
            };
            self.state = settle(self.state, next, action, outcome);
            if outcome == Outcome::Step {
                self.steps_total += 1;
            }
            self.measured_at = Instant::now();
            self.failure_logged_at = None;
            report(
                m,
                frequency_ppb(scaled_ppm),
                outcome,
                boot,
                self.steps_total,
            );
            Ok(())
        }

        /// The clock keeps its learned rate; say so once, then hourly.
        fn report_failure(&mut self, e: &AppError) {
            metrics::gauge!(MEASUREMENT_AGE_SECONDS).set(self.measured_at.elapsed().as_secs_f64());
            if due(self.failure_logged_at) {
                warn!(error = %e, "enclave clock sync: no usable sample");
                self.failure_logged_at = Some(Instant::now());
            }
        }
    }

    pub(super) fn start() -> Result<(), AppError> {
        let mut sync = Sync {
            meter: Meter::spawn()?,
            state: State::default(),
            measured_at: Instant::now(),
            steps_total: 0,
            refusal_logged_at: None,
            failure_logged_at: None,
        };
        let deadline = Instant::now() + BOOT_LIMIT;
        loop {
            let failure = match sync.round() {
                Ok(()) if sync.state.synced => break,
                Ok(()) => "the clock is off or loosely measured, and was not corrected".to_string(),
                Err(e) => e.to_string(),
            };
            if Instant::now() >= deadline {
                return Err(clock_error(format!(
                    "the clock was not verified against the hypervisor within {BOOT_LIMIT:?}: {failure}"
                )));
            }
            std::thread::sleep(BOOT_RETRY);
        }
        std::thread::Builder::new()
            .name("clock-sync".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(INTERVAL);
                    if let Err(e) = sync.round() {
                        sync.report_failure(&e);
                    }
                }
            })
            .map_err(|e| clock_error(format!("sync thread: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;

    const NOW_MS: u64 = 1_800_000_000_000;
    const NOW_NS: i64 = NOW_MS as i64 * NS_PER_MS;
    const BOOT: State = State {
        synced: false,
        over_step: 0,
    };
    const SYNCED: State = State {
        synced: true,
        over_step: 0,
    };

    fn sample(before_ns: i64, round_trip_ns: i64, timestamp_ms: u64) -> Sample {
        Sample {
            before_ns,
            after_ns: before_ns + round_trip_ns,
            timestamp_ms,
        }
    }

    fn measurement(offset_ms: i64, uncertainty_ms: i64) -> Measurement {
        Measurement {
            offset_ns: offset_ms * NS_PER_MS,
            uncertainty_ns: uncertainty_ms * NS_PER_MS,
        }
    }

    fn document(payload: Value) -> Vec<u8> {
        let mut inner = Vec::new();
        ciborium::into_writer(&payload, &mut inner).expect("payload encodes");
        let envelope = Value::Array(vec![
            Value::Bytes(vec![]),
            Value::Map(vec![]),
            Value::Bytes(inner),
            Value::Bytes(vec![0; 96]),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&envelope, &mut out).expect("envelope encodes");
        out
    }

    #[test]
    fn test_measure_offset_is_taken_at_the_request_midpoint() {
        // Local clock 2 s ahead; the request takes 10 ms.
        let m = sample(NOW_NS + 2_000 * NS_PER_MS, 10 * NS_PER_MS, NOW_MS)
            .measure()
            .expect("valid sample");
        assert_eq!(
            m.offset_ns,
            -2_000 * NS_PER_MS - 5 * NS_PER_MS + NS_PER_MS / 2
        );
        assert_eq!(m.uncertainty_ns, 5 * NS_PER_MS + NS_PER_MS / 2);
    }

    #[test]
    fn test_measure_rejects_unusable_samples() {
        for (name, s) in [
            ("zero timestamp", sample(NOW_NS, NS_PER_MS, 0)),
            (
                "timestamp before the floor",
                sample(NOW_NS, NS_PER_MS, MIN_TIMESTAMP_MS - 1),
            ),
            (
                "timestamp after the ceiling",
                sample(NOW_NS, NS_PER_MS, MAX_TIMESTAMP_MS + 1),
            ),
            ("clock went backwards", sample(NOW_NS, -1, NOW_MS)),
        ] {
            assert!(s.measure().is_err(), "{name} must be rejected");
        }
        assert!(sample(NOW_NS, NS_PER_MS, NOW_MS).measure().is_ok());
    }

    #[test]
    fn test_decide_one_round() {
        let waiting = State {
            synced: true,
            over_step: 1,
        };
        for (name, state, m, action, next) in [
            (
                "boot, clock ahead: step",
                BOOT,
                measurement(-450, 2),
                Action::Step(-450 * NS_PER_MS),
                SYNCED,
            ),
            (
                "boot, offset just over its bound: step",
                BOOT,
                measurement(3, 2),
                Action::Step(3 * NS_PER_MS),
                SYNCED,
            ),
            (
                "boot, offset within its bound: slew",
                BOOT,
                measurement(-2, 2),
                Action::Slew(-2 * NS_PER_MS),
                SYNCED,
            ),
            (
                "boot, a slow NSM device: step on the looser boot bound",
                BOOT,
                measurement(-450, 40),
                Action::Step(-450 * NS_PER_MS),
                SYNCED,
            ),
            (
                "boot, loosely measured: the boot round is still owed",
                BOOT,
                measurement(-450, 101),
                Action::Hold,
                BOOT,
            ),
            (
                "synced, drift: slew",
                SYNCED,
                measurement(-150, 2),
                Action::Slew(-150 * NS_PER_MS),
                SYNCED,
            ),
            (
                "synced, loosely measured: hold",
                waiting,
                measurement(-1, 11),
                Action::Hold,
                waiting,
            ),
            (
                "synced, too large to slew: wait for it to persist",
                SYNCED,
                measurement(600, 2),
                Action::Hold,
                waiting,
            ),
            (
                "synced, 501 ms that may be 499 ms: slew",
                SYNCED,
                measurement(501, 2),
                Action::Slew(501 * NS_PER_MS),
                SYNCED,
            ),
        ] {
            assert_eq!(decide(state, m), (action, next), "{name}");
        }
    }

    #[test]
    fn test_decide_a_failed_first_round_keeps_the_boot_rule() {
        let (held, state) = decide(BOOT, measurement(-499, 400));
        assert_eq!((held, state), (Action::Hold, BOOT));
        // 499 ms is under the later step threshold; only the boot rule steps it.
        let (action, state) = decide(state, measurement(-499, 2));
        assert_eq!(action, Action::Step(-499 * NS_PER_MS));
        assert!(state.synced);
    }

    #[test]
    fn test_decide_steps_after_boot_only_when_the_offset_persists() {
        let over = measurement(600, 2);
        let mut state = SYNCED;
        for round in 1..STEP_CONFIRM_ROUNDS {
            let (action, next) = decide(state, over);
            assert_eq!(action, Action::Hold, "round {round}");
            state = next;
        }
        assert_eq!(
            decide(state, over),
            (Action::Step(600 * NS_PER_MS), SYNCED),
            "round {STEP_CONFIRM_ROUNDS}"
        );
        // One round back in range forgets the rounds before it.
        let (_slew, state) = decide(state, measurement(1, 2));
        assert_eq!(state, SYNCED);
        assert_eq!(decide(state, over).0, Action::Hold);
    }

    #[test]
    fn test_settle_a_refused_step_leaves_its_round_owed() {
        let waiting = State {
            synced: true,
            over_step: STEP_CONFIRM_ROUNDS - 1,
        };
        let step = Action::Step(600 * NS_PER_MS);
        // At boot: still unsynced, so `start` keeps trying and then refuses.
        assert_eq!(settle(BOOT, SYNCED, step, Outcome::Refused), BOOT);
        // Later: the persisting offset steps again next round.
        assert_eq!(settle(waiting, SYNCED, step, Outcome::Refused), waiting);
        assert_eq!(decide(waiting, measurement(600, 2)).0, step);
        // A refused slew changes nothing a later round depends on.
        let slew = Action::Slew(NS_PER_MS);
        assert_eq!(settle(BOOT, SYNCED, slew, Outcome::Refused), SYNCED);
        assert_eq!(settle(BOOT, SYNCED, step, Outcome::Step), SYNCED);
    }

    #[test]
    fn test_report_sets_gauges_and_counts_steps() {
        let values_after = |outcome: Outcome, steps_total: u64| {
            let recorder = DebuggingRecorder::new();
            let snapshotter = recorder.snapshotter();
            metrics::with_local_recorder(&recorder, || {
                report(
                    measurement(-450, 2),
                    frequency_ppb(-9 * 65_536),
                    outcome,
                    false,
                    steps_total,
                );
            });
            let mut values: Vec<(String, DebugValue)> = snapshotter
                .snapshot()
                .into_vec()
                .into_iter()
                .map(|(key, _unit, _description, value)| (key.key().name().to_string(), value))
                .collect();
            values.sort_by(|a, b| a.0.cmp(&b.0));
            values
        };
        let mut gauges = vec![
            (
                ERROR_BOUND_SECONDS.to_string(),
                DebugValue::Gauge(0.002.into()),
            ),
            (FREQUENCY_PPM.to_string(), DebugValue::Gauge((-9.0).into())),
            (
                MEASUREMENT_AGE_SECONDS.to_string(),
                DebugValue::Gauge(0.0.into()),
            ),
            (
                OFFSET_SECONDS.to_string(),
                DebugValue::Gauge((-0.45).into()),
            ),
        ];
        gauges.push((STEPS_TOTAL.to_string(), DebugValue::Counter(0)));
        assert_eq!(values_after(Outcome::Slew, 0), gauges);
        // A step made before the recorder existed (the boot round) is still
        // counted by the next round's report.
        gauges.pop();
        gauges.push((STEPS_TOTAL.to_string(), DebugValue::Counter(1)));
        assert_eq!(values_after(Outcome::Slew, 1), gauges);
    }

    #[test]
    fn test_document_timestamp_is_read_or_refused() {
        let with =
            |value: Value| document(Value::Map(vec![(Value::Text("timestamp".into()), value)]));
        assert_eq!(
            document_timestamp_ms(&with(Value::Integer(NOW_MS.into()))).ok(),
            Some(NOW_MS)
        );
        for (name, bytes) in [
            ("negative timestamp", with(Value::Integer((-1).into()))),
            ("text timestamp", with(Value::Text("now".into()))),
            ("no timestamp", document(Value::Map(vec![]))),
            ("payload not a map", document(Value::Null)),
            ("not CBOR", vec![0xff]),
            ("empty", vec![]),
        ] {
            assert!(
                document_timestamp_ms(&bytes).is_err(),
                "{name} must be refused"
            );
        }
    }
}
