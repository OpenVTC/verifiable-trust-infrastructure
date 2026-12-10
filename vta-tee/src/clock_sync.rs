//! Keeps a Nitro enclave's wall clock on the hypervisor's time.
//!
//! An enclave's clock is set once, when the enclave starts, and then runs
//! free: it has no network and no time service. Every attestation document
//! from `/dev/nsm` carries a millisecond `timestamp` written by the Nitro
//! hypervisor, which the parent instance cannot set. This module samples it
//! and corrects `CLOCK_REALTIME` through `adjtimex(2)`: one step at boot if
//! the clock is far off, then the kernel's phase-locked loop, which also
//! learns the drift rate.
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

/// A request slower than this bounds the timestamp too loosely to act on.
const MAX_ROUND_TRIP_NS: i64 = 1_000 * NS_PER_MS;
/// Step at boot above this: nothing has yet run long enough to be hurt.
const BOOT_STEP_NS: i64 = 100 * NS_PER_MS;
/// Step later only above the largest offset the kernel can slew at once.
const STEP_NS: i64 = 500 * NS_PER_MS;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// Jump the clock by this many nanoseconds.
    Step(i64),
    /// Hand this offset to the kernel's phase-locked loop.
    Slew(i64),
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
        let round_trip_ns = self.after_ns - self.before_ns;
        if !(0..=MAX_ROUND_TRIP_NS).contains(&round_trip_ns) {
            return Err(tee_attestation_error(format!(
                "attestation round trip of {round_trip_ns} ns is unusable"
            )));
        }
        // Bounded by MAX_TIMESTAMP_MS, so neither the cast nor the product overflows.
        let hypervisor_ns = self.timestamp_ms as i64 * NS_PER_MS + NS_PER_MS / 2;
        Ok(Measurement {
            offset_ns: hypervisor_ns - (self.before_ns + round_trip_ns / 2),
            uncertainty_ns: round_trip_ns / 2 + NS_PER_MS / 2,
        })
    }
}

/// Step only when the offset exceeds the threshold even after its uncertainty
/// is subtracted, so a slow request can never cause a step by itself.
fn decide(m: Measurement, boot: bool) -> Action {
    let threshold = if boot { BOOT_STEP_NS } else { STEP_NS };
    if m.offset_ns.saturating_abs() - m.uncertainty_ns > threshold {
        Action::Step(m.offset_ns)
    } else {
        Action::Slew(m.offset_ns)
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

/// Correct the clock once, then keep correcting it from a background thread.
///
/// Does nothing outside a Nitro enclave. Never fails the boot: without it the
/// clock drifts as it did before.
pub fn start() {
    #[cfg(target_os = "linux")]
    if std::path::Path::new("/dev/nsm").exists() {
        kernel::start();
    }
}

#[cfg(target_os = "linux")]
mod kernel {
    use std::io;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use tracing::{debug, info, warn};

    use super::{Action, Measurement, Sample, decide, document_timestamp_ms};
    use crate::nitro::request_nsm_attestation;
    use vti_common::error::AppError;

    const INTERVAL: Duration = Duration::from_secs(60);
    /// Requests per round; the one with the tightest bound is used.
    const SAMPLES: usize = 3;
    /// Kernel loop time constant matching `INTERVAL` (2^6 s), as ntpd pairs them.
    const PLL_TIME_CONSTANT: libc::c_long = 6;
    /// The kernel accepts at most this offset in one update.
    const MAX_SLEW_NS: i64 = 500_000_000;
    /// `STA_UNSYNC` stays set so the kernel never writes the time to an RTC.
    const STATUS: libc::c_int = libc::STA_PLL | libc::STA_UNSYNC;

    enum RoundError {
        Sample(AppError),
        Clock(io::Error),
    }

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

    /// A request that feeds `offset_ns` to the kernel's phase-locked loop.
    fn pll_request(offset_ns: i64) -> libc::timex {
        // SAFETY: `timex` is a plain C struct for which all-zero is valid.
        #[allow(unsafe_code)]
        let mut tx: libc::timex = unsafe { std::mem::zeroed() };
        tx.modes = libc::ADJ_OFFSET | libc::ADJ_STATUS | libc::ADJ_TIMECONST | libc::ADJ_NANO;
        tx.status = STATUS;
        tx.constant = PLL_TIME_CONSTANT;
        tx.offset = offset_ns.clamp(-MAX_SLEW_NS, MAX_SLEW_NS) as libc::c_long;
        tx
    }

    fn apply(action: Action) -> io::Result<()> {
        let mut tx = match action {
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
        Ok(())
    }

    fn round(boot: bool) -> Result<(), RoundError> {
        let mut best: Result<Measurement, AppError> = sample();
        for _ in 1..SAMPLES {
            best = match (best, sample()) {
                (Ok(a), Ok(b)) if b.uncertainty_ns < a.uncertainty_ns => Ok(b),
                (Err(_), next) => next,
                (kept, _) => kept,
            };
        }
        let m = best.map_err(RoundError::Sample)?;
        let action = decide(m, boot);
        apply(action).map_err(RoundError::Clock)?;
        let (offset_us, uncertainty_us) = (m.offset_ns / 1_000, m.uncertainty_ns / 1_000);
        match action {
            Action::Step(_) if boot => {
                info!(offset_us, uncertainty_us, "enclave clock stepped at boot")
            }
            Action::Step(_) => warn!(offset_us, uncertainty_us, "enclave clock stepped"),
            Action::Slew(_) if boot => info!(offset_us, uncertainty_us, "enclave clock in sync"),
            Action::Slew(_) => debug!(offset_us, uncertainty_us, "enclave clock slewed"),
        }
        Ok(())
    }

    /// Returns whether another round is worth trying.
    fn run_round(boot: bool) -> bool {
        match round(boot) {
            Ok(()) => true,
            Err(RoundError::Sample(e)) => {
                warn!(error = %e, "enclave clock sync: no usable sample");
                true
            }
            Err(RoundError::Clock(e)) if e.kind() == io::ErrorKind::PermissionDenied => {
                warn!("enclave clock sync disabled: the process may not set the clock");
                false
            }
            Err(RoundError::Clock(e)) => {
                warn!(error = %e, "enclave clock sync: adjusting the clock failed");
                true
            }
        }
    }

    pub(super) fn start() {
        if !run_round(true) {
            return;
        }
        let spawned = std::thread::Builder::new()
            .name("clock-sync".into())
            .spawn(|| {
                loop {
                    std::thread::sleep(INTERVAL);
                    if !run_round(false) {
                        return;
                    }
                }
            });
        if let Err(e) = spawned {
            warn!(error = %e, "enclave clock sync: could not start the thread");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW_MS: u64 = 1_800_000_000_000;
    const NOW_NS: i64 = NOW_MS as i64 * NS_PER_MS;

    fn sample(before_ns: i64, round_trip_ns: i64, timestamp_ms: u64) -> Sample {
        Sample {
            before_ns,
            after_ns: before_ns + round_trip_ns,
            timestamp_ms,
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
            (
                "slow request",
                sample(NOW_NS, MAX_ROUND_TRIP_NS + 1, NOW_MS),
            ),
            ("clock went backwards", sample(NOW_NS, -1, NOW_MS)),
        ] {
            assert!(s.measure().is_err(), "{name} must be rejected");
        }
        assert!(sample(NOW_NS, MAX_ROUND_TRIP_NS, NOW_MS).measure().is_ok());
    }

    #[test]
    fn test_decide_steps_only_when_certainly_over_the_threshold() {
        let m = |offset_ms: i64, uncertainty_ms: i64| Measurement {
            offset_ns: offset_ms * NS_PER_MS,
            uncertainty_ns: uncertainty_ms * NS_PER_MS,
        };
        for (measurement, boot, expected) in [
            (m(-150, 1), true, Action::Step(-150 * NS_PER_MS)),
            (m(-150, 1), false, Action::Slew(-150 * NS_PER_MS)),
            (m(600, 1), false, Action::Step(600 * NS_PER_MS)),
            // 600 ms measured through a 400 ms round trip may be 400 ms: slew.
            (m(600, 200), false, Action::Slew(600 * NS_PER_MS)),
            (m(100, 0), true, Action::Slew(100 * NS_PER_MS)),
        ] {
            assert_eq!(
                decide(measurement, boot),
                expected,
                "{measurement:?} boot={boot}"
            );
        }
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
