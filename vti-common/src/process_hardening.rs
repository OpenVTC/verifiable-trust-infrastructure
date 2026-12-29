//! Process-level protection for secret material held in memory.
//!
//! A service holding a seed, a storage key or a session-signing key keeps them
//! in its address space for as long as it runs. Two ordinary operating-system
//! features copy that address space somewhere else:
//!
//! - **Core dumps.** A crash writes the process's memory to disk, readable by
//!   whoever can read the dump directory, and often shipped to a crash
//!   collector. [`harden_process`] sets the core-file limit to zero, soft and
//!   hard, so no dump is written and the process cannot raise it again.
//! - **Debugger attach and `/proc/<pid>/mem`** (Linux). Any process of the same
//!   user may `ptrace` the service or read its memory through `/proc`.
//!   `PR_SET_DUMPABLE = 0` refuses both to everyone but root, and also stops the
//!   kernel writing a core dump whatever the limit.
//!
//! These protect secrets at rest in memory (VTI-OPR-010, VTI-OPR-011) against
//! a same-host, non-root adversary and against crash artefacts. They are not a
//! defence against root or against the hypervisor; a TEE is.
//!
//! Debugging a live service needs both off. Setting [`OPT_OUT_ENV`] to `1`
//! skips them, and the service says so at warn level on every start, so an
//! opt-out left behind in production is visible in its logs.

/// Environment variable that skips hardening, for debugging only.
pub const OPT_OUT_ENV: &str = "VTI_ALLOW_CORE_DUMPS";

/// What happened to one protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The protection is in force.
    Applied,
    /// This platform has no such protection.
    NotSupported,
    /// Skipped because [`OPT_OUT_ENV`] is set.
    OptedOut,
    /// The system call failed; the string is the OS error.
    Failed(String),
}

impl Outcome {
    fn is_weakened(&self) -> bool {
        matches!(self, Outcome::OptedOut | Outcome::Failed(_))
    }
}

/// The result of [`harden_process`], one [`Outcome`] per protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardeningReport {
    /// Core-file size limit set to zero (soft and hard).
    pub core_dumps: Outcome,
    /// `PR_SET_DUMPABLE = 0`: no ptrace attach, no `/proc/<pid>/mem`, no dump.
    pub not_dumpable: Outcome,
}

impl HardeningReport {
    /// Whether any protection that this platform supports is not in force.
    pub fn is_weakened(&self) -> bool {
        self.core_dumps.is_weakened() || self.not_dumpable.is_weakened()
    }

    /// One line describing a weakened report, for stderr before tracing exists.
    pub fn weakened_summary(&self) -> Option<String> {
        if !self.is_weakened() {
            return None;
        }
        Some(format!(
            "process memory hardening incomplete: core dumps {:?}, not-dumpable {:?}",
            self.core_dumps, self.not_dumpable
        ))
    }

    /// Log the report: `warn` when a supported protection is not in force,
    /// `info` otherwise.
    pub fn log(&self, service: &str) {
        if self.is_weakened() {
            tracing::warn!(
                service,
                core_dumps = ?self.core_dumps,
                not_dumpable = ?self.not_dumpable,
                opt_out_env = OPT_OUT_ENV,
                "process memory hardening is not fully in force: secret material in memory may reach a core dump or a same-user debugger"
            );
        } else {
            tracing::info!(
                service,
                core_dumps = ?self.core_dumps,
                not_dumpable = ?self.not_dumpable,
                "process memory hardening in force"
            );
        }
    }
}

/// Apply every process-level protection this platform supports.
///
/// Call it first thing in `main`, before any secret is loaded. It is
/// idempotent and never fails the process: a protection that cannot be applied
/// is reported, and the caller logs the report once tracing is up.
pub fn harden_process() -> HardeningReport {
    if opted_out(std::env::var(OPT_OUT_ENV).ok().as_deref()) {
        return HardeningReport {
            core_dumps: Outcome::OptedOut,
            not_dumpable: Outcome::OptedOut,
        };
    }
    HardeningReport {
        core_dumps: disable_core_dumps(),
        not_dumpable: set_not_dumpable(),
    }
}

fn opted_out(value: Option<&str>) -> bool {
    matches!(value, Some(v) if v.trim() == "1")
}

#[cfg(unix)]
fn disable_core_dumps() -> Outcome {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `setrlimit` reads one fully initialised `rlimit` through a valid
    // pointer to a stack value that outlives the call, and has no other
    // memory effects. Lowering a limit never needs privilege.
    #[allow(unsafe_code)]
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) };
    if rc == 0 {
        Outcome::Applied
    } else {
        Outcome::Failed(std::io::Error::last_os_error().to_string())
    }
}

#[cfg(not(unix))]
fn disable_core_dumps() -> Outcome {
    Outcome::NotSupported
}

#[cfg(target_os = "linux")]
fn set_not_dumpable() -> Outcome {
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0)` takes integer arguments only and
    // changes a flag of the calling process; it touches no caller memory.
    #[allow(unsafe_code)]
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc == 0 {
        Outcome::Applied
    } else {
        Outcome::Failed(std::io::Error::last_os_error().to_string())
    }
}

#[cfg(not(target_os = "linux"))]
fn set_not_dumpable() -> Outcome {
    Outcome::NotSupported
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_value_one_opts_out() {
        assert!(opted_out(Some("1")));
        assert!(opted_out(Some(" 1 ")));
        assert!(!opted_out(None));
        assert!(!opted_out(Some("")));
        assert!(!opted_out(Some("0")));
        assert!(!opted_out(Some("true")));
    }

    #[test]
    fn an_opted_out_or_failed_protection_is_weakened() {
        let weakened = HardeningReport {
            core_dumps: Outcome::Applied,
            not_dumpable: Outcome::Failed("EPERM".into()),
        };
        assert!(weakened.is_weakened());
        assert!(weakened.weakened_summary().is_some());

        let opted = HardeningReport {
            core_dumps: Outcome::OptedOut,
            not_dumpable: Outcome::OptedOut,
        };
        assert!(opted.is_weakened());
    }

    #[test]
    fn an_unsupported_protection_is_not_weakened() {
        let report = HardeningReport {
            core_dumps: Outcome::Applied,
            not_dumpable: Outcome::NotSupported,
        };
        assert!(!report.is_weakened());
        assert!(report.weakened_summary().is_none());
    }

    /// Runs in a forked child so the irreversible hard-limit drop and the
    /// not-dumpable flag never reach the test harness process.
    #[cfg(unix)]
    #[test]
    fn hardening_takes_effect_in_a_child_process() {
        // SAFETY: the child only calls async-signal-safe libc functions and
        // our own code paths that do the same (`setrlimit`, `prctl`,
        // `getrlimit`), then `_exit`s without unwinding or running destructors.
        #[allow(unsafe_code)]
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let core = disable_core_dumps();
            let mut lim = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            // SAFETY: valid out-pointer to a stack value.
            #[allow(unsafe_code)]
            let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) };
            let core_ok =
                core == Outcome::Applied && rc == 0 && lim.rlim_cur == 0 && lim.rlim_max == 0;
            #[cfg(target_os = "linux")]
            let dump_ok = {
                let applied = set_not_dumpable() == Outcome::Applied;
                // SAFETY: integer-only query of the calling process's flag.
                #[allow(unsafe_code)]
                let flag = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
                applied && flag == 0
            };
            #[cfg(not(target_os = "linux"))]
            let dump_ok = set_not_dumpable() == Outcome::NotSupported;
            let code = if core_ok && dump_ok { 0 } else { 1 };
            // SAFETY: terminates the child without running the parent's
            // destructors or test harness teardown.
            #[allow(unsafe_code)]
            unsafe {
                libc::_exit(code)
            };
        }
        let mut status = 0;
        // SAFETY: waits for the child forked above; valid out-pointer.
        #[allow(unsafe_code)]
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid);
        assert!(libc::WIFEXITED(status), "child did not exit normally");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "hardening did not take effect in the child"
        );
    }
}
