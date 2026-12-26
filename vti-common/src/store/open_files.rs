//! The process's open-file limit, as the local store needs it.
//!
//! fjall keeps a file open for every table it has cached, up to a fixed
//! descriptor-cache size (900 on Linux, 150 on macOS, 400 on Windows in
//! fjall 3.1.13), plus its journals. A shell's default soft limit is often
//! 1024 on Linux and 256 on macOS, which leaves little room for the
//! service's own sockets, TLS roots and logs. On the VTI dev server a
//! fragmented keyspace filled the cache, the process passed its soft limit
//! of 1024, and both the flush workers (which poisoned the store) and the
//! HTTP client (which then could not read the CA roots) failed with
//! "Too many open files" (17 Dec 2026).
//!
//! [`raise_soft_limit`] raises the soft limit towards the hard limit before
//! the store opens. Raising the soft limit up to the hard one needs no
//! privilege. [`descriptor_cache_for`] then keeps fjall's cache to at most
//! half of what is allowed, so a small hard limit cannot be used up by
//! tables alone.

/// The soft limit asked for. Enough for any store this service writes
/// without asking the kernel for an unbounded table.
pub const TARGET_SOFT_LIMIT: u64 = 65_536;

/// fjall's own descriptor-cache size on this platform (fjall 3.1.13,
/// `db_config.rs`). Re-check when bumping fjall.
pub const FJALL_DEFAULT_CACHED_FILES: usize = if cfg!(target_os = "macos") {
    150
} else if cfg!(target_os = "windows") {
    400
} else {
    900
};

/// Smallest cache fjall accepts (`Builder::max_cached_files` panics below).
const FJALL_MIN_CACHED_FILES: usize = 10;

/// The soft open-file limit before and after [`raise_soft_limit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenFileLimit {
    pub before: u64,
    pub now: u64,
    pub hard: u64,
}

/// Raise the soft open-file limit to `min(hard, TARGET_SOFT_LIMIT)` if it
/// is below that. Never lowers it. `None` where there is no such limit
/// (not Unix) or it cannot be read.
#[cfg(unix)]
pub fn raise_soft_limit() -> Option<OpenFileLimit> {
    let mut current = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes one `rlimit` through a valid pointer to a
    // stack value that outlives the call, and has no other memory effects.
    #[allow(unsafe_code)]
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut current) };
    if rc != 0 {
        return None;
    }
    // `rlim_t` is `u64` on Linux and macOS but narrower on some targets.
    #[allow(clippy::unnecessary_cast)]
    let (before, hard) = (current.rlim_cur as u64, current.rlim_max as u64);
    let target = hard.min(TARGET_SOFT_LIMIT);
    if before >= target {
        return Some(OpenFileLimit {
            before,
            now: before,
            hard,
        });
    }
    // macOS refuses a soft limit over `kern.maxfilesperproc` even when the
    // hard limit is unlimited, so fall back to its usual ceiling.
    for want in [target, target.min(10_240)] {
        let raised = libc::rlimit {
            rlim_cur: want as libc::rlim_t,
            rlim_max: current.rlim_max,
        };
        // SAFETY: as above; `setrlimit` reads one fully initialised
        // `rlimit`. Raising the soft limit up to the hard one needs no
        // privilege, and the hard limit is passed back unchanged.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) };
        if rc == 0 {
            return Some(OpenFileLimit {
                before,
                now: want,
                hard,
            });
        }
    }
    Some(OpenFileLimit {
        before,
        now: before,
        hard,
    })
}

#[cfg(not(unix))]
pub fn raise_soft_limit() -> Option<OpenFileLimit> {
    None
}

/// fjall's descriptor-cache size for a process allowed `soft_limit` open
/// files: fjall's default, but at most half the limit.
pub fn descriptor_cache_for(soft_limit: u64) -> usize {
    let half = usize::try_from(soft_limit / 2).unwrap_or(usize::MAX);
    FJALL_DEFAULT_CACHED_FILES
        .min(half)
        .max(FJALL_MIN_CACHED_FILES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cache_keeps_fjalls_default_under_a_roomy_limit() {
        assert_eq!(descriptor_cache_for(65_536), FJALL_DEFAULT_CACHED_FILES);
    }

    #[test]
    fn the_cache_takes_at_most_half_a_tight_limit() {
        assert_eq!(
            descriptor_cache_for(256),
            128.min(FJALL_DEFAULT_CACHED_FILES)
        );
        assert_eq!(
            descriptor_cache_for(1024),
            512.min(FJALL_DEFAULT_CACHED_FILES)
        );
    }

    #[test]
    fn the_cache_never_drops_below_what_fjall_accepts() {
        assert_eq!(descriptor_cache_for(4), FJALL_MIN_CACHED_FILES);
    }

    #[cfg(unix)]
    #[test]
    fn raising_never_lowers_the_limit() {
        let limit = raise_soft_limit().expect("RLIMIT_NOFILE is readable");
        assert!(limit.now >= limit.before);
        assert!(limit.now <= limit.hard);
    }
}
