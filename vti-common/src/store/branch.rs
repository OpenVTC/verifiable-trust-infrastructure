//! The branch new derived keys are made below.
//!
//! A counter hands out `{base}/{n}'` for `n` = 0, 1, 2 … and never twice, as
//! long as the counter is never put back. A restore puts it back: the backup
//! holds the count of the day it was taken, and neither it nor a fresh machine
//! can know what was handed out since, here or on a machine restored from the
//! same backup. So every restore draws a **branch**, a random number, and from
//! then on paths are handed out as `{base}/{branch}'/{n}'`, counted from 0
//! below the new branch.
//!
//! The rows, each a little-endian `u32` like every counter beside it:
//!
//! | Row | Holds |
//! |---|---|
//! | `path_counter:~branch`, `ctx_counter:~branch` | the branch in force |
//! | `path_counter:{base}/{branch}'` | the next key path below it |
//! | `ctx_counter:{parent}~{branch}`, `ctx_counter:~{branch}` | the next child context below it |
//!
//! They lie under the counters' prefixes, so a backup carries them and the
//! integrity manifest covers them. `~` occurs in no path and no context id.
//!
//! A branch is always at least [`FIRST`] and a counted index always below it
//! ([`index_limit_error`] refuses any other), so `{base}/{branch}'` is never a
//! path or a context base that a counter hands out.

use std::collections::BTreeSet;

use rand::TryRng;

use super::KeyspaceHandle;
use crate::error::AppError;

/// The lowest branch: the upper half of the hardened indexes. Every index a
/// counter hands out is below it.
pub const FIRST: u32 = 1 << 30;

/// One more than the last hardened index.
const END: u32 = 1 << 31;

/// The row of the branch in force for keys.
pub const KEY_BRANCH_ROW: &str = "path_counter:~branch";

/// The row of the branch in force for contexts.
pub const CONTEXT_BRANCH_ROW: &str = "ctx_counter:~branch";

/// Whether `index` can be a branch.
#[must_use]
pub fn is_branch(index: u32) -> bool {
    (FIRST..END).contains(&index)
}

/// Draw a branch from the operating system's random source, never one of
/// `known`. A source that fails is an error: a guessable or repeated branch
/// would hand out keys that exist.
pub fn draw(known: &BTreeSet<u32>) -> Result<u32, AppError> {
    draw_from(&mut rand::rngs::SysRng, known)
}

fn draw_from<R: TryRng>(rng: &mut R, known: &BTreeSet<u32>) -> Result<u32, AppError> {
    // Each turn meets a known branch with a chance of `known` in 2^30.
    for _ in 0..64 {
        let bits = rng.try_next_u32().map_err(|e| {
            AppError::Internal(format!("the operating system gave no random number: {e}"))
        })?;
        let branch = FIRST | (bits & (FIRST - 1));
        if !known.contains(&branch) {
            return Ok(branch);
        }
    }
    Err(AppError::Internal(
        "the operating system's random numbers repeat; no key branch was drawn".into(),
    ))
}

/// The branch in force at `row`, or `None` where no restore drew one. A row
/// that holds anything else is an error, not the plain base: paths there may
/// have been handed out.
pub async fn in_force(ks: &KeyspaceHandle, row: &str) -> Result<Option<u32>, AppError> {
    let Some(raw) = ks.get_raw(row).await? else {
        return Ok(None);
    };
    let branch = <[u8; 4]>::try_from(raw.as_slice())
        .map(u32::from_le_bytes)
        .ok()
        .filter(|b| is_branch(*b))
        .ok_or_else(|| AppError::Internal(format!("corrupt key branch at {row}")))?;
    Ok(Some(branch))
}

/// The refusal of a counter that would hand out a branch's number.
pub(super) fn index_limit_error(counter_key: &str) -> AppError {
    AppError::Internal(format!(
        "the counter at {counter_key} is used up: an index from {FIRST} on is a key branch"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(Vec<u32>);

    impl TryRng for Fixed {
        type Error = std::io::Error;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            self.0
                .pop()
                .ok_or_else(|| std::io::Error::other("none left"))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!("a branch is 32 bits")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
            unreachable!("a branch is 32 bits")
        }
    }

    #[test]
    fn a_branch_is_in_the_upper_half_whatever_is_drawn() {
        for bits in [0, 1, FIRST - 1, FIRST, END, u32::MAX] {
            let b = draw_from(&mut Fixed(vec![bits]), &BTreeSet::new()).unwrap();
            assert!(is_branch(b), "{bits} gave {b}");
        }
        assert!(!is_branch(FIRST - 1) && !is_branch(END));
    }

    #[test]
    fn a_known_branch_is_drawn_again_and_a_failing_source_is_an_error() {
        let known = BTreeSet::from([FIRST | 7]);
        assert_eq!(
            draw_from(&mut Fixed(vec![9, 7, 7]), &known).unwrap(),
            FIRST | 9
        );
        assert!(draw_from(&mut Fixed(vec![7]), &known).is_err());
        assert!(draw_from(&mut Fixed(vec![7; 100]), &known).is_err());
    }

    #[test]
    fn two_draws_differ() {
        let none = BTreeSet::new();
        let drawn: BTreeSet<u32> = (0..8).map(|_| draw(&none).unwrap()).collect();
        assert!(drawn.len() > 1, "{drawn:?}");
    }
}
