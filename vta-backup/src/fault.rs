use vti_common::error::AppError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum At {
    /// The stage of an import is written, and could not be persisted.
    Stage,
    /// The bundle of a committed import could not be recorded as such.
    BundleRecord,
}

tokio::task_local! {
    pub(crate) static FAILS: At;
}

pub(crate) fn at(here: At) -> Result<(), AppError> {
    match FAILS.try_with(|at| *at == here) {
        Ok(true) => Err(AppError::Internal(format!("injected failure: {here:?}"))),
        _ => Ok(()),
    }
}
