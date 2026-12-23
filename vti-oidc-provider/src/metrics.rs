//! Operational counters and the separate metrics listener (plan task 4a).
//!
//! The provider counts what an operator watches: sign-ins started, approved and
//! refused (by a closed set of reasons), and tokens issued. The counters are
//! plain atomics rendered as Prometheus text by [`Metrics::render`]; there is no
//! global recorder, so every test and every provider instance has its own.
//!
//! **Assumption O1** (`oidc-provider-assumptions.md`): the workspace's metrics
//! crates install a process-global recorder (`metrics-exporter-prometheus` is
//! not a workspace pin), so a dozen fixed counters are kept in-house instead of
//! adding a dependency.
//!
//! What is never a label or a value: a DID, a `sub`, a client id, a token, a
//! URL or any text from a request. Labels come from the closed enums below, so
//! cardinality is fixed and nothing a caller sends reaches the output.
//!
//! [`router`] serves `GET /metrics` and nothing else. [`serve`] binds it to the
//! address of `[metrics] listen`, which the configuration refuses to make the
//! public one: the public router has no `/metrics` route at all.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

/// Why a sign-in step was refused. A closed set: it is the `reason` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The DID is not on the allow list (at any step, including a removal).
    NotAllowed,
    /// Admission could not answer, so the step failed closed.
    AdmissionUnavailable,
    /// The person declined in the wallet.
    Declined,
    /// The request ended unanswered.
    Expired,
    /// The request was cancelled.
    Cancelled,
    /// A proof did not verify.
    ProofFailed,
}

impl Refusal {
    /// Every reason, in the order they are rendered.
    pub const ALL: [Self; 6] = [
        Self::NotAllowed,
        Self::AdmissionUnavailable,
        Self::Declined,
        Self::Expired,
        Self::Cancelled,
        Self::ProofFailed,
    ];

    /// The label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::NotAllowed => "not_allowed",
            Self::AdmissionUnavailable => "admission_unavailable",
            Self::Declined => "declined",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::ProofFailed => "proof_failed",
        }
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|r| *r == self).unwrap_or(0)
    }

    /// The reason for an `auth/oob` audit stage that ends a request without
    /// approval, if the stage is one.
    pub fn from_stage(stage: &str) -> Option<Self> {
        match stage {
            "declined" => Some(Self::Declined),
            "expired" => Some(Self::Expired),
            "cancelled" => Some(Self::Cancelled),
            "proofFailed" => Some(Self::ProofFailed),
            _ => None,
        }
    }
}

/// A kind of token. A closed set: it is the `token` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// An ID token.
    Id,
    /// An access token.
    Access,
    /// A refresh token.
    Refresh,
}

impl TokenKind {
    const ALL: [Self; 3] = [Self::Id, Self::Access, Self::Refresh];

    fn label(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::Access => "access",
            Self::Refresh => "refresh",
        }
    }
}

/// The provider's counters. Share it as `Arc<Metrics>`.
#[derive(Debug, Default)]
pub struct Metrics {
    started: AtomicU64,
    approved: AtomicU64,
    refused: [AtomicU64; Refusal::ALL.len()],
    tokens: [AtomicU64; TokenKind::ALL.len()],
}

impl Metrics {
    /// A sign-in was started (an `auth/oob` request was made).
    pub fn sign_in_started(&self) {
        self.started.fetch_add(1, Ordering::Relaxed);
    }

    /// A wallet approved a sign-in.
    pub fn sign_in_approved(&self) {
        self.approved.fetch_add(1, Ordering::Relaxed);
    }

    /// A sign-in step was refused, for `reason`.
    pub fn sign_in_refused(&self, reason: Refusal) {
        self.refused[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    /// A token of `kind` was issued.
    pub fn token_issued(&self, kind: TokenKind) {
        let index = TokenKind::ALL.iter().position(|k| *k == kind).unwrap_or(0);
        self.tokens[index].fetch_add(1, Ordering::Relaxed);
    }

    /// The counters as Prometheus text (exposition format 0.0.4).
    pub fn render(&self) -> String {
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP vti_oidc_sign_ins_started_total Sign-ins started.\n\
             # TYPE vti_oidc_sign_ins_started_total counter\n\
             vti_oidc_sign_ins_started_total {}",
            get(&self.started)
        );
        let _ = writeln!(
            out,
            "# HELP vti_oidc_sign_ins_approved_total Sign-ins a wallet approved.\n\
             # TYPE vti_oidc_sign_ins_approved_total counter\n\
             vti_oidc_sign_ins_approved_total {}",
            get(&self.approved)
        );
        let _ = writeln!(
            out,
            "# HELP vti_oidc_sign_ins_refused_total Sign-in steps refused, by reason.\n\
             # TYPE vti_oidc_sign_ins_refused_total counter"
        );
        for reason in Refusal::ALL {
            let _ = writeln!(
                out,
                "vti_oidc_sign_ins_refused_total{{reason=\"{}\"}} {}",
                reason.label(),
                get(&self.refused[reason.index()])
            );
        }
        let _ = writeln!(
            out,
            "# HELP vti_oidc_tokens_issued_total Tokens issued, by kind.\n\
             # TYPE vti_oidc_tokens_issued_total counter"
        );
        for (kind, count) in TokenKind::ALL.iter().zip(&self.tokens) {
            let _ = writeln!(
                out,
                "vti_oidc_tokens_issued_total{{token=\"{}\"}} {}",
                kind.label(),
                get(count)
            );
        }
        out
    }
}

/// The metrics router: `GET /metrics` only.
pub fn router(metrics: Arc<Metrics>) -> Router {
    Router::new()
        .route("/metrics", get(scrape))
        .with_state(metrics)
}

async fn scrape(State(metrics): State<Arc<Metrics>>) -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        metrics.render(),
    )
        .into_response()
}

/// Serve [`router`] on `addr` until the task is dropped.
pub async fn serve(addr: SocketAddr, metrics: Arc<Metrics>) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| anyhow::anyhow!("bind the metrics listener {addr}: {e}"))?;
    tracing::info!(%addr, "serving metrics (not the public listener)");
    axum::serve(listener, router(metrics)).await?;
    Ok(())
}
