//! The trigger link as an SVG QR code (plan §1.1, note §3.2 rule 4).
//!
//! Rendered with the workspace's `qrcode`, exactly as `vtc-service` renders the
//! community DID (`did_qr_svg`): level M, dark modules on white, with the quiet
//! zone scanners need. This module renders only a trigger link the provider
//! built for a request it holds; nothing here takes text from a client.

use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};
use vti_common::error::AppError;
use vti_oob_server::{MAX_LINK_BYTES_LEVEL_M, OobRequest, OobState, trigger_link};

use crate::oob_host::OnlyAudience;

/// The trigger link for `request` (with the configured `link_host`), or `None`
/// when the request is no longer waiting for a wallet: claimed, ended or past
/// its claim deadline. A request the wallet has already claimed has nothing
/// left to scan.
pub fn link_for(
    link_host: &str,
    service_did: &str,
    request: &OobRequest<OnlyAudience>,
    now: u64,
) -> Option<String> {
    (request.effective_state(now) == OobState::Pending).then(|| {
        trigger_link(
            link_host,
            service_did,
            &request.request_id,
            request.claim_deadline,
        )
    })
}

/// Render `link` as a standalone SVG QR code.
///
/// # Errors
///
/// A link over [`MAX_LINK_BYTES_LEVEL_M`] bytes (VTI-LNK-081), which a QR
/// code at level M cannot carry reliably, or one the encoder refuses.
pub fn qr_svg(link: &str) -> Result<String, AppError> {
    if link.len() > MAX_LINK_BYTES_LEVEL_M {
        return Err(AppError::Internal(format!(
            "the sign-in link is {} bytes, over the {MAX_LINK_BYTES_LEVEL_M} a QR code carries",
            link.len()
        )));
    }
    let code = QrCode::with_error_correction_level(link.as_bytes(), EcLevel::M)
        .map_err(|e| AppError::Internal(format!("the sign-in link does not fit a QR code: {e}")))?;
    Ok(code
        .render::<svg::Color>()
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_renders_as_a_standalone_svg() {
        let link = trigger_link(
            "link.trustoverip.org",
            "did:webvh:QmSCID:signin.example.org",
            "AAAAAAAAAAAAAAAAAAAAAA",
            1_760_000_000,
        );
        let svg = qr_svg(&link).unwrap();
        assert!(svg.starts_with("<?xml") || svg.starts_with("<svg"), "{svg}");
        assert!(svg.contains("</svg>"));
    }

    #[test]
    fn a_link_over_the_level_m_limit_is_refused() {
        assert!(qr_svg(&"x".repeat(MAX_LINK_BYTES_LEVEL_M + 1)).is_err());
    }
}
