//! Attestation trust: the roots an attestation chain may end at, and what
//! is recorded when it does or does not.
//!
//! An [`AttestationTrustStore`] holds two sources of roots:
//!
//! - **FIDO metadata** — the latest verified MDS3 BLOB
//!   ([`MdsBlob`](super::mds::MdsBlob)), when MDS is enabled. An
//!   authenticator's entry is found by AAGUID (or, for U2F, by attestation
//!   key identifier), and only **that entry's** roots apply to its chain, so
//!   a chain issued for one vendor cannot vouch for another's AAGUID. A BLOB
//!   past its `nextUpdate` is not used.
//! - **Configured roots** — operator-supplied, for private or enterprise
//!   authenticators; each optionally restricted to a list of AAGUIDs.
//!   With MDS disabled these are the only roots.
//!
//! Nothing here decides whether a registration succeeds: an attestation
//! that does not reach a trusted root is recorded
//! [`Unverified`](super::AttestationTrust::Unverified) and the registration
//! goes ahead. The store is updated by the host's background refresh
//! ([`AttestationTrustStore::load_blob`]); readers take a snapshot under a
//! short read lock that is never held across anything else.

use std::sync::{Arc, PoisonError, RwLock};

use serde::Serialize;

use super::attestation::info::{
    AttestationInfo, AttestationTrust, AttestationType, TrustSource, UnverifiedReason,
};
use super::attestation::x509;

// The MDS BLOB's revocation hooks (`super::crl`).
mod mds_revocation;
use super::mds::{DEFAULT_MDS_SIGNER, FIDO_MDS_ROOT_DER, MdsBlob, MdsEntry, MdsError};

/// A root the operator configured.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfiguredRoot {
    der: Vec<u8>,
    description: Option<String>,
    aaguids: Vec<[u8; 16]>,
}

impl std::fmt::Debug for ConfiguredRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfiguredRoot")
            .field("sha256", &x509::fingerprint(&self.der))
            .field("description", &self.description)
            .field("aaguids", &self.aaguids.len())
            .finish()
    }
}

/// A configured root that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("attestation trust root invalid: {0}")]
pub struct TrustRootError(pub String);

impl ConfiguredRoot {
    /// A root from its DER. `aaguids` (hyphenated or bare hex) restricts it
    /// to those authenticators; empty means any.
    pub fn from_der(
        der: Vec<u8>,
        description: Option<String>,
        aaguids: &[String],
    ) -> Result<Self, TrustRootError> {
        let cert = x509::parse(&der)
            .ok_or_else(|| TrustRootError("not a DER X.509 certificate within bounds".into()))?;
        if x509::spki(&cert).is_none_or(|k| matches!(k, x509::Spki::Other)) {
            return Err(TrustRootError(
                "its key is not EC P-256/P-384/P-521, RSA or Ed25519".into(),
            ));
        }
        let aaguids = aaguids
            .iter()
            .map(|a| {
                super::mds::parse_aaguid(a)
                    .ok_or_else(|| TrustRootError(format!("aaguid {a:?} is not a UUID")))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            der,
            description,
            aaguids,
        })
    }

    /// Every certificate in a PEM text, each a root as [`Self::from_der`].
    pub fn from_pem(
        pem: &str,
        description: Option<String>,
        aaguids: &[String],
    ) -> Result<Vec<Self>, TrustRootError> {
        let mut out = Vec::new();
        let mut rest = pem.as_bytes();
        while let Ok((r, p)) = x509_parser::pem::parse_x509_pem(rest) {
            if p.label != "CERTIFICATE" {
                return Err(TrustRootError(format!(
                    "PEM block {:?} is not a CERTIFICATE",
                    p.label
                )));
            }
            out.push(Self::from_der(p.contents, description.clone(), aaguids)?);
            rest = r;
            if out.len() > 64 {
                return Err(TrustRootError("more than 64 certificates".into()));
            }
        }
        if out.is_empty() {
            return Err(TrustRootError("no PEM CERTIFICATE block".into()));
        }
        Ok(out)
    }

    /// SHA-256 of the certificate, hex.
    pub fn sha256(&self) -> String {
        x509::fingerprint(&self.der)
    }

    fn applies_to(&self, aaguid: Option<&[u8; 16]>) -> bool {
        self.aaguids.is_empty() || aaguid.is_some_and(|a| self.aaguids.contains(a))
    }
}

/// The metadata side's state, as a host reports it (R6.5: a background
/// refresh's failures are visible here, not only in a log).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MdsStatus {
    /// Whether FIDO metadata is used at all.
    pub enabled: bool,
    /// The serial number of the BLOB held.
    pub serial: Option<u64>,
    /// Its `nextUpdate`.
    pub next_update: Option<String>,
    /// Whether the BLOB held is current (before its `nextUpdate`).
    pub current: bool,
    /// Entries in the BLOB held.
    pub entries: usize,
    /// When a BLOB was last accepted (fetched or loaded), Unix seconds.
    pub last_success_at: Option<u64>,
    /// When a refresh was last attempted, Unix seconds.
    pub last_attempt_at: Option<u64>,
    /// What the last failed attempt failed with.
    pub last_error: Option<String>,
    /// Failed attempts since the last success.
    pub consecutive_failures: u32,
    /// How many configured roots there are.
    pub configured_roots: usize,
}

/// What the FIDO metadata held **now** says about the authenticator a
/// stored [`AttestationInfo`] names ([`AttestationTrustStore::recheck`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MetadataRecheck {
    /// Nothing current to check against: metadata disabled, not loaded or
    /// past its `nextUpdate`, no AAGUID recorded (`fido-u2f`), or no entry
    /// for it. The stored record stands.
    NoInformation,
    /// The metadata reports a compromise that applies (the status).
    Compromised(String),
    /// The entry reports no compromise that applies; its current
    /// certification status.
    Clear {
        /// The latest certification status (`FIDO_CERTIFIED_L2`, …).
        certification_status: Option<String>,
    },
}

#[derive(Default)]
struct State {
    blob: Option<Arc<MdsBlob>>,
    last_success_at: Option<u64>,
    last_attempt_at: Option<u64>,
    last_error: Option<String>,
    consecutive_failures: u32,
}

/// The trust anchors a relying party verifies attestation chains against.
pub struct AttestationTrustStore {
    mds_enabled: bool,
    mds_anchors: Vec<Vec<u8>>,
    mds_signer: String,
    configured: Vec<ConfiguredRoot>,
    state: RwLock<State>,
}

impl std::fmt::Debug for AttestationTrustStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestationTrustStore")
            .field("mds_enabled", &self.mds_enabled)
            .field("configured", &self.configured)
            .finish_non_exhaustive()
    }
}

/// What a format's verification established, for [`AttestationTrustStore::evaluate`].
pub(crate) struct Evidence<'a> {
    pub format: &'a str,
    pub attestation_type: AttestationType,
    /// `x5c`, leaf first.
    pub chain: &'a [Vec<u8>],
    pub aaguid: Option<[u8; 16]>,
    /// U2F attestation key identifiers of the leaf (hex).
    pub key_identifiers: Vec<String>,
}

impl AttestationTrustStore {
    /// A store using FIDO metadata (when `mds_enabled`; the BLOB arrives
    /// through [`Self::load_blob`]) and the `configured` roots. The BLOB's
    /// signing chain must end at [`FIDO_MDS_ROOT_DER`].
    pub fn new(mds_enabled: bool, configured: Vec<ConfiguredRoot>) -> Self {
        Self {
            mds_enabled,
            mds_anchors: vec![FIDO_MDS_ROOT_DER.to_vec()],
            mds_signer: DEFAULT_MDS_SIGNER.to_string(),
            configured,
            state: RwLock::new(State::default()),
        }
    }

    /// Replace the roots a BLOB's signing chain may end at (a private
    /// metadata service, or tests). Each must parse as a certificate.
    pub fn with_mds_anchors(mut self, anchors: Vec<Vec<u8>>) -> Result<Self, TrustRootError> {
        if anchors.is_empty() || anchors.iter().any(|a| x509::parse(a).is_none()) {
            return Err(TrustRootError("an MDS anchor is not a certificate".into()));
        }
        self.mds_anchors = anchors;
        Ok(self)
    }

    /// Replace the name a BLOB's signing certificate must carry (a mirror or
    /// private metadata service; [`DEFAULT_MDS_SIGNER`] otherwise). See
    /// [`MdsBlob::verify`].
    pub fn with_mds_signer(mut self, name: impl Into<String>) -> Result<Self, TrustRootError> {
        let name = name.into();
        let host = name.trim_end_matches('.');
        if host.is_empty()
            || host.len() > 253
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(TrustRootError(format!(
                "MDS signer {name:?} is not a DNS name"
            )));
        }
        self.mds_signer = name;
        Ok(self)
    }

    /// Whether FIDO metadata is used.
    pub fn mds_enabled(&self) -> bool {
        self.mds_enabled
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Verify a fetched (or cached) BLOB at `now` and hold it if it is
    /// current and not older than the one held. Returns the BLOB's serial.
    ///
    /// Refused, keeping what is held: a BLOB that does not verify
    /// ([`MdsBlob::verify`]), one past its `nextUpdate`
    /// ([`MdsError::Expired`]), one whose `nextUpdate` is more than
    /// [`MAX_NEXT_UPDATE_AHEAD_SECS`](super::mds::MAX_NEXT_UPDATE_AHEAD_SECS)
    /// ahead ([`MdsError::TooFarAhead`]), and — while the held BLOB is still
    /// current — one whose `no` is lower than the held one's
    /// ([`MdsError::NotNewer`], a rollback). One with the same `no` is
    /// accepted as a successful refresh and changes nothing else.
    ///
    /// The serial floor lasts only while the BLOB that set it is current: once
    /// it is past its `nextUpdate`, any valid current BLOB replaces it,
    /// whatever its `no`. With the `nextUpdate` ceiling, a BLOB with an
    /// absurd serial holds its place for at most 90 days. The floor is held
    /// in memory, and survives a restart only through the host's cache of the
    /// BLOB itself.
    pub fn load_blob(&self, jws: &[u8], now: u64) -> Result<u64, MdsError> {
        let anchors: Vec<&[u8]> = self.mds_anchors.iter().map(Vec::as_slice).collect();
        let blob = MdsBlob::verify(jws, &anchors, &self.mds_signer, now)?;
        if !blob.is_current(now) {
            return Err(MdsError::Expired(blob.next_update().to_string()));
        }
        if blob.is_too_far_ahead(now) {
            return Err(MdsError::TooFarAhead(blob.next_update().to_string()));
        }
        let mut st = self.write();
        let held = st
            .blob
            .as_ref()
            .filter(|b| b.is_current(now))
            .map(|b| b.serial());
        match held {
            Some(h) if blob.serial() < h => {
                return Err(MdsError::NotNewer {
                    got: blob.serial(),
                    held: h,
                });
            }
            Some(h) if blob.serial() == h => {}
            _ => st.blob = Some(Arc::new(blob)),
        }
        st.last_success_at = Some(now);
        st.last_attempt_at = Some(now);
        st.last_error = None;
        st.consecutive_failures = 0;
        Ok(st.blob.as_ref().map_or(0, |b| b.serial()))
    }

    /// Record a refresh that failed (fetching or [`Self::load_blob`]).
    pub fn record_failure(&self, error: impl Into<String>, now: u64) {
        let mut st = self.write();
        st.last_attempt_at = Some(now);
        st.last_error = Some(error.into());
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
    }

    /// The serial of the BLOB held.
    pub fn serial(&self) -> Option<u64> {
        self.read().blob.as_ref().map(|b| b.serial())
    }

    /// The metadata side's state at `now`.
    pub fn status(&self, now: u64) -> MdsStatus {
        let st = self.read();
        MdsStatus {
            enabled: self.mds_enabled,
            serial: st.blob.as_ref().map(|b| b.serial()),
            next_update: st.blob.as_ref().map(|b| b.next_update().to_string()),
            current: st.blob.as_ref().is_some_and(|b| b.is_current(now)),
            entries: st.blob.as_ref().map_or(0, |b| b.len()),
            last_success_at: st.last_success_at,
            last_attempt_at: st.last_attempt_at,
            last_error: st.last_error.clone(),
            consecutive_failures: st.consecutive_failures,
            configured_roots: self.configured.len(),
        }
    }

    /// Re-check a stored record's authenticator against the metadata held
    /// at `now`: a model revoked (or its attestation key compromised) since
    /// the record was made is [`MetadataRecheck::Compromised`], whichever root
    /// its chain reached. When there is nothing current to ask — see
    /// [`MetadataRecheck::NoInformation`] — the stored record stands; a
    /// metadata outage never turns a verified record into a refusal.
    pub fn recheck(&self, info: &AttestationInfo, now: u64) -> MetadataRecheck {
        let Some(blob) = self.current_blob(now) else {
            return MetadataRecheck::NoInformation;
        };
        // By AAGUID, or — for a U2F authenticator, which has none — by the
        // attestation certificate's key identifier, as at registration.
        let entry = info
            .aaguid
            .as_deref()
            .and_then(super::mds::parse_aaguid)
            .and_then(|a| blob.by_aaguid(&a).cloned())
            .or_else(|| {
                info.key_identifiers
                    .iter()
                    .find_map(|k| blob.by_key_identifier(k).cloned())
            });
        let Some(entry) = entry else {
            return MetadataRecheck::NoInformation;
        };
        if let Some(status) = entry.compromise_of_leaf(info.certificate_sha256.as_deref()) {
            return MetadataRecheck::Compromised(status.to_string());
        }
        MetadataRecheck::Clear {
            certification_status: entry.certification_status().map(str::to_string),
        }
    }

    /// Whether a root with this SHA-256 fingerprint (hex, as
    /// [`AttestationInfo::configured_root_sha256`] records it) is configured
    /// now. A record whose root has since been removed no longer counts
    /// toward a requirement.
    pub fn has_configured_root(&self, sha256: &str) -> bool {
        self.configured
            .iter()
            .any(|c| x509::fingerprint(&c.der).eq_ignore_ascii_case(sha256))
    }

    /// The current BLOB, if MDS is enabled and the one held is current.
    fn current_blob(&self, now: u64) -> Option<Arc<MdsBlob>> {
        if !self.mds_enabled {
            return None;
        }
        self.read()
            .blob
            .as_ref()
            .filter(|b| b.is_current(now))
            .cloned()
    }

    /// What to record for a statement whose format checks all passed
    /// (class (a) is the format's; everything here is class (b): it never
    /// refuses).
    pub(crate) fn evaluate(&self, ev: &Evidence<'_>, now: u64) -> AttestationInfo {
        let mut info = AttestationInfo::new(
            AttestationTrust::Unverified,
            ev.format,
            ev.attestation_type,
            now,
        );
        info.aaguid = ev.aaguid.filter(|a| *a != [0; 16]).map(fmt_uuid);
        info.certificate_sha256 = ev.chain.first().map(|c| x509::fingerprint(c));
        info.key_identifiers = ev.key_identifiers.clone();

        let blob = self.current_blob(now);
        let entry: Option<Arc<MdsEntry>> = blob.as_ref().and_then(|b| {
            ev.aaguid
                .filter(|a| *a != [0; 16])
                .and_then(|a| b.by_aaguid(&a).cloned())
                .or_else(|| {
                    ev.key_identifiers
                        .iter()
                        .find_map(|k| b.by_key_identifier(k).cloned())
                })
        });
        if entry.is_some() {
            info.mds_serial = blob.as_ref().map(|b| b.serial());
        }

        let mut anchors: Vec<(&[u8], TrustSource, Option<&ConfiguredRoot>)> = Vec::new();
        if let Some(e) = &entry {
            anchors.extend(
                e.roots
                    .iter()
                    .map(|r| (r.as_slice(), TrustSource::FidoMds, None)),
            );
        }
        for c in &self.configured {
            if c.applies_to(ev.aaguid.as_ref()) {
                anchors.push((c.der.as_slice(), TrustSource::Configured, Some(c)));
            }
        }
        if anchors.is_empty() {
            info.reason = Some(if self.mds_enabled && blob.is_none() {
                UnverifiedReason::MetadataUnavailable
            } else if !self.mds_enabled && self.configured.is_empty() {
                UnverifiedReason::TrustNotConfigured
            } else {
                UnverifiedReason::NoTrustAnchor
            });
            return info;
        }
        let ders: Vec<&[u8]> = anchors.iter().map(|a| a.0).collect();
        let now_i = i64::try_from(now).unwrap_or(i64::MAX);
        let Ok(i) = x509::validate_chain(ev.chain, &ders, now_i) else {
            info.reason = Some(UnverifiedReason::ChainNotTrusted);
            return info;
        };
        let (_, source, configured) = anchors[i];
        info.trust_source = Some(source);
        info.configured_root_sha256 = configured.map(|c| x509::fingerprint(&c.der));
        // A compromise the metadata reports for this model (or this
        // attestation certificate) applies whichever root the chain reached:
        // a configured root does not make a revoked model trustworthy.
        if let Some(e) = &entry
            && let Some(status) = e.compromise(ev.chain)
        {
            tracing::warn!(
                security_alert = true,
                format = ev.format,
                aaguid = info.aaguid.as_deref().unwrap_or("-"),
                status,
                trust_source = ?source,
                "attestation chains to a trusted root but FIDO metadata reports it \
                 compromised; recorded untrusted"
            );
            info.certification_status = e.certification_status().map(str::to_string);
            info.latest_status = e.latest_status().map(str::to_string);
            info.trust = AttestationTrust::Untrusted;
            info.reason = Some(UnverifiedReason::StatusCompromised);
            return info;
        }
        // What the metadata entry says otherwise (its description and
        // certification) is reported only when the entry's own roots verified
        // the chain: a configured root that issues for a claimed AAGUID does
        // not inherit that model's certification.
        let entry = entry.filter(|_| source == TrustSource::FidoMds);
        if entry.is_none() {
            info.mds_serial = None;
        }
        info.description = entry
            .as_ref()
            .and_then(|e| e.description.clone())
            .or_else(|| configured.and_then(|c| c.description.clone()));
        if let Some(e) = &entry {
            info.certification_status = e.certification_status().map(str::to_string);
            info.latest_status = e.latest_status().map(str::to_string);
        }
        info.trust = AttestationTrust::Verified;
        info
    }
}

fn fmt_uuid(a: [u8; 16]) -> String {
    uuid::Uuid::from_bytes(a).hyphenated().to_string()
}
