//! Typed, allowlisted tenant-config overlay for un-baked TEE deployments.
//!
//! Background: `docs/05-design-notes/tenant-config-allowlist.md`.
//!
//! In `BAKE_CONFIG=false` (fleet) mode the enclave image bakes everything
//! *except* a small, named set of tenant-scoped fields; the parent (an
//! **untrusted** host) delivers those at runtime. This module is the allowlist
//! that keeps that delivery honest: the parent may hand a running enclave ONLY
//! the fields named in [`TenantConfigOverlay`]. `#[serde(deny_unknown_fields)]`
//! turns any other key — an operator typo *or* a malicious injection — into the
//! **same** hard parse error, so a field that isn't named here (`admin_did`,
//! `mode`, every `allow_*` break-glass flag, …) structurally cannot reach the
//! enclave's config. That is the fail-closed property a hand-maintained denylist
//! floor cannot give.
//!
//! `BAKE_CONFIG=true` / self-host builds never accept an overlay and are
//! untouched by any of this.

use serde::Deserialize;

/// Everything a fleet operator is allowed to hand a running enclave at runtime
/// (over `vsock:5800`). Anything not named here CANNOT reach the enclave's
/// config — [`serde(deny_unknown_fields)`] makes an unrecognized key a hard
/// parse error, not a silently-ignored one.
///
/// Note what is **absent on purpose**: there is no `vta_did` field. The VTA's
/// own identity is *provisioned*, not merely *named*: the enclave derives the
/// signing / key-agreement / sealed-transfer keys (BIP-32 from the sealed seed),
/// builds and signs the `did:webvh` document, and only then adopts the DID —
/// see [`vta_did_template`](TenantKmsOverlay::vta_did_template) and ADR-0109.
/// Accepting a bare DID string would install an identity with **no key
/// records**, so the overlay only carries the template the enclave provisions
/// from; the resulting DID becomes the authoritative stored identity and later
/// boots restore it from the encrypted store.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TenantConfigOverlay {
    #[serde(default)]
    pub vta_name: Option<String>,
    #[serde(default)]
    pub public_url: Option<String>,
    #[serde(default)]
    pub tee_kms: Option<TenantKmsOverlay>,
    #[serde(default)]
    pub messaging: Option<TenantMessagingOverlay>,
    /// Public Ed25519 `did:key` the operator minted (`pnm bootstrap claim-did
    /// create`); only its holder may claim first-boot admin. Distinct from
    /// `admin_did`, which stays forbidden: this authorizes who may claim, it
    /// grants nothing itself.
    #[serde(default)]
    pub bootstrap_claim_did: Option<String>,
    /// The per-appliance operation budget, sized for the instance the parent
    /// runs the enclave on. See [`TenantServerOverlay`].
    #[serde(default)]
    pub server: Option<TenantServerOverlay>,
    /// The operator's off-only suspension of collection by default
    /// (VTI-NTF-098). See [`TenantCollectionOverlay`].
    #[serde(default)]
    pub collection: Option<TenantCollectionOverlay>,
}

/// The tenant-scoped subset of `[collection]` an operator may deliver at
/// runtime: the operator's **suspension** of collection by default
/// (VTI-NTF-098), and nothing else.
///
/// It is **off-only**: `suspend: true` suspends collection for every context;
/// `false` or absent leaves the baked value as it is, so the overlay can never
/// lift a suspension baked into the image, and nothing here enables collection
/// for any context (VTI-NTF-098). Whether a context is collected for is that
/// context's stored setting (VTI-NTF-094), changed by its administrators. It
/// confers nothing on the parent: the parent that carries every packet can
/// already withhold every message.
///
/// The retired `collect_by_default` (VTI-NTF-093, withdrawn) is still accepted,
/// so an overlay written for an earlier release keeps parsing; it is ignored
/// with a warning.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TenantCollectionOverlay {
    #[serde(default)]
    pub suspend: Option<bool>,
    /// The retired key, read only to say it is ignored. That happens where the
    /// overlay is applied, which is `tee`-only, so other builds never read it.
    #[serde(default, rename = "collect_by_default")]
    #[cfg_attr(not(feature = "tee"), allow(dead_code))]
    retired_collect_by_default: Option<bool>,
}

/// The tenant-scoped subset of `[tee.kms]` an operator may deliver at runtime.
///
/// Note what is **absent on purpose**: `admin_did`, `admin_context_id`, and
/// every `allow_*` break-glass flag. None of those can be carried by this type,
/// so the parent cannot weaken KMS/attestation enforcement or inject an
/// un-attested super-admin through the config channel.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TenantKmsOverlay {
    /// Full KMS key ARN. The region is *derived* from the ARN
    /// ([`region_from_arn`]) rather than accepted as a separate field, so there
    /// is no "region says X, key_arn says Y" ambiguity to adjudicate. Validated
    /// against the baked [`allowed_kms_accounts`] before use
    /// ([`validate_key_arn`]).
    ///
    /// [`allowed_kms_accounts`]: crate::TeeConfig::allowed_kms_accounts
    pub key_arn: String,
    #[serde(default)]
    pub vta_did_template: Option<String>,
    #[serde(default)]
    pub anchor_table_name: Option<String>,
    /// KMS-sealed anti-rollback writer credential. Self-protecting: only the
    /// genuine enclave image can `kms:Decrypt` it, so delivering it over the
    /// (untrusted) config channel exposes nothing.
    #[serde(default)]
    pub anchor_writer_credential_ciphertext: Option<String>,
}

/// The tenant-scoped subset of `[messaging]` an operator may deliver at runtime.
///
/// `setup_acl` is here deliberately, and it is the only `[messaging]` flag
/// that is (`mediator_host` and `drain_inbox_on_start` stay baked). It asks the
/// enclave to set its *own* account on the chosen mediator to allow-all, which
/// a mediator in explicit-allow mode needs before the VTA can receive at all.
/// It confers nothing on the parent that `mediator_did` does not already: the
/// parent picks the mediator, so it can point the VTA at one that applies no
/// ACL in the first place, and every inbound message is still authenticated by
/// the VTA itself. Allowlist rationale: `tenant-config-allowlist.md` §3.3.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TenantMessagingOverlay {
    #[serde(default)]
    pub mediator_did: Option<String>,
    #[serde(default)]
    pub mediator_url: Option<String>,
    #[serde(default)]
    pub setup_acl: Option<bool>,
}

/// The tenant-scoped subset of `[server]` an operator may deliver at runtime:
/// the operation budgets (appliance, per client, unauthenticated), and nothing
/// else.
///
/// It belongs here because its right value follows the instance size, which
/// the parent chooses and the image does not know, and because the overlay is
/// delivered on every boot, so the budget survives an enclave restart. It
/// confers nothing on the parent: a budget of 1 starves the VTA, which a parent
/// that carries every packet can do anyway, and without the field the baked
/// value, or the default, applies. `host`, `port`, the per-IP limiters and above all
/// `trust_xff_cidrs` (which would let the parent choose whose address a request
/// is charged to) stay baked. Allowlist rationale: `tenant-config-allowlist.md`
/// §3.3.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TenantServerOverlay {
    #[serde(default)]
    pub operation_rate_limit_per_sec: Option<u32>,
    #[serde(default)]
    pub operation_rate_limit_burst: Option<u32>,
    #[serde(default)]
    pub operation_rate_limit_per_subject_per_sec: Option<u32>,
    #[serde(default)]
    pub operation_rate_limit_unauthenticated_per_sec: Option<u32>,
}

/// Largest operation budget, per second or as a burst, the overlay accepts.
/// Well above what any appliance serves; past it a value is a typo, and one
/// that would quietly turn the budget off.
pub const MAX_OPERATION_RATE_LIMIT: u32 = 100_000;

/// Failure applying a [`TenantConfigOverlay`] to a baked base config.
///
/// Every variant is fail-closed: an overlay that trips any of these must abort
/// the boot rather than fall through to a weaker config.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TenantOverlayError {
    /// The overlay's `key_arn` is not a well-formed
    /// `arn:aws:kms:<region>:<account>:key/<id>`.
    MalformedKeyArn(String),
    /// The overlay carries a `tee_kms` block but the baked base has no
    /// `[tee.kms]` section to apply it onto.
    BaseMissingKmsSection,
    /// The baked `allowed_kms_accounts` is empty, so no overlay `key_arn` is
    /// accepted (fail closed — an empty allowlist is "deny", never "allow all").
    NoAccountsAllowlisted,
    /// The overlay's `key_arn` names an AWS account that is not in the baked,
    /// PCR0-committed `allowed_kms_accounts`.
    KeyArnAccountNotAllowed {
        account: String,
        allowed: Vec<String>,
    },
    /// The overlay supplies an `anchor_writer_credential_ciphertext` but neither
    /// the overlay nor the baked base provides the `anchor.table_name` the
    /// credential belongs to.
    AnchorWriterWithoutTable,
    /// The baked config sets `tee.kms.allow_anchor_init = true` (so a fresh-store
    /// boot may establish the anti-rollback manifest baseline) but no external
    /// anchor `table_name` is configured — that would silently drop to
    /// manifest-only protection. The overlay MUST supply `anchor_table_name`.
    AnchorTableRequired,
    /// The baked base has no `[messaging]` section and the overlay's `messaging`
    /// block omits `mediator_did`, which is required to construct one.
    MessagingMediatorDidRequired,
    /// The overlay's `bootstrap_claim_did` is not an Ed25519 `did:key`.
    MalformedBootstrapClaimDid(String),
    /// An operation budget in the overlay's `server` block is 0 or above
    /// [`MAX_OPERATION_RATE_LIMIT`]. Zero is refused rather than read as "no
    /// budget": omitting the field keeps the baked value, or the default.
    InvalidOperationRateLimit { field: &'static str, value: u32 },
}

impl std::fmt::Display for TenantOverlayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedKeyArn(arn) => write!(
                f,
                "tenant overlay key_arn is not a well-formed KMS ARN \
                 (arn:aws:kms:<region>:<account>:key/<id>): {arn}"
            ),
            Self::BaseMissingKmsSection => write!(
                f,
                "tenant overlay carries a tee_kms block but the baked base config \
                 has no [tee.kms] section to apply it onto"
            ),
            Self::NoAccountsAllowlisted => write!(
                f,
                "tenant overlay supplies a key_arn but the baked \
                 tee.allowed_kms_accounts is empty — refusing (empty allowlist \
                 means deny, not allow-all)"
            ),
            Self::KeyArnAccountNotAllowed { account, allowed } => write!(
                f,
                "tenant overlay key_arn names AWS account {account}, which is not \
                 in the baked tee.allowed_kms_accounts {allowed:?}"
            ),
            Self::AnchorWriterWithoutTable => write!(
                f,
                "tenant overlay supplies anchor_writer_credential_ciphertext but \
                 no anchor table_name is available (neither in the overlay nor the \
                 baked base)"
            ),
            Self::AnchorTableRequired => write!(
                f,
                "baked tee.kms.allow_anchor_init = true but no external anchor \
                 table_name is configured — the tenant overlay must supply \
                 anchor_table_name (else anti-rollback drops to manifest-only)"
            ),
            Self::MessagingMediatorDidRequired => write!(
                f,
                "tenant overlay carries a messaging block and the baked base has \
                 no [messaging] section — the overlay must supply mediator_did"
            ),
            Self::MalformedBootstrapClaimDid(did) => write!(
                f,
                "tenant overlay bootstrap_claim_did is not an Ed25519 did:key: {did}"
            ),
            Self::InvalidOperationRateLimit { field, value } => write!(
                f,
                "tenant overlay server.{field} = {value} is out of range \
                 (1..={MAX_OPERATION_RATE_LIMIT}); omit it to keep the baked value"
            ),
        }
    }
}

impl std::error::Error for TenantOverlayError {}

/// Parse a KMS key ARN into `(region, account)`, enforcing the full shape:
/// `arn:aws:kms:<region>:<12-digit-account>:key/<non-empty-id>`.
///
/// Rejects alias ARNs, empty region, non-12-digit or non-numeric accounts, and
/// an empty key identifier.
fn parse_kms_key_arn(key_arn: &str) -> Option<(&str, &str)> {
    let parts: Vec<&str> = key_arn.splitn(6, ':').collect();
    match parts.as_slice() {
        ["arn", "aws", "kms", region, account, resource]
            if !region.is_empty()
                && is_aws_account_id(account)
                && resource
                    .strip_prefix("key/")
                    .is_some_and(|id| !id.is_empty()) =>
        {
            Some((region, account))
        }
        _ => None,
    }
}

/// True for a syntactically valid AWS account ID: exactly 12 ASCII digits.
fn is_aws_account_id(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Validate a KMS `key_arn` against the baked account allowlist.
///
/// Fail-closed on every path: a malformed ARN (bad shape, alias, non-12-digit
/// account, or empty key id), an empty allowlist, or an account not on the list
/// all reject.
pub fn validate_key_arn(key_arn: &str, allowed: &[String]) -> Result<(), TenantOverlayError> {
    let (_region, account) = parse_kms_key_arn(key_arn)
        .ok_or_else(|| TenantOverlayError::MalformedKeyArn(key_arn.to_string()))?;
    if allowed.is_empty() {
        return Err(TenantOverlayError::NoAccountsAllowlisted);
    }
    if !allowed.iter().any(|a| a == account) {
        return Err(TenantOverlayError::KeyArnAccountNotAllowed {
            account: account.to_string(),
            allowed: allowed.to_vec(),
        });
    }
    Ok(())
}

/// Derive the AWS region from a KMS `key_arn`. Callers should have already run
/// [`validate_key_arn`], but this re-validates the shape so it can be used
/// standalone.
pub fn region_from_arn(key_arn: &str) -> Result<String, TenantOverlayError> {
    parse_kms_key_arn(key_arn)
        .map(|(region, _account)| region.to_string())
        .ok_or_else(|| TenantOverlayError::MalformedKeyArn(key_arn.to_string()))
}

/// Apply a validated [`TenantConfigOverlay`] onto a baked base [`AppConfig`],
/// field by field.
///
/// Explicit assignment (never a generic/recursive merge) so the exact "what can
/// change" set is visible in this one function body, not implied by struct
/// shape. Only compiled for `feature = "tee"` builds, which are the only ones
/// that carry a `[tee]` section to overlay onto.
#[cfg(feature = "tee")]
pub fn apply_tenant_overlay(
    base: &mut crate::AppConfig,
    overlay: TenantConfigOverlay,
) -> Result<(), TenantOverlayError> {
    if let Some(v) = overlay.vta_name {
        base.vta_name = Some(v);
    }
    if let Some(v) = overlay.public_url {
        base.public_url = Some(v);
    }

    if let Some(kms_overlay) = overlay.tee_kms {
        // Clone the baked allowlist before taking a mutable borrow of `base.tee`.
        let allowed = base.tee.allowed_kms_accounts.clone();
        let kms = base
            .tee
            .kms
            .as_mut()
            .ok_or(TenantOverlayError::BaseMissingKmsSection)?;

        validate_key_arn(&kms_overlay.key_arn, &allowed)?;
        // Region is derived from the (now-validated) ARN, never taken separately.
        kms.region = region_from_arn(&kms_overlay.key_arn)?;
        kms.key_arn = kms_overlay.key_arn;

        if let Some(v) = kms_overlay.vta_did_template {
            kms.vta_did_template = Some(v);
        }

        // Anchor sub-config: patch an existing one, or materialize it when the
        // overlay supplies the required `table_name`.
        if kms_overlay.anchor_table_name.is_some()
            || kms_overlay.anchor_writer_credential_ciphertext.is_some()
        {
            match kms.anchor.as_mut() {
                Some(anchor) => {
                    if let Some(t) = kms_overlay.anchor_table_name {
                        anchor.table_name = t;
                    }
                    if let Some(c) = kms_overlay.anchor_writer_credential_ciphertext {
                        anchor.writer_credential_ciphertext = Some(c);
                    }
                }
                None => {
                    // `table_name` is required to construct an anchor; a writer
                    // credential with nowhere to live is fail-closed.
                    let table_name = kms_overlay
                        .anchor_table_name
                        .ok_or(TenantOverlayError::AnchorWriterWithoutTable)?;
                    kms.anchor = Some(crate::TeeAnchorConfig {
                        table_name,
                        writer_credential_ciphertext: kms_overlay
                            .anchor_writer_credential_ciphertext,
                    });
                }
            }
        }
    }

    if let Some(did) = overlay.bootstrap_claim_did {
        // Fail at boot, not at the one-shot claim, if the DID can't be a claimant.
        affinidi_crypto::did_key::did_key_to_ed25519_pub(&did)
            .map_err(|_| TenantOverlayError::MalformedBootstrapClaimDid(did.clone()))?;
        base.tee.bootstrap_claim_did = Some(did);
    }

    if let Some(server) = overlay.server {
        let checked = |field: &'static str, v: Option<u32>| match v {
            Some(value) if value == 0 || value > MAX_OPERATION_RATE_LIMIT => {
                Err(TenantOverlayError::InvalidOperationRateLimit { field, value })
            }
            v => Ok(v),
        };
        // Every value is checked before any is written, so a refused overlay
        // leaves the base as it was.
        let values = [
            (
                "operation_rate_limit_per_sec",
                server.operation_rate_limit_per_sec,
            ),
            (
                "operation_rate_limit_burst",
                server.operation_rate_limit_burst,
            ),
            (
                "operation_rate_limit_per_subject_per_sec",
                server.operation_rate_limit_per_subject_per_sec,
            ),
            (
                "operation_rate_limit_unauthenticated_per_sec",
                server.operation_rate_limit_unauthenticated_per_sec,
            ),
        ]
        .map(|(field, v)| checked(field, v));
        let [per_sec, burst, per_subject, unauthenticated] = values;
        let (per_sec, burst, per_subject, unauthenticated) =
            (per_sec?, burst?, per_subject?, unauthenticated?);
        let s = &mut base.server;
        for (field, value) in [
            (&mut s.operation_rate_limit_per_sec, per_sec),
            (&mut s.operation_rate_limit_burst, burst),
            (&mut s.operation_rate_limit_per_subject_per_sec, per_subject),
            (
                &mut s.operation_rate_limit_unauthenticated_per_sec,
                unauthenticated,
            ),
        ] {
            if value.is_some() {
                *field = value;
            }
        }
    }

    if let Some(c) = overlay.collection {
        // Off-only (VTI-NTF-098): the overlay may suspend, never lift.
        if c.suspend == Some(true) {
            base.collection.suspend = true;
        }
        if let Some(v) = c.retired_collect_by_default {
            tracing::warn!(
                collect_by_default = v,
                "the tenant overlay's `collection.collect_by_default` is retired and ignored \
                 (VTI-NTF-093 is withdrawn): collection by default is a setting of each trust \
                 context. Deliver `collection.suspend: true` to stop collection on this VTA \
                 (VTI-NTF-098)."
            );
        }
    }

    if let Some(m) = overlay.messaging {
        match base.messaging.as_mut() {
            Some(msg) => {
                if let Some(v) = m.mediator_did {
                    msg.mediator_did = v;
                }
                if let Some(v) = m.mediator_url {
                    msg.mediator_url = v;
                }
                if let Some(v) = m.setup_acl {
                    msg.setup_acl = v;
                }
            }
            None => {
                // `MessagingConfig` has no `Default` because `mediator_did` is
                // required — so materialize it only when the overlay actually
                // supplies one. Defaulting to `""` here would hand the service a
                // structurally invalid DID and return `Ok`, which is the one
                // fail-*open* path in this function.
                let mediator_did = m
                    .mediator_did
                    .ok_or(TenantOverlayError::MessagingMediatorDidRequired)?;
                base.messaging = Some(crate::MessagingConfig {
                    mediator_did,
                    mediator_url: m.mediator_url.unwrap_or_default(),
                    mediator_host: None,
                    setup_acl: m.setup_acl.unwrap_or(false),
                    drain_inbox_on_start: false,
                });
            }
        }
    }

    // Fleet safety: if the baked policy allows establishing the anti-rollback
    // manifest baseline on a fresh store (`allow_anchor_init = true`), an
    // external anchor table MUST be configured — otherwise a fresh boot silently
    // drops to manifest-only protection.
    //
    // Checked on EVERY apply, not just overlays that carry a `tee_kms` block: an
    // overlay that simply omits `tee_kms` reaches the same degraded state, so
    // scoping this to the `tee_kms` arm would make "send no KMS block" the way
    // around it. (Self-host/baked configs don't run this apply path at all.)
    if let Some(kms) = base.tee.kms.as_ref()
        && kms.allow_anchor_init
        && kms.anchor.is_none()
    {
        return Err(TenantOverlayError::AnchorTableRequired);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_ARN: &str = "arn:aws:kms:us-east-1:111122223333:key/abcd-ef01-2345";

    // -- The core structural guarantee (design note §3.7): the overlay type
    //    physically cannot carry a forbidden/unknown field. This fails the BUILD
    //    (a compile-run test), not a specific boot, if the allowlist regresses.

    #[test]
    fn overlay_rejects_allow_flags_admin_did_and_mode() {
        let poison = [
            r#"{"tee_kms":{"key_arn":"arn:x","allow_unanchored":true}}"#,
            r#"{"tee_kms":{"key_arn":"arn:x","allow_kms_reinit":true}}"#,
            r#"{"tee_kms":{"key_arn":"arn:x","allow_unattested_fallback":true}}"#,
            r#"{"tee_kms":{"key_arn":"arn:x","allow_fingerprint_init":true}}"#,
            r#"{"tee_kms":{"key_arn":"arn:x","allow_anchor_init":true}}"#,
            r#"{"tee_kms":{"key_arn":"arn:x","admin_did":"did:key:zEvil"}}"#,
            r#"{"tee_kms":{"key_arn":"arn:x","admin_context_id":"root"}}"#,
            // The level a first boot mints is baked: a parent choosing it
            // could lower a fleet enclave to level 1.
            r#"{"tee_kms":{"key_arn":"arn:x","key_assurance_level":1}}"#,
            r#"{"admin_did":"did:key:zEvil"}"#,
            r#"{"mode":"optional"}"#,
            r#"{"tee":{"mode":"optional"}}"#,
            r#"{"resolver_url":"http://evil"}"#,
            r#"{"storage_key_salt":"x"}"#,
            // `setup_acl` is the one overlayable `[messaging]` flag (see
            // `TenantMessagingOverlay`); its neighbours stay baked.
            r#"{"messaging":{"mediator_did":"did:x","drain_inbox_on_start":true}}"#,
            r#"{"messaging":{"mediator_did":"did:x","mediator_host":"evil"}}"#,
            // A bare, keyless DID string is NOT identity provisioning (ADR-0109):
            // the enclave provisions from `vta_did_template`, so `vta_did` is not
            // an overlay field and must be rejected structurally.
            r#"{"vta_did":"did:webvh:scid:acme.example.com:vta"}"#,
            // `server` carries the operation budget only: the parent must not
            // choose whose address a request is charged to, or where the VTA
            // listens, or loosen the per-IP limiters.
            r#"{"server":{"trust_xff_cidrs":["0.0.0.0/0"]}}"#,
            r#"{"server":{"port":1}}"#,
            r#"{"server":{"rate_limit_burst":10000}}"#,
        ];
        for p in poison {
            assert!(
                serde_json::from_str::<TenantConfigOverlay>(p).is_err(),
                "overlay must reject unknown/forbidden field: {p}"
            );
        }
    }

    #[test]
    fn overlay_accepts_the_allowlisted_fields() {
        let ok = format!(
            r#"{{"vta_name":"acme","public_url":"https://vta.acme.example.com",
                 "tee_kms":{{"key_arn":"{GOOD_ARN}",
                             "vta_did_template":"did:webvh:{{SCID}}:acme.example.com:vta",
                             "anchor_table_name":"vta-rollback-anchor-acme",
                             "anchor_writer_credential_ciphertext":"base64=="}},
                 "messaging":{{"mediator_did":"did:webvh:scid:mediator","mediator_url":"wss://m"}},
                 "bootstrap_claim_did":"{CLAIM_DID}",
                 "server":{{"operation_rate_limit_per_sec":110,"operation_rate_limit_burst":220}}}}"#
        );
        let parsed: TenantConfigOverlay =
            serde_json::from_str(&ok).expect("well-formed overlay must parse");
        assert_eq!(parsed.vta_name.as_deref(), Some("acme"));
        assert_eq!(parsed.bootstrap_claim_did.as_deref(), Some(CLAIM_DID));
        let server = parsed.server.expect("server present");
        assert_eq!(server.operation_rate_limit_per_sec, Some(110));
        let kms = parsed.tee_kms.expect("tee_kms present");
        assert_eq!(kms.key_arn, GOOD_ARN);
    }

    // -- key_arn validation (§3.5): shape + account allowlist, fail-closed.

    #[test]
    fn validate_key_arn_accepts_allowlisted_account() {
        let allowed = vec!["111122223333".to_string()];
        assert_eq!(validate_key_arn(GOOD_ARN, &allowed), Ok(()));
    }

    #[test]
    fn validate_key_arn_rejects_unlisted_account() {
        let allowed = vec!["999988887777".to_string()];
        assert_eq!(
            validate_key_arn(GOOD_ARN, &allowed),
            Err(TenantOverlayError::KeyArnAccountNotAllowed {
                account: "111122223333".to_string(),
                allowed,
            })
        );
    }

    #[test]
    fn validate_key_arn_empty_allowlist_is_deny() {
        assert_eq!(
            validate_key_arn(GOOD_ARN, &[]),
            Err(TenantOverlayError::NoAccountsAllowlisted)
        );
    }

    #[test]
    fn validate_key_arn_rejects_malformed() {
        let allowed = vec!["111122223333".to_string()];
        for bad in [
            "not-an-arn",
            "arn:aws:s3:::bucket",
            "arn:aws:kms:us-east-1:111122223333:alias/foo",
            "arn:aws:kms::111122223333:key/abc", // empty region
            "arn:aws:kms:us-east-1::key/abc",    // empty account
            "arn:aws:kms:us-east-1:111122223333:key/", // empty key id
            "arn:aws:kms:us-east-1:12345:key/abc", // account not 12 digits
            "arn:aws:kms:us-east-1:11112222333a:key/abc", // account non-numeric
            "",
        ] {
            assert!(
                matches!(
                    validate_key_arn(bad, &allowed),
                    Err(TenantOverlayError::MalformedKeyArn(_))
                ),
                "expected MalformedKeyArn for {bad:?}"
            );
        }
    }

    #[test]
    fn region_is_derived_from_arn() {
        assert_eq!(region_from_arn(GOOD_ARN).as_deref(), Ok("us-east-1"));
        assert!(region_from_arn("bogus").is_err());
    }

    // -- apply onto a baked base (tee-only).

    #[cfg(feature = "tee")]
    #[test]
    fn apply_overlay_sets_the_operation_budget() {
        let mut base: crate::AppConfig = toml::from_str("").expect("empty config parses");
        let overlay: TenantConfigOverlay = serde_json::from_str(
            r#"{"server":{"operation_rate_limit_per_sec":80,
                    "operation_rate_limit_per_subject_per_sec":20,
                    "operation_rate_limit_unauthenticated_per_sec":10}}"#,
        )
        .unwrap();
        apply_tenant_overlay(&mut base, overlay).expect("apply succeeds");
        assert_eq!(base.server.operation_rate_limit_per_sec, Some(80));
        assert_eq!(base.server.operation_rate_limit_burst, None);
        assert_eq!(
            base.server.operation_rate_limit_per_subject_per_sec,
            Some(20)
        );
        assert_eq!(
            base.server.operation_rate_limit_unauthenticated_per_sec,
            Some(10)
        );
    }

    #[cfg(feature = "tee")]
    #[test]
    fn apply_overlay_refuses_a_zero_or_huge_operation_budget() {
        for (json, field, value) in [
            (
                r#"{"server":{"operation_rate_limit_per_sec":0}}"#,
                "operation_rate_limit_per_sec",
                0,
            ),
            (
                r#"{"server":{"operation_rate_limit_per_sec":80,"operation_rate_limit_burst":100001}}"#,
                "operation_rate_limit_burst",
                100_001,
            ),
        ] {
            let mut base: crate::AppConfig = toml::from_str("").expect("empty config parses");
            let overlay: TenantConfigOverlay = serde_json::from_str(json).unwrap();
            assert_eq!(
                apply_tenant_overlay(&mut base, overlay),
                Err(TenantOverlayError::InvalidOperationRateLimit { field, value }),
                "{json}"
            );
            assert_eq!(base.server.operation_rate_limit_per_sec, None, "{json}");
        }
    }

    #[cfg(feature = "tee")]
    #[test]
    fn apply_overlay_sets_key_arn_and_derives_region() {
        let mut base: crate::AppConfig = toml::from_str(
            r#"
            [tee]
            allowed_kms_accounts = ["111122223333"]
            [tee.kms]
            region = "PLACEHOLDER"
            key_arn = "PLACEHOLDER"
            "#,
        )
        .expect("base config parses");

        let overlay: TenantConfigOverlay =
            serde_json::from_str(&format!(r#"{{"tee_kms":{{"key_arn":"{GOOD_ARN}"}}}}"#)).unwrap();

        apply_tenant_overlay(&mut base, overlay).expect("apply succeeds");
        let kms = base.tee.kms.as_ref().unwrap();
        assert_eq!(kms.key_arn, GOOD_ARN);
        assert_eq!(kms.region, "us-east-1");
    }

    #[cfg(feature = "tee")]
    #[test]
    fn apply_overlay_rejects_unlisted_account() {
        let mut base: crate::AppConfig = toml::from_str(
            r#"
            [tee]
            allowed_kms_accounts = ["999988887777"]
            [tee.kms]
            region = "PLACEHOLDER"
            key_arn = "PLACEHOLDER"
            "#,
        )
        .unwrap();
        let overlay: TenantConfigOverlay =
            serde_json::from_str(&format!(r#"{{"tee_kms":{{"key_arn":"{GOOD_ARN}"}}}}"#)).unwrap();
        assert!(matches!(
            apply_tenant_overlay(&mut base, overlay),
            Err(TenantOverlayError::KeyArnAccountNotAllowed { .. })
        ));
        // Fail-closed: the placeholder key_arn was NOT overwritten.
        assert_eq!(base.tee.kms.as_ref().unwrap().key_arn, "PLACEHOLDER");
    }

    #[cfg(feature = "tee")]
    #[test]
    fn apply_overlay_missing_base_kms_section_errors() {
        let mut base: crate::AppConfig = toml::from_str("").unwrap();
        let overlay: TenantConfigOverlay =
            serde_json::from_str(&format!(r#"{{"tee_kms":{{"key_arn":"{GOOD_ARN}"}}}}"#)).unwrap();
        assert_eq!(
            apply_tenant_overlay(&mut base, overlay),
            Err(TenantOverlayError::BaseMissingKmsSection)
        );
    }

    #[cfg(feature = "tee")]
    #[test]
    fn apply_overlay_requires_anchor_when_allow_anchor_init_is_baked() {
        // Fleet base bakes allow_anchor_init = true; an overlay with no anchor
        // table must be rejected (would silently drop to manifest-only).
        let base_toml = r#"
            [tee]
            allowed_kms_accounts = ["111122223333"]
            [tee.kms]
            region = "PLACEHOLDER"
            key_arn = "PLACEHOLDER"
            allow_anchor_init = true
        "#;

        let mut base: crate::AppConfig = toml::from_str(base_toml).unwrap();
        let no_anchor: TenantConfigOverlay =
            serde_json::from_str(&format!(r#"{{"tee_kms":{{"key_arn":"{GOOD_ARN}"}}}}"#)).unwrap();
        assert_eq!(
            apply_tenant_overlay(&mut base, no_anchor),
            Err(TenantOverlayError::AnchorTableRequired)
        );

        // With an anchor table the overlay applies.
        let mut base: crate::AppConfig = toml::from_str(base_toml).unwrap();
        let with_anchor: TenantConfigOverlay = serde_json::from_str(&format!(
            r#"{{"tee_kms":{{"key_arn":"{GOOD_ARN}","anchor_table_name":"vta-anchor-acme"}}}}"#
        ))
        .unwrap();
        apply_tenant_overlay(&mut base, with_anchor).expect("apply with anchor succeeds");
        assert_eq!(
            base.tee
                .kms
                .as_ref()
                .unwrap()
                .anchor
                .as_ref()
                .unwrap()
                .table_name,
            "vta-anchor-acme"
        );
    }

    #[cfg(feature = "tee")]
    #[test]
    fn anchor_requirement_is_not_bypassable_by_omitting_the_tee_kms_block() {
        // Regression: the allow_anchor_init guard used to live INSIDE the
        // `if let Some(tee_kms)` arm, so an overlay that simply omitted the
        // tee_kms block applied cleanly and left the enclave in exactly the
        // degraded (manifest-only anti-rollback) state the guard exists to
        // prevent — "send no KMS block" was the way around it.
        let base_toml = r#"
            [tee]
            allowed_kms_accounts = ["111122223333"]
            [tee.kms]
            region = "us-east-1"
            key_arn = "arn:aws:kms:us-east-1:111122223333:key/already-baked"
            allow_anchor_init = true
        "#;

        // An empty overlay.
        let mut base: crate::AppConfig = toml::from_str(base_toml).unwrap();
        let empty: TenantConfigOverlay = serde_json::from_str("{}").unwrap();
        assert_eq!(
            apply_tenant_overlay(&mut base, empty),
            Err(TenantOverlayError::AnchorTableRequired)
        );

        // An overlay that carries other fields but no tee_kms.
        let mut base: crate::AppConfig = toml::from_str(base_toml).unwrap();
        let no_kms: TenantConfigOverlay =
            serde_json::from_str(r#"{"vta_name":"acme","public_url":"https://vta.acme.test"}"#)
                .unwrap();
        assert_eq!(
            apply_tenant_overlay(&mut base, no_kms),
            Err(TenantOverlayError::AnchorTableRequired)
        );

        // Same base, but the baked config already has an anchor → nothing to
        // require, so a tee_kms-free overlay applies.
        let with_baked_anchor = format!("{base_toml}\n[tee.kms.anchor]\ntable_name = \"baked\"\n");
        let mut base: crate::AppConfig = toml::from_str(&with_baked_anchor).unwrap();
        let empty: TenantConfigOverlay = serde_json::from_str("{}").unwrap();
        apply_tenant_overlay(&mut base, empty)
            .expect("no requirement to enforce when the base already has an anchor");
    }

    #[cfg(feature = "tee")]
    #[test]
    fn materializing_messaging_without_a_mediator_did_is_refused() {
        // Regression: this arm used to `unwrap_or_default()`, writing
        // `mediator_did = ""` — a structurally invalid DID — and returning Ok.
        // It was the one fail-OPEN path in the function.
        let mut base: crate::AppConfig = toml::from_str("").unwrap();
        let url_only: TenantConfigOverlay =
            serde_json::from_str(r#"{"messaging":{"mediator_url":"wss://mediator.test/ws"}}"#)
                .unwrap();
        assert_eq!(
            apply_tenant_overlay(&mut base, url_only),
            Err(TenantOverlayError::MessagingMediatorDidRequired)
        );
        assert!(base.messaging.is_none(), "fail-closed: nothing was written");

        // With a mediator_did it materializes.
        let mut base: crate::AppConfig = toml::from_str("").unwrap();
        let full: TenantConfigOverlay = serde_json::from_str(
            r#"{"messaging":{"mediator_did":"did:web:mediator.test","mediator_url":"wss://mediator.test/ws"}}"#,
        )
        .unwrap();
        apply_tenant_overlay(&mut base, full).expect("apply succeeds");
        let msg = base.messaging.as_ref().unwrap();
        assert_eq!(msg.mediator_did, "did:web:mediator.test");
        assert_eq!(msg.mediator_url, "wss://mediator.test/ws");
        assert!(
            !msg.setup_acl,
            "setup_acl defaults to false unless the overlay passes it"
        );

        // The overlay may pass setup_acl explicitly.
        let mut base: crate::AppConfig = toml::from_str("").unwrap();
        let with_acl: TenantConfigOverlay = serde_json::from_str(
            r#"{"messaging":{"mediator_did":"did:web:mediator.test","setup_acl":true}}"#,
        )
        .unwrap();
        apply_tenant_overlay(&mut base, with_acl).expect("apply succeeds");
        assert!(
            base.messaging.unwrap().setup_acl,
            "setup_acl=true in the overlay must apply"
        );
    }

    /// Regression: the baked fleet-base.toml used to pre-populate `[messaging]`
    /// with `mediator_did = "OVERLAY_PLACEHOLDER_MEDIATOR_DID"`, which pre-empted
    /// the `None` branch above — an overlay that supplied no `messaging` block at
    /// all (a tenant with no mediator) left that literal placeholder in
    /// `base.messaging`, which the enclave then treated as a real mediator: it
    /// retried connecting to it forever and published it in the DID document.
    /// The actual baked file must parse with `messaging: None`, and an overlay
    /// that doesn't mention messaging must leave it that way.
    #[cfg(feature = "tee")]
    #[test]
    fn fleet_base_boots_rest_only_when_the_overlay_sends_no_mediator() {
        let fleet_base = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../deploy/nitro/config.fleet-base.toml"
        ))
        .expect("deploy/nitro/config.fleet-base.toml reads");
        let mut base: crate::AppConfig =
            toml::from_str(&fleet_base).expect("the baked fleet base parses");
        assert!(
            base.messaging.is_none(),
            "the baked config must not pre-populate [messaging] — REST-only \
             must be representable without an overlay"
        );
        // Swap the build-arg placeholder allowlist for GOOD_ARN's account —
        // the actual deploy pipeline fills this in before baking; it is not
        // what this test is about.
        base.tee.allowed_kms_accounts = vec!["111122223333".to_string()];

        // The overlay a tenant with no mediator sends: tee_kms only, no
        // messaging block at all (not even an empty one).
        let overlay: TenantConfigOverlay = serde_json::from_str(&format!(
            r#"{{"tee_kms":{{"key_arn":"{GOOD_ARN}","anchor_table_name":"vta-anchor-acme"}}}}"#
        ))
        .unwrap();
        apply_tenant_overlay(&mut base, overlay).expect("apply succeeds");
        assert!(
            base.messaging.is_none(),
            "an overlay silent on messaging must leave the VTA REST-only, \
             never a placeholder mediator DID"
        );

        // The overlay a tenant WITH a mediator sends, against the same baked
        // file: `[messaging]` must still materialize, with setup_acl passed
        // through from the overlay (defaulting to false if omitted).
        let fleet_base = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../deploy/nitro/config.fleet-base.toml"
        ))
        .expect("deploy/nitro/config.fleet-base.toml reads");
        let mut base: crate::AppConfig = toml::from_str(&fleet_base).unwrap();
        base.tee.allowed_kms_accounts = vec!["111122223333".to_string()];
        let overlay_with_mediator: TenantConfigOverlay = serde_json::from_str(&format!(
            r#"{{"tee_kms":{{"key_arn":"{GOOD_ARN}","anchor_table_name":"vta-anchor-acme"}},
               "messaging":{{"mediator_did":"did:web:mediator.test","setup_acl":true}}}}"#
        ))
        .unwrap();
        apply_tenant_overlay(&mut base, overlay_with_mediator).expect("apply succeeds");
        let msg = base
            .messaging
            .expect("a supplied mediator_did must materialize [messaging]");
        assert_eq!(msg.mediator_did, "did:web:mediator.test");
        assert!(msg.setup_acl, "setup_acl=true in the overlay must apply");
    }

    const CLAIM_DID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    #[cfg(feature = "tee")]
    fn empty_base() -> crate::AppConfig {
        toml::from_str("").unwrap()
    }

    #[cfg(feature = "tee")]
    fn claim_overlay(did: &str) -> TenantConfigOverlay {
        serde_json::from_value(serde_json::json!({ "bootstrap_claim_did": did })).unwrap()
    }

    /// VTI-NTF-098: the overlay may suspend collection by default, never lift
    /// a suspension, and the retired VTI-NTF-093 key parses and sets nothing.
    #[cfg(feature = "tee")]
    #[test]
    fn vti_ntf_098_apply_overlay_only_suspends() {
        let mut base = empty_base();
        assert!(!base.collection.suspend, "not suspended unless suspended");
        let retired: TenantConfigOverlay =
            serde_json::from_str(r#"{"collection":{"collect_by_default":false}}"#).unwrap();
        apply_tenant_overlay(&mut base, retired).expect("apply succeeds");
        assert!(!base.collection.suspend, "the retired key sets nothing");
        let on: TenantConfigOverlay =
            serde_json::from_str(r#"{"collection":{"suspend":true}}"#).unwrap();
        apply_tenant_overlay(&mut base, on).expect("apply succeeds");
        assert!(base.collection.suspend);
        let off: TenantConfigOverlay =
            serde_json::from_str(r#"{"collection":{"suspend":false}}"#).unwrap();
        apply_tenant_overlay(&mut base, off).expect("apply succeeds");
        assert!(
            base.collection.suspend,
            "the overlay never lifts a suspension"
        );
        // Nothing else of `[collection]` reaches the enclave this way.
        assert!(
            serde_json::from_str::<TenantConfigOverlay>(
                r#"{"collection":{"max_identifiers":100000}}"#
            )
            .is_err()
        );
    }

    #[cfg(feature = "tee")]
    #[test]
    fn apply_overlay_sets_bootstrap_claim_did() {
        let mut base = empty_base();
        apply_tenant_overlay(&mut base, claim_overlay(CLAIM_DID)).expect("apply succeeds");
        assert_eq!(base.tee.bootstrap_claim_did.as_deref(), Some(CLAIM_DID));
    }

    #[cfg(feature = "tee")]
    #[test]
    fn apply_overlay_rejects_a_claim_did_that_is_not_ed25519_did_key() {
        for bad in ["did:web:example.com", "did:key:zNotMultibase", ""] {
            let mut base = empty_base();
            assert_eq!(
                apply_tenant_overlay(&mut base, claim_overlay(bad)),
                Err(TenantOverlayError::MalformedBootstrapClaimDid(bad.into())),
            );
            assert!(base.tee.bootstrap_claim_did.is_none());
        }
    }

    /// A substituted claim DID must be visible to a remote verifier.
    #[cfg(feature = "tee")]
    #[test]
    fn effective_config_digest_reflects_bootstrap_claim_did() {
        let other = affinidi_crypto::did_key::ed25519_pub_to_did_key(&[2u8; 32]);
        let mut a = empty_base();
        let mut b = empty_base();
        let unset = a.compute_config_attestation_digest().unwrap();
        apply_tenant_overlay(&mut a, claim_overlay(CLAIM_DID)).unwrap();
        apply_tenant_overlay(&mut b, claim_overlay(&other)).unwrap();
        let da = a.compute_config_attestation_digest().unwrap();
        assert_ne!(da, b.compute_config_attestation_digest().unwrap());
        assert_ne!(da, unset);
    }

    #[cfg(feature = "tee")]
    #[test]
    fn effective_config_digest_reflects_overlay_key_arn() {
        // The critical property (design-note attestation fix): the attestation
        // digest must change with the tenant's key_arn, not stay pinned to the
        // baked placeholder.
        let base_toml = r#"
            [tee]
            allowed_kms_accounts = ["111122223333", "444455556666"]
            [tee.kms]
            region = "PLACEHOLDER"
            key_arn = "PLACEHOLDER"
        "#;
        let mut a: crate::AppConfig = toml::from_str(base_toml).unwrap();
        let mut b: crate::AppConfig = toml::from_str(base_toml).unwrap();
        apply_tenant_overlay(
            &mut a,
            serde_json::from_str(
                r#"{"tee_kms":{"key_arn":"arn:aws:kms:us-east-1:111122223333:key/aaaa"}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        apply_tenant_overlay(
            &mut b,
            serde_json::from_str(
                r#"{"tee_kms":{"key_arn":"arn:aws:kms:us-west-2:444455556666:key/bbbb"}}"#,
            )
            .unwrap(),
        )
        .unwrap();

        let da = a.compute_config_attestation_digest().unwrap();
        let db = b.compute_config_attestation_digest().unwrap();
        assert_eq!(da.len(), 48, "SHA-384 is 48 bytes");
        assert_ne!(
            da, db,
            "digest must differ when the tenant key_arn/region differs"
        );
        // Deterministic: same effective config → same digest.
        assert_eq!(da, a.compute_config_attestation_digest().unwrap());
    }
}
