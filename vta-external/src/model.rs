//! The stored account, and its projection onto the wire.
//!
//! [`AccountRecord`] is a **storage record**, not a wire type. The wire shape is
//! `ExternalAccount` from `vti_specs::external::*` (one copy per
//! task module, as the code generator emits them); [`AccountRecord::to_wire`]
//! renders the JSON every one of those copies parses, and the handlers
//! deserialize it into the generated type of the task they answer. Keeping the
//! record separate is what lets it carry what the wire never shows — which seed
//! generation wrapped the secret — without a wire type growing a member.

use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// `active`, `suspended` or `archived` — `AccountState` in the shared schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AccountState {
    Active,
    Suspended,
    Archived,
}

impl AccountState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Archived => "archived",
        }
    }
}

/// The widest scope a binding's consumer may request (`CredentialScopeCeiling`).
/// Absent members confer nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeCeiling {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

/// Who may use an account, and how far (`AccountBinding`). One per consumer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    pub consumer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_ceiling: Option<ScopeCeiling>,
    pub max_ttl_seconds: u32,
    pub rate_per_minute: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_cidrs: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub granted_at: Option<SystemTime>,
}

/// What the record says about a stored secret. The value itself lives in the
/// `external_secrets` keyspace, wrapped; it is never in this record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretInfo {
    pub fingerprint: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub set_at: SystemTime,
    /// The seed generation whose KEK wrapped it. Internal: a seed rotation
    /// keeps every generation, so the secret opens under the generation that
    /// sealed it.
    pub seed_id: u32,
}

/// One external account as the custodian stores it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRecord {
    pub id: String,
    pub label: String,
    pub context: String,
    /// The validated wire `AccountSettings` (it carries `model`). Never a
    /// secret: the schema has nowhere to put one.
    pub settings: Value,
    pub state: AccountState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_material: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<SecretInfo>,
    #[serde(default)]
    pub bindings: Vec<Binding>,
    pub provider_setup_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_probe: Option<Value>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
}

impl AccountRecord {
    /// The account's auth model, from its settings.
    pub fn model(&self) -> &str {
        model_of(&self.settings)
    }

    /// The binding naming `consumer`, if any.
    pub fn binding_for(&self, consumer: &str) -> Option<&Binding> {
        self.bindings.iter().find(|b| b.consumer == consumer)
    }

    /// The account as the wire's `ExternalAccount` JSON. Never a secret, a
    /// private key or a seed generation.
    pub fn to_wire(&self, egress_hosts: &[String]) -> Value {
        let mut out = json!({
            "id": self.id,
            "label": self.label,
            "context": self.context,
            "settings": self.settings,
            "state": self.state.as_str(),
            "bindings": self.bindings,
            "egressHosts": egress_hosts,
            "providerSetupRequired": self.provider_setup_required,
            "createdAt": rfc3339(self.created_at),
            "updatedAt": rfc3339(self.updated_at),
        });
        if let Some(pm) = &self.public_material {
            out["publicMaterial"] = pm.clone();
        }
        if let Some(secret) = &self.secret {
            out["secret"] = json!({
                "fingerprint": secret.fingerprint,
                "setAt": rfc3339(secret.set_at),
            });
        }
        if let Some(probe) = &self.last_probe {
            out["lastProbe"] = probe_on_the_wire(probe);
        }
        // `grantedAt` is a date-time in the schema; the stored form is RFC 3339
        // already, but render it the same way as every other instant.
        if let Some(bindings) = out["bindings"].as_array_mut() {
            for (wire, b) in bindings.iter_mut().zip(&self.bindings) {
                if let Some(at) = b.granted_at {
                    wire["grantedAt"] = Value::String(rfc3339(at));
                }
            }
        }
        out
    }
}

/// A stored probe report as `external/_shared/0.2`'s `AccountProbeReport`.
///
/// A report recorded before the move to the 0.2 tasks names when it ran `at`;
/// 0.2 renamed that member `probedAt`, with the same type and meaning. The
/// stored report is rendered under the current name rather than rewritten, so
/// an account probed by an older VTA answers in the current schema.
fn probe_on_the_wire(probe: &Value) -> Value {
    let mut out = probe.clone();
    if let Some(obj) = out.as_object_mut()
        && !obj.contains_key("probedAt")
        && let Some(at) = obj.remove("at")
    {
        obj.insert("probedAt".into(), at);
    }
    out
}

/// The `model` member of a settings object; empty if absent.
pub fn model_of(settings: &Value) -> &str {
    settings.get("model").and_then(Value::as_str).unwrap_or("")
}

/// RFC 3339 with whole seconds and a `Z`, the form every instant in the family
/// is written in.
///
/// # Panics
///
/// Only for a year outside 0000–9999, which no instant here (this VTA's clock,
/// plus at most a `u32` of seconds) reaches.
pub fn rfc3339(at: SystemTime) -> String {
    vta_sdk::tt_time::stamp_secs(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> AccountRecord {
        let now = affinidi_time::parse_rfc3339("2026-10-10T09:00:00Z").unwrap();
        AccountRecord {
            id: "r2-main".into(),
            label: "R2".into(),
            context: "community".into(),
            settings: json!({"model": "s3-static-presign", "endpoint": "https://x.r2.cloudflarestorage.com",
                "region": "auto", "bucket": "rooms", "accessKeyId": "AKID"}),
            state: AccountState::Active,
            public_material: None,
            secret: Some(SecretInfo {
                fingerprint: "zQmFingerprint".into(),
                set_at: now,
                seed_id: 3,
            }),
            bindings: vec![Binding {
                consumer: "did:key:z6Mkconsumer".into(),
                scope_ceiling: Some(ScopeCeiling {
                    prefixes: vec!["rooms/".into()],
                    actions: vec!["get".into()],
                    scopes: vec![],
                }),
                max_ttl_seconds: 900,
                rate_per_minute: 60,
                source_cidrs: vec![],
                granted_at: Some(now),
            }],
            provider_setup_required: false,
            last_probe: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// A report stored under 0.1's `at` is answered under 0.2's `probedAt`.
    #[test]
    fn a_report_stored_before_0_2_is_answered_as_probed_at() {
        let mut rec = record();
        rec.last_probe =
            Some(json!({"at": "2026-10-10T09:00:00Z", "ok": true, "complete": true, "steps": []}));
        let wire = rec.to_wire(&[]);
        assert_eq!(wire["lastProbe"]["probedAt"], "2026-10-10T09:00:00Z");
        assert!(wire["lastProbe"].get("at").is_none(), "{wire}");
    }

    /// The seed generation stays in the record and never reaches the wire.
    #[test]
    fn the_wire_form_carries_no_seed_generation_and_no_secret() {
        let wire = record().to_wire(&[]);
        assert_eq!(wire["secret"]["fingerprint"], "zQmFingerprint");
        assert!(wire["secret"].get("seedId").is_none(), "{wire}");
        assert_eq!(wire["bindings"][0]["grantedAt"], "2026-10-10T09:00:00Z");
        assert_eq!(wire["state"], "active");
        assert_eq!(record().model(), "s3-static-presign");
    }

    #[test]
    fn a_record_round_trips_through_storage() {
        let r = record();
        let back: AccountRecord =
            serde_json::from_value(serde_json::to_value(&r).unwrap()).unwrap();
        assert_eq!(back, r);
    }

    /// An account as chrono's serde stored it (JSON in the external-accounts
    /// keyspace: RFC 3339 with `Z` and as many fractional digits as needed)
    /// reads back and writes back byte for byte.
    #[test]
    fn a_record_keeps_the_form_chrono_stored() {
        let row = r#"{"id":"r2-main","label":"R2","context":"community","settings":{"model":"s3-static-presign"},"state":"active","secret":{"fingerprint":"zQm","setAt":"2026-10-10T09:00:00.123Z","seedId":3},"bindings":[{"consumer":"did:key:z6Mk","maxTtlSeconds":900,"ratePerMinute":60,"grantedAt":"2026-10-10T09:00:00.123456Z"},{"consumer":"did:key:z6Mk2","maxTtlSeconds":60,"ratePerMinute":1}],"providerSetupRequired":false,"createdAt":"2026-10-10T09:00:00Z","updatedAt":"2026-10-11T09:00:00.000000001Z"}"#;
        let rec: AccountRecord = serde_json::from_str(row).unwrap();
        assert_eq!(serde_json::to_string(&rec).unwrap(), row);
        assert_eq!(
            rec.bindings[0].granted_at,
            Some(affinidi_time::parse_rfc3339("2026-10-10T09:00:00.123456Z").unwrap())
        );
        // The wire keeps whole seconds, as it did.
        let wire = rec.to_wire(&[]);
        assert_eq!(wire["secret"]["setAt"], "2026-10-10T09:00:00Z");
        assert_eq!(wire["bindings"][0]["grantedAt"], "2026-10-10T09:00:00Z");
        assert_eq!(wire["updatedAt"], "2026-10-11T09:00:00Z");
    }
}
