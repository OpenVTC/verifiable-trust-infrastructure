//! ACL methods on [`VtaClient`].

use super::types::{
    AclEntryEnvelope, AclListPage, AclShowResponse, SIGN_ATTESTATION, act_for,
    capability_scope_with_grants,
};
use super::{
    AclEntryResponse, AclListResponse, ChangeAclRoleRequest, CreateAclRequest, SuspendedAclEntry,
    SwapAclRequest, UpdateAclRequest, VtaClient,
};
use crate::acl::ContextDirection;
use crate::error::VtaError;
use crate::protocols::acl_management::change_role::ChangeRoleBody;

#[cfg(feature = "client")]
use crate::protocols::acl_management;

#[cfg(feature = "client")]
impl VtaClient {
    /// List ACL entries, optionally filtered to the entries that may act **in**
    /// `context`.
    ///
    /// For the other direction — what is granted *beneath* a context, which is
    /// what a revocation sweep or a delegation audit needs — call
    /// [`list_acl_in_direction`](Self::list_acl_in_direction). This method is
    /// exactly `ContextDirection::ActingIn` and stays that way.
    pub async fn list_acl(&self, context: Option<&str>) -> Result<AclListResponse, VtaError> {
        self.list_acl_in_direction(context, ContextDirection::ActingIn)
            .await
    }

    /// List ACL entries (`acl/list/0.4`), filtering `context` in an explicit
    /// [`ContextDirection`], following `nextCursor` to the last page.
    ///
    /// A context id names a subtree, so a context filter is two questions:
    /// [`ActingIn`](ContextDirection::ActingIn) (who holds authority over X)
    /// and [`Subtree`](ContextDirection::Subtree) (what is granted inside X).
    /// Sweeping a subtree with the first returns precisely the entries the
    /// sweep is *not* revoking, so a caller cutting a branch must ask for the
    /// second (#822). [`Any`](ContextDirection::Any) is the auditor's union.
    ///
    /// 0.3 requires the direction whenever a context is given and refuses one
    /// without, so it is sent exactly then.
    pub async fn list_acl_in_direction(
        &self,
        context: Option<&str>,
        direction: ContextDirection,
    ) -> Result<AclListResponse, VtaError> {
        let mut entries = Vec::new();
        let mut cursor: Option<String> = None;
        // A bound on the walk, so a maintainer that kept answering with a
        // cursor cannot hold the client forever; an ACL longer than this is
        // an error rather than a partial list that reads as complete.
        for _ in 0..1000 {
            let payload = acl_management::v0_2::list_payload(
                context.map(|c| (c, direction.into())),
                cursor.take().as_deref(),
                Some(500),
            );
            let page: AclListPage = self
                .rpc_tt(crate::trust_tasks::TASK_ACL_LIST_0_4, payload, 30)
                .await?;
            entries.extend(page.entries);
            match page.next_cursor {
                None => return Ok(AclListResponse { entries }),
                Some(next) => cursor = Some(next),
            }
        }
        Err(VtaError::Protocol(
            "acl/list kept returning a nextCursor after 1000 pages".into(),
        ))
    }

    /// The entry for `did` (`acl/show/0.3`). An absent entry — or one this
    /// caller may not see, which the VTA answers the same way — is
    /// [`VtaError::NotFound`].
    pub async fn get_acl(&self, did: &str) -> Result<AclEntryResponse, VtaError> {
        let shown: AclShowResponse = self
            .rpc_tt(
                crate::trust_tasks::TASK_ACL_SHOW_0_3,
                acl_management::v0_2::show_payload(did),
                30,
            )
            .await?;
        shown
            .entry
            .ok_or_else(|| VtaError::NotFound(format!("ACL entry not found for DID: {did}")))
    }

    /// The entry for `did` while it is suspended (`acl/show/0.6`), or `None`
    /// where it is in force, or there is none this caller may see. The entries
    /// the other calls return cannot say it (AclEntry 0.3 has no such member),
    /// so a client that has just written one asks here whether it confers
    /// anything.
    pub async fn suspended_acl_entry(
        &self,
        did: &str,
    ) -> Result<Option<SuspendedAclEntry>, VtaError> {
        #[derive(serde::Deserialize)]
        struct Shown {
            entry: Option<serde_json::Value>,
        }
        let shown: Shown = self
            .rpc_tt(
                crate::trust_tasks::TASK_ACL_SHOW_0_6,
                serde_json::json!({ "subject": did }),
                30,
            )
            .await?;
        match shown.entry {
            Some(entry) if entry.get("suspension").is_some_and(|s| !s.is_null()) => {
                Ok(Some(serde_json::from_value(entry)?))
            }
            _ => Ok(None),
        }
    }

    /// Lift the suspension of `entry` (`acl/suspended/re-establish/0.1`,
    /// VTI-ACL-077): the caller's own entry becomes its writer, and the entry
    /// is otherwise unchanged. Refused when the entry, or what it was suspended
    /// for, is no longer as `entry` shows it, and when the caller could not
    /// itself write it.
    pub async fn reestablish_acl_entry(
        &self,
        entry: &SuspendedAclEntry,
        reason: Option<&str>,
    ) -> Result<(), VtaError> {
        let mut payload = serde_json::json!({
            "dependant": { "kind": "entry", "subject": entry.subject },
            "departed": entry.suspension.departed,
        });
        if let Some(version) = entry.version {
            payload["expectedVersion"] = version.into();
        }
        if let Some(reason) = reason {
            payload["reason"] = reason.into();
        }
        let _: serde_json::Value = self
            .rpc_tt(
                crate::trust_tasks::TASK_ACL_SUSPENDED_REESTABLISH_0_1,
                payload,
                30,
            )
            .await?;
        Ok(())
    }

    /// Grant an entry (`acl/grant/0.3`). The request is sent with every axis
    /// explicit — see [`CreateAclRequest::to_entry_v0_2`].
    pub async fn create_acl(&self, req: CreateAclRequest) -> Result<AclEntryResponse, VtaError> {
        let wrapped: AclEntryEnvelope = self
            .rpc_tt(
                crate::trust_tasks::TASK_ACL_GRANT_0_3,
                serde_json::to_value(&req)?,
                30,
            )
            .await?;
        Ok(wrapped.entry)
    }

    /// Claim a bootstrap entry (one carrying `claimBy`, VTI-CLT-014): rotate
    /// `current_subject`'s entry onto `new_did` with `acl/swap-key`, which
    /// clears `claimBy` and keeps everything else — role, scope, capabilities,
    /// purposes and `expiresAt` (VTI-CLT-025, VTI-CLT-029).
    ///
    /// `new_private_key_multibase` is the Ed25519 key of `new_did`, a `did:key`
    /// the client minted (VTI-CLT-002, VTI-CLT-036); it signs the link proof
    /// and is never sent. The client must be authenticated as
    /// `current_subject`. `vta_did` is the link proof's audience (a REST
    /// client is never told it). Refused unless `new_did` is that key's
    /// `did:key`.
    pub async fn claim_bootstrap_entry(
        &self,
        current_subject: &str,
        new_did: &str,
        new_private_key_multibase: &str,
        vta_did: &str,
    ) -> Result<AclEntryResponse, VtaError> {
        let seed = zeroize::Zeroizing::new(
            crate::did_key::decode_private_key_multibase(new_private_key_multibase)
                .map_err(|e| VtaError::Validation(format!("the new key does not decode: {e}")))?,
        );
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let derived = format!(
            "did:key:{}",
            crate::did_key::ed25519_multibase_pubkey(&signing.verifying_key().to_bytes())
        );
        if derived != new_did {
            return Err(VtaError::Validation(format!(
                "{new_did} is not the did:key of the new private key ({derived})"
            )));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let presentation = acl_management::swap::build_swap_presentation(
            &signing, new_did, vta_did, now, 300, None,
        );
        self.swap_acl_for(current_subject, SwapAclRequest::new(presentation))
            .await
    }

    /// Amend an entry (`acl/update/0.3`, and `acl/revoke/0.3` for a narrowing
    /// of where it may act).
    ///
    /// 0.2 puts every narrowing of `act` in `acl/revoke`, so a context change
    /// is read against the stored entry first: a pure widening is an update; a
    /// pure narrowing is a revoke `{kind: act}`; a lateral move (some contexts
    /// added, some removed) widens to the union and then narrows to the
    /// target, so at no point does the subject hold a context it neither had
    /// nor was meant to get. Every other member travels in the one update.
    pub async fn update_acl(
        &self,
        did: &str,
        req: UpdateAclRequest,
    ) -> Result<AclEntryResponse, VtaError> {
        self.update_acl_with_reason(did, req, None).await
    }

    /// [`Self::update_acl`], recording `reason` with the change: the
    /// `reason` member of `acl/update/0.3` and, for a narrowing, of
    /// `acl/revoke/0.3`, which the VTA keeps in the audit trail.
    ///
    /// # A concurrent change can be overwritten
    ///
    /// `acl/update/0.3` replaces the capability narrowing and the
    /// `sign-attestation` grants in one member, so changing either copies the
    /// other back from the entry read just before the write. The write carries
    /// no version of that read. A change made to the entry in between is
    /// overwritten by the copy: a grant another administrator removed is
    /// written again, judged as a new grant by this writer, and one added is
    /// dropped. The same holds for the narrowing and for `act`.
    ///
    /// Neither prevented nor detectable here: the VTA stores exactly the grants
    /// sent and its answer names no grant's writer, so the returned entry is
    /// the same whether or not the race happened. The cure is a version
    /// precondition on `acl/update`, which the specification does not yet
    /// define: `acl/update/0.5`'s `expectedVersion`, proposed in
    /// [trustoverip/dtgwg-trust-tasks-tf#1596](https://github.com/trustoverip/dtgwg-trust-tasks-tf/pull/1596).
    /// Until then, keep the read-to-write window short (this method
    /// reads immediately before writing), and re-read the entry after a change
    /// made during an incident.
    pub async fn update_acl_with_reason(
        &self,
        did: &str,
        req: UpdateAclRequest,
        reason: Option<&str>,
    ) -> Result<AclEntryResponse, VtaError> {
        use acl_management::v0_2::{
            ApproveCapabilityScope, AuthorityScope, KeyScope, Revocation, StepUpReplacement,
            revoke_payload,
        };

        // The payload, member by member: each present member replaces the
        // stored one, each absent one leaves it unchanged.
        let mut body = serde_json::Map::new();
        body.insert("subject".into(), serde_json::Value::String(did.to_string()));
        let put =
            |b: &mut serde_json::Map<String, serde_json::Value>, k: &str, v: serde_json::Value| {
                b.insert(k.to_string(), v);
            };
        let mut narrow_to: Option<AuthorityScope> = None;
        // A grant named both ways would be sent twice, and which spelling the
        // caller meant to be authoritative cannot be told (#3358 review N2).
        let qualified_names = req
            .capabilities
            .as_deref()
            .map(qualified_attestation_grants)
            .unwrap_or_default();
        if !qualified_names.is_empty() && req.attestation_grants.is_some() {
            return Err(VtaError::Validation(format!(
                "name the sign-attestation grants in one form: either \
                 `{SIGN_ATTESTATION}@<did>` in capabilities or attestation_grants, not both"
            )));
        }
        // Read the stored entry whenever the change depends on it: the act
        // comparison, and the role a capability narrowing is spelled against.
        // Read here, immediately before the write and never earlier: the read
        // carries no version into the write (see the method docs), so the
        // window between them is kept as short as it can be.
        let current = if req.allowed_contexts.is_some()
            || req.capabilities.is_some()
            || req.attestation_grants.is_some()
        {
            Some(self.get_acl(did).await?)
        } else {
            None
        };
        if let (Some(contexts), Some(cur)) = (&req.allowed_contexts, &current) {
            let held = AuthorityScope::from_act_scope(cur.act());
            let target = act_for(&cur.role, contexts);
            if target != held {
                if target.includes(&held) {
                    put(&mut body, "act", serde_json::to_value(&target)?);
                } else if held.includes(&target) {
                    narrow_to = Some(target);
                } else {
                    // Lateral: widen to the union, then narrow.
                    let mut union: Vec<String> = held.contexts().to_vec();
                    for c in target.contexts() {
                        if !union.contains(c) {
                            union.push(c.clone());
                        }
                    }
                    put(
                        &mut body,
                        "act",
                        serde_json::to_value(AuthorityScope::Contexts { contexts: union })?,
                    );
                    narrow_to = Some(target);
                }
            }
        }
        if let Some(label) = &req.label {
            put(&mut body, "label", serde_json::Value::String(label.clone()));
        }
        // The narrowing and the DID-qualified `sign-attestation` grants travel
        // in one member, which replaces both: each one not being changed is
        // carried over from the stored entry, so changing one never drops the
        // other (a grant the VTA keeps with its original writer).
        if req.capabilities.is_some() || req.attestation_grants.is_some() {
            let cur = current.as_ref().ok_or_else(|| {
                VtaError::Protocol("the stored entry was not read before the update".into())
            })?;
            let names = req
                .capabilities
                .clone()
                .unwrap_or_else(|| cur.capabilities());
            // A `sign-attestation@<DID>` name in `capabilities` states the
            // grants itself (the older spelling), so none is carried over then.
            // Only that capability: another qualified name, should one exist,
            // says nothing about these grants (#3358 review N1).
            let grants = match &req.attestation_grants {
                Some(grants) => grants.clone(),
                None if !qualified_names.is_empty() => Vec::new(),
                None => cur.attestation_grants().to_vec(),
            };
            put(
                &mut body,
                "capabilities",
                serde_json::to_value(capability_scope_with_grants(&cur.role, &names, &grants))?,
            );
        }
        if let Some(scope) = &req.approve_scope {
            let approve = match scope {
                crate::acl::ApproveScope::None => AuthorityScope::None,
                crate::acl::ApproveScope::All => AuthorityScope::All,
                crate::acl::ApproveScope::Contexts(cs) => AuthorityScope::Contexts {
                    contexts: cs.clone(),
                },
            };
            let caps = if approve == AuthorityScope::None {
                ApproveCapabilityScope::None
            } else {
                ApproveCapabilityScope::Ceiling
            };
            put(
                &mut body,
                "approveCapabilities",
                serde_json::to_value(caps)?,
            );
            put(&mut body, "approve", serde_json::to_value(approve)?);
        }
        if let Some(keys) = &req.allowed_keys {
            put(
                &mut body,
                "keys",
                serde_json::to_value(KeyScope::from_allowed_keys(keys.as_deref()))?,
            );
        }
        if req.step_up_approver.is_some() || req.step_up_require.is_some() {
            // An empty string clears, as the builder documents; so does a
            // `none` requirement, which the wire states as `null`.
            let clear_or =
                |v: &Option<String>| v.as_ref().map(|s| (!s.is_empty()).then(|| s.clone()));
            put(
                &mut body,
                "stepUp",
                serde_json::to_value(StepUpReplacement {
                    approver: clear_or(&req.step_up_approver),
                    require: req
                        .step_up_require
                        .as_deref()
                        .map(super::types::step_up_require_on_wire),
                })?,
            );
        }

        if let Some(purposes) = &req.purposes {
            put(&mut body, "purposes", serde_json::to_value(purposes)?);
        }

        let changes_beyond_narrowing = body.len() > 1;
        if let Some(r) = reason {
            put(
                &mut body,
                "reason",
                serde_json::Value::String(r.to_string()),
            );
        }
        let mut result: Option<AclEntryResponse> = None;
        if changes_beyond_narrowing || narrow_to.is_none() {
            let wrapped: AclEntryEnvelope = self
                .rpc_tt(
                    crate::trust_tasks::TASK_ACL_UPDATE_0_3,
                    serde_json::Value::Object(body),
                    30,
                )
                .await?;
            result = Some(wrapped.entry);
        }
        if let Some(act) = narrow_to {
            let revoked: AclShowResponse = self
                .rpc_tt(
                    crate::trust_tasks::TASK_ACL_REVOKE_0_3,
                    revoke_payload(did, &Revocation::Act { act }, reason),
                    30,
                )
                .await?;
            result = revoked.entry;
        }
        result.ok_or_else(|| {
            VtaError::Protocol("acl/revoke narrowed the entry but returned none".into())
        })
    }

    /// Transition a subject's role (`acl/change-role/0.3`), compare-and-swapped
    /// against the role they currently hold.
    ///
    /// Separate from [`Self::update_acl`] because role is the one ACL
    /// attribute where a lost update is a privilege change. If another
    /// admin has moved the subject since you read them, this fails
    /// rather than overwriting their change — re-read and retry.
    ///
    /// The act scope is carried across unchanged, so a move the VTA cannot
    /// hold with the same act scope — `reader` acting nowhere to `admin`, which
    /// under the old reading would have made it unrestricted — is refused.
    pub async fn change_acl_role(
        &self,
        did: &str,
        req: ChangeAclRoleRequest,
    ) -> Result<AclEntryResponse, VtaError> {
        let wrapped: AclEntryEnvelope = self
            .rpc_tt(
                crate::trust_tasks::TASK_ACL_CHANGE_ROLE_0_3,
                serde_json::to_value(ChangeRoleBody {
                    subject: did.to_string(),
                    from_role: req.from_role.clone(),
                    to_role: req.to_role.clone(),
                    reason: req.reason.clone(),
                })?,
                30,
            )
            .await?;
        Ok(wrapped.entry)
    }

    /// Remove an entry (`acl/revoke/0.3` `{kind: entry}`).
    pub async fn delete_acl(&self, did: &str) -> Result<(), VtaError> {
        self.delete_acl_with_reason(did, None).await
    }

    /// [`Self::delete_acl`] with the `reason` member `acl/revoke/0.3` carries
    /// into the audit trail.
    pub async fn delete_acl_with_reason(
        &self,
        did: &str,
        reason: Option<&str>,
    ) -> Result<(), VtaError> {
        self.rpc_tt_void(
            crate::trust_tasks::TASK_ACL_REVOKE_0_3,
            acl_management::v0_2::revoke_payload(
                did,
                &acl_management::v0_2::Revocation::Entry,
                reason,
            ),
            30,
        )
        .await
    }

    /// Remove an entry with `acl/revoke/0.4`, stating what becomes of the
    /// entries and grants it wrote (VTI-ACL-076): transferred to an adopting
    /// administrator where it could write them, or suspended. `compromised`
    /// suspends every dependant whatever is stated. A VTA refuses a removal
    /// that states no disposition when the entry has dependants
    /// (`acl/revoke:dispositionRequired`).
    #[cfg(feature = "specs-core")]
    pub async fn revoke_acl_entry(
        &self,
        did: &str,
        disposition: Option<&acl_management::revoke::RevokeDisposition>,
        compromised: bool,
        reason: Option<&str>,
    ) -> Result<acl_management::revoke::RevokeEntryResult, VtaError> {
        self.rpc_tt(
            crate::trust_tasks::TASK_ACL_REVOKE_0_4,
            acl_management::revoke::revoke_entry_payload(did, disposition, compromised, reason),
            30,
        )
        .await
    }

    /// Atomic self-service key rotation: move the caller's own ACL entry onto
    /// the DID proven by `req.presentation` (a VP-JWT). Returns the new entry.
    ///
    /// Sends canonical `acl/swap-key/0.1` on **every** transport — over REST
    /// through the trust-task endpoint rather than the legacy `POST /acl/swap`
    /// route, which is the one surface that still answers with the maintainer's
    /// flat stored row. That mismatch is what left this method returning
    /// `missing field 'subject'` for every caller on every transport after the
    /// canonical fold (#842); the legacy route stays mounted, untouched, for
    /// the non-Rust consumers that read it.
    ///
    /// `newSubject` is read from the presentation's `iss`, and `currentSubject`
    /// from the DID this client sends as. Both are declarations the maintainer
    /// cross-checks against the proof and the authenticated caller — a wrong
    /// one is refused, never applied.
    ///
    /// **A REST client has a bearer token, not a DID**, so there is nothing to
    /// infer the swapped-out VID from; use [`swap_acl_for`](Self::swap_acl_for)
    /// there.
    pub async fn swap_acl(&self, req: SwapAclRequest) -> Result<AclEntryResponse, VtaError> {
        let current_subject = self.caller_did().map(str::to_string).ok_or_else(|| {
            VtaError::Validation(
                "acl/swap-key declares the VID being swapped out, and a REST client has no DID \
                 to infer it from — call `swap_acl_for(<did>, req)` instead"
                    .into(),
            )
        })?;
        self.swap_acl_for(&current_subject, req).await
    }

    /// [`swap_acl`](Self::swap_acl) with the swapped-out VID stated outright —
    /// the REST-transport form, since a bearer token does not name a DID.
    ///
    /// The maintainer refuses a `currentSubject` that is not the authenticated
    /// caller, so naming someone else's VID here rotates nothing.
    pub async fn swap_acl_for(
        &self,
        current_subject: &str,
        req: SwapAclRequest,
    ) -> Result<AclEntryResponse, VtaError> {
        let new_subject = acl_management::swap::peek_presentation_holder(&req.presentation)
            .map_err(|e| VtaError::Validation(format!("swap presentation is unreadable: {e}")))?;

        // `AclEntryEnvelope` ignores the response's `previousSubject`; the
        // caller asked for the entry, and the VID that lost the grant is the
        // one they just sent.
        let payload = serde_json::json!({
            "currentSubject": current_subject,
            "newSubject": new_subject,
            "linkProof": &req.presentation,
        });
        let response = self
            .dispatch_trust_task(crate::trust_tasks::TASK_ACL_SWAP_KEY_0_1, payload, 30)
            .await?;
        let wrapped: AclEntryEnvelope = serde_json::from_value(response)
            .map_err(|e| VtaError::Protocol(format!("acl/swap-key response decode: {e}")))?;
        Ok(wrapped.entry)
    }
}

/// The DIDs of the `sign-attestation@<DID>` names in a capability list (the
/// older spelling of an attestation grant), in order.
#[cfg(feature = "client")]
fn qualified_attestation_grants(names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter_map(|n| {
            n.strip_prefix(SIGN_ATTESTATION)
                .and_then(|rest| rest.strip_prefix('@'))
                .map(str::to_string)
        })
        .collect()
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::qualified_attestation_grants;

    /// Only `sign-attestation@<DID>` states a grant: another qualified name,
    /// or a bare `sign-attestation`, names none, so it never switches off the
    /// copy-back of the stored grants (#3358 review N1).
    #[test]
    fn only_a_sign_attestation_name_states_a_grant() {
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            qualified_attestation_grants(&names(&[
                "sign",
                "sign-attestation@did:webvh:Qm:a.example",
                "sign-attestation",
                "rooms-open@room-1",
                "sign-attestationx@did:key:z6Mk",
            ])),
            ["did:webvh:Qm:a.example".to_string()]
        );
        assert!(qualified_attestation_grants(&names(&["vault-read@x"])).is_empty());
    }
}
