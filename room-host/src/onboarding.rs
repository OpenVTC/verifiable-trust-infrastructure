//! Enrolling this host with a VTA, the way every other integration does.
//!
//! A host that is going to serve a VTA-governed room needs an identity that VTA recognises —
//! an ACL entry it can be authorized by. `vti-secrets` already packages that flow, and it is
//! the same one the mediator, PNM and the did-hosting service use:
//!
//! 1. **Mint and park.** The host mints a throwaway `did:key` locally — the private half
//!    never crosses the wire — and parks it as a pending-rotation session bound to the VTA.
//! 2. **Grant.** An operator authorizes that DID out of band, which is the one step that
//!    cannot be automated: it is a person deciding this host may act in their context.
//! 3. **Connect and rotate.** On the first successful authentication the session store swaps
//!    the throwaway for a fresh key, so the DID that travelled through a chat window or a
//!    ticket does not stay live.
//!
//! # `did:key`, deliberately
//!
//! A bootstrap identity dials out and is never dialled, so it needs no service block and
//! therefore no `did:peer`. It is self-certifying, which means the VTA can verify it with no
//! resolution at all — and it is thrown away at step 3 regardless.
//!
//! # Then the host takes the identity the VTA holds for it
//!
//! Enrolment gets an ACL entry under a throwaway. What the host actually serves as is the
//! DID its VTA context holds — fetched with [`fetch_identity`], which is the same thing the
//! mediator does at boot (`vta_sdk::integration::startup`) rather than a pattern invented
//! here.
//!
//! So the VTA generates and the host fetches. Two consequences worth stating rather than
//! discovering:
//!
//! - The VTA can act as this host, because it holds the keys. For a room host that is an
//!   availability and authenticity question, not a confidentiality one: a host holds
//!   ciphertext and no room keys, so there is nothing there for anyone to read.
//! - A host that has fetched once keeps working when the VTA is unreachable, because the
//!   bundle is cached. Without that, a VTA outage would stop every host that trusts it —
//!   which is a much larger blast radius than the outage itself.

use std::path::Path;

use vti_secrets::onboarding::IntegrationOnboarding;

/// Where this host's VTA session lives, within whatever session backend is compiled in.
///
/// Keyed by the VTA's DID rather than a fixed string: one host may serve rooms governed by
/// more than one VTA, and a single session key would make the second enrolment silently
/// overwrite the first.
fn session_key(vta_did: &str) -> String {
    format!("room-host:{vta_did}")
}

/// What enrolment produced, and what the operator has to do about it.
pub enum Enrolment {
    /// A fresh ephemeral DID is parked and waiting to be granted.
    ///
    /// The host cannot proceed alone from here, and should not pretend to: somebody has to
    /// decide this host may act in their context.
    AwaitingGrant { ephemeral_did: String },
    /// Already enrolled — the throwaway was rotated away on a previous run.
    Enrolled,
}

/// Begin or resume enrolment with `vta_did`.
///
/// Idempotent across restarts by design: an already-enrolled host reports [`Enrolment::Enrolled`]
/// and mints nothing. `begin` overwrites any parked session, so calling it unconditionally
/// would discard a grant an operator had already made — which is why `is_onboarded` is
/// checked rather than assumed.
pub fn enrol(data_dir: &Path, vta_did: &str) -> anyhow::Result<Enrolment> {
    let onboarding = IntegrationOnboarding::with_default_backend(
        "room-host",
        data_dir.join("sessions"),
        session_key(vta_did),
    );

    if onboarding.is_onboarded() {
        return Ok(Enrolment::Enrolled);
    }

    let ticket = onboarding
        .begin(vta_did)
        .map_err(|e| anyhow::anyhow!("could not begin enrolment with {vta_did}: {e}"))?;

    Ok(Enrolment::AwaitingGrant {
        ephemeral_did: ticket.ephemeral_did().to_string(),
    })
}

/// What to tell an operator who has just seen [`Enrolment::AwaitingGrant`].
///
/// Printed rather than logged, and with the command spelled out: the person who has to run it
/// is at a terminal, and the difference between "grant this DID" and a line they can paste is
/// most of whether this gets done correctly.
pub fn grant_instructions(ephemeral_did: &str, vta_did: &str) -> String {
    let ephemeral_did = &shell_arg(ephemeral_did);
    format!(
        "This host is not yet enrolled with {vta_did}.\n\
         \n\
         It has minted a throwaway identity and is waiting to be authorized:\n\
         \n    {ephemeral_did}\n\
         \n\
         Grant it an admin role scoped to the context that governs your rooms — from the \
         VTA:\n\
         \n    vta import-did --did {ephemeral_did} --role admin --context <CONTEXT>\n\
         \n\
         or against a running VTA:\n\
         \n    pnm acl create --did {ephemeral_did} --role admin --contexts <CONTEXT>\n\
         \n\
         Admin, scoped: this host fetches its DID's private keys from that context, and \
         releasing keys needs the key-export capability, which only an admin holds \
         (VTI-VTA-003). Always name the context — an admin with none is a super-admin \
         of the whole VTA.\n\
         \n\
         Then start this host again. The throwaway is rotated away on first connect, so a DID \
         that travelled through a chat window does not stay live."
    )
}

/// Fetch this host's identity from `vta_did`'s context, falling back to the cache.
pub async fn fetch_identity(
    data_dir: &Path,
    vta_did: &str,
    context: &str,
    cache: &dyn vti_common::seed_store::SeedStore,
) -> anyhow::Result<VtaIdentity> {
    let onboarding = IntegrationOnboarding::with_default_backend(
        "room-host",
        data_dir.join("sessions"),
        session_key(vta_did),
    );

    match onboarding.connect(None, None).await {
        Ok(client) => {
            let bundle = match client.fetch_did_secrets_bundle(context).await {
                Ok(b) => b,
                Err(e) => {
                    // Only on the failure path, and only one extra call: ask whether
                    // this is the one misconfiguration an operator can actually fix.
                    // Doing it eagerly would cost every boot a round trip to answer a
                    // question that is almost always "no".
                    let help = diagnose_contextless_did(&client, context, vta_did).await;
                    // Before returning, and on *this* path too: the client owns a live,
                    // auto-reconnecting mediator session, and dropping it leaves that
                    // socket fighting the one `didcomm::serve` is about to open for the
                    // host's own DID. The SDK's leak guard is a `debug_assert`, so a debug
                    // build panics here and a release build only warns — which is how this
                    // survived: the panic reads as a crash, not as a missing shutdown.
                    client.shutdown().await;
                    if let Some(help) = help {
                        anyhow::bail!(help);
                    }
                    anyhow::bail!("fetch this host's secrets from {vta_did}: {e}");
                }
            };
            client.shutdown().await;

            // Cached before it is used, so a host that starts, fetches, and then finds the
            // VTA gone on its next boot still comes up. Caching afterwards would leave the
            // one run that mattered uncached.
            let encoded = serde_json::to_vec(&bundle)?;
            if let Err(e) = cache.set(&encoded).await {
                tracing::warn!(error = %e, "could not cache the VTA bundle; a VTA outage will \
                                            now stop this host from starting");
            }
            Ok(VtaIdentity {
                did: bundle.did.clone(),
                secrets: to_secrets(&bundle)?,
                fresh: true,
            })
        }
        Err(e) => {
            // Every arm below carries `e` — the reason the VTA could not be reached — because
            // the cache is the *fallback*, and a fallback that fails must not be allowed to
            // become the whole report. Without this an unreadable cache answered a question
            // nobody asked: an operator debugging "why will my host not start" was shown an
            // IAM denial or a hex-decode error from the secret store, while the actual
            // failure — a transport the build could not speak — was dropped on the floor by
            // the `?`. Two different secret-store errors on consecutive runs looked like two
            // different problems and were the same one.
            let cached = match cache.get().await {
                Ok(c) => c,
                Err(c) => anyhow::bail!(
                    "could not reach {vta_did} ({e}), and the cached identity could not be \
                     read either ({c}) — so this host has no identity to serve as. The first \
                     error is the one to fix; the cache is only a fallback for a VTA outage."
                ),
            };
            let Some(cached) = cached else {
                anyhow::bail!(
                    "could not reach {vta_did} ({e}), and this host has no cached identity — \
                     it has never successfully fetched one. Enrol it first."
                );
            };
            let bundle: vta_sdk::did_secrets::DidSecretsBundle = serde_json::from_slice(&cached)
                .map_err(|c| {
                    anyhow::anyhow!(
                        "could not reach {vta_did} ({e}), and the cached identity is not a \
                         bundle this host can read ({c}). The first error is the one to fix."
                    )
                })?;
            tracing::warn!(
                vta = %vta_did,
                error = %e,
                did = %bundle.did,
                "serving on the cached identity — the VTA could not be reached"
            );
            Ok(VtaIdentity {
                did: bundle.did.clone(),
                secrets: to_secrets(&bundle)?,
                fresh: false,
            })
        }
    }
}

/// Is the reason the fetch failed simply that nobody has given this context a DID?
///
/// Returns the instructions if so, `None` if the failure was something else — in which
/// case the caller reports the original error rather than a guess about it.
///
/// # Why this exists
///
/// A host enrolled into a context with no DID gets `context 'rooms' has no DID assigned`
/// and nothing else. That is accurate and useless: it names a state, not a next step, and
/// the operator's actual question at that moment is "was I supposed to create a DID for
/// this host first?" — which is a reasonable thing not to know, because the room-creation
/// form asks for a host DID without saying where one comes from.
///
/// So this answers it, in the same shape as [`grant_instructions`]: a pasteable command,
/// because the person who has to run it is at a terminal.
async fn diagnose_contextless_did(
    client: &vta_sdk::client::VtaClient,
    context: &str,
    vta_did: &str,
) -> Option<String> {
    let ctx = client.get_context(context).await.ok()?;
    if ctx.did.is_some() {
        return None;
    }
    Some(contextless_did_help(context, vta_did))
}

/// The text of that guidance, split out so it can be read by a test.
fn contextless_did_help(context: &str, vta_did: &str) -> String {
    let context = &shell_arg(context);
    format!(
        "Context `{context}` on {vta_did} has no DID, so there is no identity for this host \
         to serve as.\n\
         \n\
         This host does not create one for itself. It is enrolled as an admin of this one \
         context only because fetching its DID's keys needs the key-export capability \
         (VTI-VTA-003); which identity it serves as stays the operator's decision, so the \
         DID is created from the operator's side.\n\
         \n\
         Create one against the VTA:\n\
         \n    pnm did-mgmt dids create --context {context} --server <SERVER_ID> \\\n\
                 --label \"room host\" --mediator-service\n\
         \n\
         `--server` is a DID-hosting server you have registered (`pnm did-mgmt servers \
         list`). Add `--path <name>` to choose the name it is published under; omit it and \
         the hosting server assigns one.\n\
         \n\
         `--mediator-service` is not optional for a room host in practice: members reach it \
         by resolving its DID, so a DID that advertises no service block is one nobody can \
         dial.\n\
         \n\
         Then start this host again — it will fetch that DID and its keys on boot."
    )
}

/// `value` as one word an operator can paste into a POSIX shell (SEC-4254 VTI-B165).
///
/// The commands above are printed to be pasted, so a value spliced into one must not be
/// able to end it and start another. A value made only of characters no shell treats
/// specially — every DID and every ordinary context name — is printed as it is, so the
/// usual command reads as before; anything else is single-quoted. Control characters are
/// replaced, not quoted: they would act on the terminal the instructions are printed to.
fn shell_arg(value: &str) -> String {
    let value: String = value
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    let plain = !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ":._-/@%+=,".contains(c));
    if plain {
        value
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

/// Turn the VTA's bundle into the secrets a resolver takes.
///
/// Each entry goes through `vta_sdk::did_key::secret_from_entry`, the one rule
/// for a released entry. The `mlkem768x25519` TSP key a `hybrid` or `pq`
/// posture publishes has no multicodec, so `Secret::from_multibase` refused it,
/// and with it the whole identity; it loads from its bare seed now. Every key
/// keeps the verification method the VTA's bundle names, so the key the host
/// holds and the method a counterparty resolves are the same one by
/// construction.
fn to_secrets(
    bundle: &vta_sdk::did_secrets::DidSecretsBundle,
) -> anyhow::Result<Vec<affinidi_secrets_resolver::secrets::Secret>> {
    bundle
        .secrets
        .iter()
        // No loader for MLKEM1024-P384 yet: skip it so one such entry does not
        // fail the whole identity.
        .filter(|entry| {
            let skip = entry.key_type == vta_sdk::keys::KeyType::MlKem1024P384;
            if skip {
                tracing::warn!(key_id = %entry.key_id, "skipping an mlkem1024p384 secret: no loader yet");
            }
            !skip
        })
        .map(|entry| {
            vta_sdk::did_key::secret_from_entry(entry)
                .map_err(|e| anyhow::anyhow!("`{}` is not a usable key: {e}", entry.key_id))
        })
        .collect()
}

/// The DID this host serves as, and the keys to serve with, from its VTA context.
///
/// Fresh from the VTA when it can be reached, and from the cache when it cannot. The cache is
/// not an optimisation: without it a VTA outage would stop every host enrolled with it, and a
/// host that is merely *storing ciphertext* has no business being that fragile.
///
/// The cache is the same [`SeedStore`](vti_common::seed_store::SeedStore) the host's own
/// identity uses, so where this material rests is the operator's `[secrets]` decision and not
/// a second place to configure.
pub struct VtaIdentity {
    pub did: String,
    pub secrets: Vec<affinidi_secrets_resolver::secrets::Secret>,
    /// Whether the VTA answered, or this came from the cache.
    pub fresh: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keep the sessions these tests make in memory. The store is process-global, and a
    /// build with the keyring in it (`session-keyring`, or another crate's `vta-sdk/keyring`)
    /// has none until something installs one: `main` does, a test process does not. Without
    /// it `enrol` fails there, and with the platform's own store a test would write to the
    /// keychain of whoever runs it.
    fn install_mock_keyring() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let store = keyring_core::mock::Store::new().expect("build mock keyring store");
            keyring_core::set_default_store(store);
        });
    }

    /// One host, two VTAs, two sessions.
    ///
    /// A fixed session key would make enrolling with a second VTA overwrite the first — and
    /// the symptom would be the first VTA's rooms failing to authorize, long after the
    /// enrolment that caused it.
    #[test]
    fn each_vta_gets_its_own_session() {
        assert_ne!(
            session_key("did:webvh:one:vta"),
            session_key("did:webvh:two:vta")
        );
        assert!(session_key("did:webvh:one:vta").contains("did:webvh:one:vta"));
    }

    /// A host with no session mints one and asks to be granted; a second call does not mint
    /// a *different* one, because that would discard a grant already made against the first.
    #[test]
    fn enrolment_is_idempotent_while_it_waits() {
        install_mock_keyring();
        let dir = tempfile::tempdir().unwrap();
        let vta = "did:webvh:QmScid:vta.example:agent";

        let first = enrol(dir.path(), vta).expect("begin enrolment");
        let Enrolment::AwaitingGrant { ephemeral_did } = first else {
            panic!("a fresh host must ask to be granted");
        };
        assert!(
            ephemeral_did.starts_with("did:key:"),
            "a bootstrap identity dials out and is never dialled, so it needs no service \
             block: {ephemeral_did}"
        );

        // The parked identity is kept: the next start connects with the one the operator was
        // asked to grant.
        assert!(matches!(
            enrol(dir.path(), vta).expect("start again"),
            Enrolment::Enrolled
        ));

        // The instructions name the DID an operator has to paste, and the context they have
        // to choose. Asserted because a message that omits either is a support ticket.
        let told = grant_instructions(&ephemeral_did, vta);
        assert!(told.contains(&ephemeral_did));
        assert!(told.contains("<CONTEXT>"));
        // VTI-VTA-003: the host fetches its DID's keys, which needs `key-export`,
        // which only an admin derives. An `application` grant would enrol a host
        // that is then refused at its first boot.
        assert!(
            told.contains(&format!(
                "vta import-did --did {ephemeral_did} --role admin --context <CONTEXT>"
            )),
            "{told}"
        );
        assert!(
            told.contains(&format!(
                "pnm acl create --did {ephemeral_did} --role admin --contexts <CONTEXT>"
            )),
            "{told}"
        );
        assert!(!told.contains("--role application"), "{told}");
    }

    /// SEC-4254 VTI-B165: a context name or DID that a shell would read as more than one
    /// word is printed quoted, so pasting the command cannot run anything else; ordinary
    /// values are printed unchanged.
    #[test]
    fn interpolated_values_cannot_break_out_of_the_pasteable_command() {
        assert_eq!(shell_arg("rooms"), "rooms");
        assert_eq!(
            shell_arg("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"),
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
        );
        assert_eq!(shell_arg("a;touch /tmp/x"), "'a;touch /tmp/x'");
        assert_eq!(shell_arg("it's"), "'it'\\''s'");
        assert_eq!(shell_arg("$(id)"), "'$(id)'");
        assert_eq!(shell_arg(""), "''");
        assert_eq!(shell_arg("a\u{1b}[2Jb"), "'a?[2Jb'");

        let rendered = contextless_did_help("x; rm -rf ~", "did:webvh:example:vta");
        assert!(
            rendered.contains("pnm did-mgmt dids create --context 'x; rm -rf ~' --server"),
            "{rendered}"
        );
        let told = grant_instructions("did:key:z$(id)", "did:webvh:example:vta");
        assert!(
            told.contains("--did 'did:key:z$(id)' --role admin"),
            "{told}"
        );
    }

    /// The instructions are the deliverable, so they get read here rather than
    /// only in an incident. Escapes in a multi-line format string are easy to
    /// get subtly wrong, and a mangled command is worse than none — an operator
    /// pastes it, it fails, and now they distrust the guidance too.
    #[test]
    fn the_missing_did_instructions_render_a_pasteable_command() {
        // Same body as `diagnose_contextless_did` returns; kept here rather
        // than plumbed out of an async VTA call, which would test tokio.
        let rendered = super::contextless_did_help("rooms", "did:webvh:example:vta");

        assert!(rendered.contains("pnm did-mgmt dids create --context rooms"));
        assert!(
            rendered.contains("--mediator-service"),
            "a room host DID nobody can dial is the failure this flag prevents"
        );
        assert!(
            rendered.contains("--path <name>"),
            "the naming option has to be mentioned, or the default looks like the only choice"
        );
        assert!(
            !rendered.contains("\\n") && !rendered.contains("u{"),
            "escapes must have been interpreted, not printed: {rendered}"
        );
        // Every continuation line of the pasteable command must still be part
        // of that command — a line-continuation that lost its backslash yields
        // two broken commands rather than one working one.
        let cmd_line = rendered
            .lines()
            .find(|l| l.contains("pnm did-mgmt dids create"))
            .expect("the command is present");
        assert!(
            cmd_line.trim_end().ends_with('\\'),
            "the command wraps, so its first line must end in a continuation: {cmd_line:?}"
        );
    }

    /// The identity fetched for a `hybrid` host DID carries its `mlkem768x25519` TSP key
    /// as a bare base64url seed. It loads as the key the DID publishes, under the id the
    /// bundle names, beside the classical keys — where it used to fail the whole identity.
    #[test]
    fn the_hybrid_tsp_key_loads_with_the_identity() {
        use affinidi_secrets_resolver::secrets::{KeyType, Secret};
        use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};

        let did = "did:webvh:QmAbc:example.com:host";
        let ed = Secret::generate_ed25519(None, Some(&[3u8; 32]));
        let published = Secret::generate_mlkem768_x25519(None, Some(&[4u8; 32]))
            .get_public_keymultibase()
            .unwrap();
        let bundle = DidSecretsBundle {
            did: did.to_string(),
            secrets: vec![
                SecretEntry {
                    key_id: format!("{did}#key-0"),
                    key_type: vta_sdk::keys::KeyType::Ed25519,
                    private_key_multibase: ed.get_private_keymultibase().unwrap(),
                },
                SecretEntry {
                    key_id: format!("{did}#tsp-kem-0"),
                    key_type: vta_sdk::keys::KeyType::MlKem768X25519,
                    private_key_multibase: multibase::encode(multibase::Base::Base64Url, [4u8; 32]),
                },
            ],
        };
        let secrets = to_secrets(&bundle).expect("the identity loads");
        assert_eq!(secrets.len(), 2);
        assert_eq!(secrets[1].id, format!("{did}#tsp-kem-0"));
        assert_eq!(secrets[1].get_key_type(), KeyType::MlKem768X25519);
        assert_eq!(secrets[1].get_public_keymultibase().unwrap(), published);
    }

    #[test]
    fn an_mlkem1024p384_entry_does_not_fail_the_identity() {
        use affinidi_secrets_resolver::secrets::Secret;
        use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};

        let did = "did:webvh:QmAbc:example.com:host";
        let ed = Secret::generate_ed25519(None, Some(&[3u8; 32]));
        let bundle = DidSecretsBundle {
            did: did.to_string(),
            secrets: vec![
                SecretEntry {
                    key_id: format!("{did}#key-0"),
                    key_type: vta_sdk::keys::KeyType::Ed25519,
                    private_key_multibase: ed.get_private_keymultibase().unwrap(),
                },
                SecretEntry {
                    key_id: format!("{did}#kem-0"),
                    key_type: vta_sdk::keys::KeyType::MlKem1024P384,
                    private_key_multibase: multibase::encode(multibase::Base::Base64Url, [6u8; 32]),
                },
            ],
        };
        let secrets = to_secrets(&bundle).expect("the identity loads");
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].id, format!("{did}#key-0"));
    }
}
