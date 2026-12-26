//! Census: no workspace type derives `Debug` over a field holding secret
//! material.
//!
//! ## Why
//!
//! A derived `Debug` prints every field. On a type that holds a private key, a
//! seed or mnemonic, a bearer or refresh token, or a password, that puts the
//! secret into anything that formats the value — a `tracing` field, an
//! `unwrap` or `expect` on an enclosing type, a test failure, a panic message.
//! A credential that reaches a log has left, and nothing about `#[derive(Debug)]`
//! says so at the call site that formats it.
//!
//! When this census was written about 55 types across a dozen crates did
//! exactly that, found while `vtc-client` began holding an operator's key in a
//! `HolderKey` whose derived `Debug` printed it. The fix for each is a
//! hand-written `Debug` that reports the field as `<redacted>`, the idiom the
//! workspace already used where someone had thought of it
//! (`vta_sdk::protocols::backup_management::ExportRequest`). `Zeroizing<T>` is
//! **not** a redaction: its `Debug` prints the inner value.
//!
//! ## What counts
//!
//! A `#[derive(Debug)]` struct or enum with a field whose **name** says secret
//! and whose **type** holds raw material — `String`, `str`, bytes,
//! `Zeroizing<_>`, optionally in an `Option` or behind a reference. A field
//! whose type is another workspace type (`Vec<SecretEntry>`, `VaultSecret`) is
//! not flagged: its `Debug` is that type's, which this census checks where it
//! is defined.
//!
//! Names are matched loosely on purpose (`*_key`, `*token*`, `*secret*`,
//! `seed*`, `password`, `mnemonic`, …) and the usual non-secret shapes are
//! excluded (`public*`, `*_id`, `*_name`, `*_kid`, …). What is left and still
//! not a secret — a record's `key`, a webvh path called `mnemonic` — is listed
//! in [`NOT_SECRET`] with the reason, and that list only shrinks.

use std::fs;
use std::path::{Path, PathBuf};

use syn::{Attribute, Fields, GenericArgument, Item, Meta, PathArguments, Type};

/// Flagged fields that do not hold secret material, each with the reason.
///
/// `(file, type, field, reason)`. An entry is a claim about what the field
/// *holds*; "it is awkward to redact" is never one.
const NOT_SECRET: &[(&str, &str, &str, &str)] = &[
    (
        "vta-sdk/src/sealed_transfer/request.rs",
        "BootstrapRequest",
        "kem_key",
        "the consumer's public X-Wing encapsulation key, sent so the producer can seal to it; the decapsulation key never leaves the consumer",
    ),
    (
        "vta-sdk/src/sealed_transfer/request.rs",
        "BootstrapRequest",
        "kem_key_proof",
        "a public Ed25519 signature binding `kem_key` to `client_did`; anyone holding the request may verify it",
    ),
    (
        "vta-sdk/src/provision_integration/request.rs",
        "BootstrapRequest",
        "kem_key",
        "the holder's public X-Wing encapsulation key, carried under the VP proof so the VTA can seal v2 to it; the decapsulation key is derived on the holder and never sent",
    ),
    (
        "vta-keys/src/wrapping.rs",
        "GeneratedWrappingKey",
        "kem_key",
        "the wrapping key's public X-Wing encapsulation key, as keys/import-wrapping-key/0.2 publishes it; the decapsulation key stays in the wrapping-key cache",
    ),
    (
        "vta-sdk/src/provision_integration/request.rs",
        "BootstrapRequest",
        "ml_kem_1024_key",
        "the holder's public ML-KEM-1024 encapsulation key, carried under the VP proof so the VTA can seal v3 to it; the decapsulation key is derived on the holder and never sent",
    ),
    (
        "vta-keys/src/wrapping.rs",
        "GeneratedWrappingKey",
        "ml_kem_1024_key",
        "the wrapping key's public ML-KEM-1024 encapsulation key, as keys/import-wrapping-key/0.3 publishes it; the decapsulation key stays in the wrapping-key cache",
    ),
    (
        "vti-oob-server/src/record.rs",
        "OobRequest",
        "start_key",
        "the browser's `K_b` as its public Ed25519 `did:key` identifier; the private key never leaves the browser",
    ),
    (
        "vti-oob-server/src/record.rs",
        "OobRequest",
        "approver_key",
        "the wallet's per-scan `K_a` as its public Ed25519 `did:key` identifier; the private key never leaves the wallet",
    ),
    (
        "vta-service/src/operations/pcs_voter.rs",
        "VoterRecord",
        "voting_key",
        "the community's published voting verification key (hvk), public by design",
    ),
    (
        "vta-persona/src/claim_types.rs",
        "Entry",
        "token",
        "a claim-type vocabulary token, a public identifier",
    ),
    (
        "vta-persona/src/claim_types.rs",
        "ExtensionEntry",
        "token",
        "a claim-type vocabulary token, a public identifier",
    ),
    (
        "vta-persona/src/claim_types.rs",
        "ExtensionError",
        "token",
        "a claim-type vocabulary token, a public identifier",
    ),
    (
        "vta-persona/src/claim_types.rs",
        "RejectedEntry",
        "token",
        "a claim-type vocabulary token, a public identifier",
    ),
    (
        "vta-sdk/src/webvh.rs",
        "WebvhDidRecord",
        "mnemonic",
        "a webvh host's path label for the DID, not a BIP-39 phrase",
    ),
    (
        "vta-service/src/webvh_host.rs",
        "RequestUriResponse",
        "mnemonic",
        "a webvh host's path label for the DID, not a BIP-39 phrase",
    ),
    (
        "vta-service/src/webs_store.rs",
        "WebsDidRecord",
        "mnemonic",
        "a did-hosting slot path ending in the did:webs AID, not a BIP-39 phrase",
    ),
    (
        "vta-service/src/operations/did_webs/mod.rs",
        "CreateDidWebsResult",
        "mnemonic",
        "a did-hosting slot path ending in the did:webs AID, not a BIP-39 phrase",
    ),
    (
        "vta-service/src/webvh_host.rs",
        "HostedDidEntry",
        "mnemonic",
        "a webvh host's path label for the DID, not a BIP-39 phrase",
    ),
    (
        "vtc-service/src/vetting/hidden.rs",
        "PublishHiddenVettingBody",
        "live_token_labels",
        "class-period labels like `token/2026-09`, the community's published drip schedule, not \
         token material",
    ),
    (
        "vtc-service/src/vetting/pcs.rs",
        "HiddenVettingConfig",
        "live_token_labels",
        "class-period labels like `token/2026-09`, the community's published drip schedule, not \
         token material",
    ),
    (
        "vti-common/src/setup/secrets_prompt.rs",
        "SecretsBackendChoice",
        "secret_key",
        "the name of the entry in the secret store, not its value",
    ),
    (
        "vti-vetting-pcs/src/meta.rs",
        "StatementMeta",
        "token_serial",
        "a spent token's redemption-time double-spend serial, part of `StatementMeta`'s own \
         public metadata (its doc comment says so) bound into the attestation, not the token's \
         secret",
    ),
    (
        "vtc-audit/src/event.rs",
        "HiddenVettingChangedData",
        "token_labels",
        "the hidden-vetting token labels live after a change (`token/2026-10`, \
         `token/event/<id>`), public values every applicant and vetter reads from the join \
         manifest — names of labels, not tokens",
    ),
    (
        "vta-external/src/scope.rs",
        "RequestedScope",
        "object_key",
        "the name of a storage object an issuance is scoped to, not key material",
    ),
    (
        "vti-vetting-pcs/src/snapshot.rs",
        "HeldAttestation",
        "token_serial",
        "the serial a SPENT attestation token revealed — public by design: it travels in the \
         attestation and every submission, and the community records it to catch a double spend",
    ),
    (
        "vti-vetting-pcs/src/snapshot.rs",
        "HeldAttestation",
        "token_shown",
        "a spent token's re-randomised signature — public by design, verified by the community \
         under its published token key",
    ),
    (
        "vti-webauthn/src/rp/wire.rs",
        "AuthenticatorSelectionCriteria",
        "resident_key",
        "WebAuthn's `residentKey` requirement sent to browsers — the word `\"discouraged\"`, \
         not key material",
    ),
    (
        "vta-config/src/lib.rs",
        "LinkPaymentsConfig",
        "publishable_key",
        "a Stripe publishable key (`pk_…`), public by design: Stripe gives it to browsers, and \
         Link's OAuth endpoints take it as a client identifier; the client secret is an \
         external account's secret, never in config",
    ),
    (
        "vta-service/src/operations/room_retirement.rs",
        "Retirement",
        "signing_key_record",
        "the id of the room's signing-key record (`<did>#key-0`), kept so the retirement can \
         delete that record — an identifier, never key material",
    ),
    (
        "vta-service/src/operations/room_retirement.rs",
        "Retirement",
        "key_context",
        "the trust-context id the room's signing key lived in, checked against a repeat's \
         caller — an identifier, never key material",
    ),
    (
        "vti-oidc-provider/src/admission.rs",
        "Decision",
        "subject_key",
        "the DID the pairwise `sub` is derived from (the person's oldest DID), a public identifier, not key material",
    ),
    (
        "vti-oidc-provider/src/vtc/continuity.rs",
        "Continuity",
        "subject_key",
        "the first DID seen for a person (the `sub` input), a public identifier, not key material",
    ),
];

/// The size of [`NOT_SECRET`], asserted so the list cannot grow quietly.
const NOT_SECRET_COUNT: usize = 32;

/// Field names that are exactly one of these are record or index keys, not
/// key material.
const NOT_SECRET_EXACT: &[&str] = &[
    "key",
    "key_package",
    "key_agreement",
    "idempotency_key",
    "last_key",
    "record_key",
    // A push attempt's outbox idempotency key.
    "attempt_key",
    // A queue action's dedup key: the identifier of the record it is raised
    // for (a join request, a break-glass, a withdrawal and its member).
    "queue_key",
    // `keyOwner` on a `keys/*/0.2` request: the DID of the owner whose
    // namespace a key name resolves in (VTI-B084). A DID, not key material.
    "key_owner",
    // The VTC's record of the DID that owns the VTA key its OpenID4VP
    // verifier signs with (VTI-B084). A DID, not key material.
    "vta_key_owner",
    // The key assurance level setup mints the VTA's own identity at
    // (VTI-KEY-196): a number, 1 or 2, not key material.
    "key_assurance_level",
];

/// Words that, anywhere in a name, make it public material.
const NOT_SECRET_ANYWHERE: &[&str] = &["public", "pubkey"];

/// Suffixes that make a secret-sounding name something other than the secret.
const NOT_SECRET_SUFFIXES: &[&str] = &[
    "_id",
    "_ids",
    "_name",
    "_path",
    "_kind",
    "_count",
    "_field",
    "_at",
    "_url",
    "_did",
    "_type",
    "_ref",
    "_len",
    "_hash",
    "_hashes",
    "_fingerprint",
    "_label",
    "_algorithm",
    // OAuth/OIDC metadata naming a method or algorithm: `token_endpoint_auth_method`,
    // `id_token_signed_response_alg`.
    "_alg",
    "_method",
    "_format",
    "_uri",
    "_kid",
    "_arn",
    "_salt",
    "_jti",
    "_origin",
    "_sha256",
    "_fp",
    "_digest",
];

const SECRET_WORDS: &[&str] = &[
    "private_key",
    "privkey",
    "secret",
    "secrets",
    "seed",
    "password",
    "passphrase",
    "mnemonic",
    "token",
    "jwt",
    "key",
];

/// Names that end like an identifier but are credentials: a Vault AppRole
/// `secret_id` is the password half of the login, and `*_id` would otherwise
/// excuse it.
const SECRET_DESPITE_SUFFIX: &[&str] = &["secret_id"];

fn names_a_secret(field: &str) -> bool {
    let f = field.to_ascii_lowercase();
    if NOT_SECRET_EXACT.contains(&f.as_str()) {
        return false;
    }
    if SECRET_DESPITE_SUFFIX.iter().any(|s| f.ends_with(s)) {
        return true;
    }
    if NOT_SECRET_ANYWHERE.iter().any(|w| f.contains(w))
        || NOT_SECRET_SUFFIXES.iter().any(|s| f.ends_with(s))
    {
        return false;
    }
    f.split('_').any(|part| SECRET_WORDS.contains(&part))
        || SECRET_WORDS
            .iter()
            .filter(|w| w.contains('_'))
            .any(|w| f.contains(w))
}

/// Does the type hold raw material, as opposed to another type with a
/// `Debug` of its own?
fn holds_raw(ty: &Type) -> bool {
    match ty {
        Type::Reference(r) => holds_raw(&r.elem),
        Type::Array(a) => holds_raw(&a.elem),
        Type::Slice(s) => holds_raw(&s.elem),
        Type::Path(p) => {
            let Some(last) = p.path.segments.last() else {
                return false;
            };
            let name = last.ident.to_string();
            match name.as_str() {
                "String" | "str" | "u8" => true,
                // Wrappers whose `Debug` shows what they wrap.
                "Option" | "Vec" | "Box" | "Zeroizing" | "Arc" | "Rc" => match &last.arguments {
                    PathArguments::AngleBracketed(args) => args.args.iter().any(|a| match a {
                        GenericArgument::Type(t) => holds_raw(t),
                        _ => false,
                    }),
                    _ => false,
                },
                _ => false,
            }
        }
        _ => false,
    }
}

fn derives_debug(attrs: &[Attribute]) -> bool {
    derives(attrs, "Debug")
}

/// Whether `attrs` derive `trait_name` (directly or under `cfg_attr`).
fn derives(attrs: &[Attribute], trait_name: &str) -> bool {
    attrs.iter().any(|attr| {
        let tokens = match &attr.meta {
            Meta::List(list) if attr.path().is_ident("derive") => list.tokens.to_string(),
            Meta::List(list) if attr.path().is_ident("cfg_attr") => list.tokens.to_string(),
            _ => return false,
        };
        tokens
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|w| w == trait_name)
            && (attr.path().is_ident("derive") || tokens.contains("derive"))
    })
}

fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && matches!(&attr.meta, Meta::List(l) if l.tokens.to_string().contains("test"))
    })
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Found {
    file: String,
    ty: String,
    field: String,
}

fn check_fields(fields: &Fields, file: &str, ty: &str, out: &mut Vec<Found>) {
    for field in fields.iter() {
        let Some(name) = field.ident.as_ref().map(|i| i.to_string()) else {
            continue;
        };
        if names_a_secret(&name) && holds_raw(&field.ty) {
            out.push(Found {
                file: file.to_string(),
                ty: ty.to_string(),
                field: name,
            });
        }
    }
}

fn walk(items: &[Item], file: &str, derive: &str, inspected: &mut usize, out: &mut Vec<Found>) {
    for item in items {
        match item {
            Item::Mod(m) if !is_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    walk(inner, file, derive, inspected, out);
                }
            }
            Item::Struct(s) if !is_cfg_test(&s.attrs) && derives(&s.attrs, derive) => {
                *inspected += 1;
                check_fields(&s.fields, file, &s.ident.to_string(), out);
            }
            Item::Enum(e) if !is_cfg_test(&e.attrs) && derives(&e.attrs, derive) => {
                *inspected += 1;
                for variant in &e.variants {
                    check_fields(&variant.fields, file, &e.ident.to_string(), out);
                }
            }
            _ => {}
        }
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("vta-sdk sits inside the workspace")
        .to_path_buf()
}

/// The `[workspace] members` of the root manifest.
fn workspace_members(root: &Path) -> Vec<String> {
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("workspace manifest");
    let start = manifest
        .find("members = [")
        .expect("the workspace manifest lists its members");
    let rest = &manifest[start + "members = [".len()..];
    let list = &rest[..rest.find(']').expect("the members list closes")];
    list.lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .flat_map(|line| line.split(','))
        .map(|m| m.trim().trim_matches('"').to_string())
        .filter(|m| !m.is_empty())
        .collect()
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("source directory is readable") {
        let path = entry.expect("readable dir entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn census() -> (usize, Vec<Found>) {
    census_of("Debug")
}

/// Every field naming a secret and holding raw material, in a type deriving
/// `derive`.
fn census_of(derive: &str) -> (usize, Vec<Found>) {
    let root = workspace_root();
    let mut inspected = 0;
    let mut found = Vec::new();
    for member in workspace_members(&root) {
        let src = root.join(&member).join("src");
        if !src.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        rust_sources(&src, &mut files);
        for path in files {
            let text = fs::read_to_string(&path).expect("source file is readable");
            let parsed = syn::parse_file(&text)
                .unwrap_or_else(|e| panic!("{}: does not parse: {e}", path.display()));
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            walk(&parsed.items, &rel, derive, &mut inspected, &mut found);
        }
    }
    found.sort();
    (inspected, found)
}

#[test]
fn no_workspace_type_derives_debug_over_secret_material() {
    let (inspected, found) = census();
    assert!(
        inspected > 500,
        "the census inspected only {inspected} Debug-deriving types — the walk has \
         stopped finding them, so a pass here would prove nothing"
    );

    let mut matched_exceptions = Vec::new();
    let offenders: Vec<String> = found
        .iter()
        .filter(|f| {
            let excused = NOT_SECRET
                .iter()
                .any(|(file, ty, field, _)| *file == f.file && *ty == f.ty && *field == f.field);
            if excused {
                matched_exceptions.push((f.file.clone(), f.ty.clone(), f.field.clone()));
            }
            !excused
        })
        .map(|f| format!("  {} :: {}.{}", f.file, f.ty, f.field))
        .collect();

    assert!(
        offenders.is_empty(),
        "{} field(s) holding secret material sit in a type that derives `Debug`:\n\n{}\n\n\
         A derived `Debug` prints them into any log line, panic or test failure that \
         formats the value. Write the `Debug` by hand and report the field as \
         `<redacted>` — `Zeroizing` does not redact. If the field genuinely holds no \
         secret, add it to NOT_SECRET with what it holds.",
        offenders.len(),
        offenders.join("\n")
    );

    let stale: Vec<_> = NOT_SECRET
        .iter()
        .filter(|(file, ty, field, _)| {
            !matched_exceptions
                .iter()
                .any(|(f, t, fl)| f == file && t == ty && fl == field)
        })
        .map(|(file, ty, field, _)| format!("{file} :: {ty}.{field}"))
        .collect();
    assert!(
        stale.is_empty(),
        "NOT_SECRET names field(s) the census no longer flags: {stale:?}. Delete them \
         and lower NOT_SECRET_COUNT."
    );
}

#[test]
fn the_not_secret_list_only_shrinks() {
    assert_eq!(
        NOT_SECRET.len(),
        NOT_SECRET_COUNT,
        "NOT_SECRET changed. Removing an entry? Lower NOT_SECRET_COUNT with it. Adding \
         one? It must say what the field holds, and a field holding a secret belongs \
         behind a hand-written Debug, not on this list."
    );
}

/// The name test, held on the cases that decided its shape.
#[test]
fn the_name_test_reads_names_the_way_a_reviewer_would() {
    for secret in [
        "private_key_multibase",
        "private_key",
        "access_token",
        "refresh_token",
        "token",
        "seed",
        "seed_hex",
        "mnemonic",
        "password",
        "agent_key",
        "signer_key_multibase",
        "jwt_signing_key",
        "ephemeral_signing_key",
        "claim_secret",
        "key_bundle_hex",
        "transport_token",
        "approle_secret_id",
        "vault_approle_secret_id",
        "agent_secrets",
        "jwt",
    ] {
        assert!(names_a_secret(secret), "{secret} names a secret");
    }
    for not in [
        "public_key_multibase",
        "key",
        "key_id",
        "signing_key_id",
        "secret_kind",
        "secret_count",
        "seed_id",
        "key_arn",
        "storage_key_salt",
        "key_agreement_kid",
        "install_token_jti",
        "idempotency_key",
        "password_field",
        "hpke_public_key",
        "key_agreement_public_x25519",
        "new_next_key_hashes",
        "token_origin",
        "token_endpoint_auth_method",
        "id_token_signed_response_alg",
    ] {
        assert!(!names_a_secret(not), "{not} does not name a secret");
    }
}

/// Types whose fields hold secret material by their **role**, not their name —
/// a cookie's or a header's `value` — which the name test above cannot see.
/// Each must have a hand-written `Debug` (#2619). `(file, type, what it holds)`.
const SECRET_BY_ROLE: &[(&str, &str, &str)] = &[
    (
        "vti-common/src/vault/mod.rs",
        "CookieJarEntry",
        "a captured session cookie's value",
    ),
    (
        "vti-common/src/vault/mod.rs",
        "RequestHeader",
        "a session header's value (`Authorization: Bearer …`)",
    ),
    (
        "vti-common/src/vault/mod.rs",
        "StorageEntry",
        "a session token an SPA keeps in local or session storage",
    ),
    (
        "vti-common/src/vault/mod.rs",
        "SessionBlob",
        "every cookie, header and storage entry of a proxied login",
    ),
    (
        "vti-common/src/vault/mod.rs",
        "CustomField",
        "a vault entry's free-form value",
    ),
];

/// Whether `file` defines `ty`, and whether that definition derives `Debug`.
fn find_type(items: &[Item], ty: &str) -> Option<bool> {
    items.iter().find_map(|item| match item {
        Item::Struct(s) if s.ident == ty => Some(derives_debug(&s.attrs)),
        Item::Enum(e) if e.ident == ty => Some(derives_debug(&e.attrs)),
        Item::Mod(m) => m
            .content
            .as_ref()
            .and_then(|(_, inner)| find_type(inner, ty)),
        _ => None,
    })
}

#[test]
fn types_holding_secrets_by_role_never_derive_debug() {
    let root = workspace_root();
    for (file, ty, holds) in SECRET_BY_ROLE {
        let text = fs::read_to_string(root.join(file)).expect("source file is readable");
        let parsed = syn::parse_file(&text).expect("source file parses");
        match find_type(&parsed.items, ty) {
            None => panic!("{file} no longer defines {ty}; update SECRET_BY_ROLE"),
            Some(true) => panic!(
                "{file} :: {ty} derives `Debug`, which prints {holds}. Write it by hand and \
                 report the value as `<redacted>`."
            ),
            Some(false) => {}
        }
    }
}

// ── Clone and Serialize (post-quantum-vta design note, §5.8.5) ─────────────
//
// A type holding secret material should derive none of `Debug`, `Clone` or
// `Serialize`. `Debug` is enforced above. A derived `Clone` copies the secret
// into memory nothing zeroizes or accounts for, and a derived `Serialize`
// writes it wherever the value is serialized: a log, an error body, a cache.
//
// Unlike `Debug`, many of these types exist to carry a secret: a sealed
// payload, a wire body inside an authenticated channel, a TOML config, a
// stored record the store encrypts. Removing the derive there is a redesign,
// type by type, of a published crate's API. So the types that derive them
// today are frozen in the baselines below, which only shrink: a new type
// deriving `Clone` or `Serialize` over a secret fails, and so does a baseline
// entry whose field has gone (remove it). Shrink a baseline by holding the
// secret in a type that does not derive the trait (`Zeroizing`, `SecretBox`, a
// custody handle) or, for a field that is not a secret, by adding it to
// `NOT_SECRET` with what it holds.

/// `file :: Type.field` deriving `Clone` over secret material, when this census
/// was extended (2026-12-07). Only shrinks.
const CLONE_BASELINE: &[&str] = &[
    "room-host/src/mirror.rs :: MirroredRoom.signer_key_multibase",
    "vta-config/src/builtin_oauth_clients.rs :: BuiltinClient.client_secret",
    "vta-config/src/lib.rs :: OAuthClientConfig.client_secret",
    "vta-config/src/lib.rs :: OAuthProviderConfig.client_secret",
    "vta-keys/src/seeds.rs :: SeedRecord.seed_enc",
    "vta-keys/src/seeds.rs :: SeedRecord.seed_hex",
    "vta-mcp/src/server.rs :: HolderIdentity.key_multibase",
    "vta-mobile-core/src/didcomm.rs :: HolderKeys.key_agreement_private_x25519",
    "vta-mobile-core/src/holder_secrets.rs :: HolderSecret.private_key_multibase",
    "vta-mobile-core/src/push.rs :: PushRegistration.token",
    "vta-mobile-core/src/push.rs :: PushRegistration.token",
    "vta-mobile-core/src/session.rs :: AuthTokens.access_token",
    "vta-mobile-core/src/session.rs :: AuthTokens.refresh_token",
    "vta-sdk/src/agent_connect.rs :: AgentConnect.agent_key",
    "vta-sdk/src/agent_connect.rs :: AgentConnect.agent_secrets",
    "vta-sdk/src/agent_connect.rs :: AgentConnect.session_key",
    "vta-sdk/src/agent_connect.rs :: AgentConnect.token",
    "vta-sdk/src/agent_session.rs :: AgentConfig.private_key_multibase",
    "vta-sdk/src/auth_light.rs :: AuthResult.access_token",
    "vta-sdk/src/auth_light.rs :: AuthResult.refresh_token",
    "vta-sdk/src/client/auto_connect.rs :: AutoConnect.private_key_multibase",
    "vta-sdk/src/client/mod.rs :: AuthCredential.private_key_multibase",
    "vta-sdk/src/client/mod.rs :: ClientIdentity.private_key_multibase",
    "vta-sdk/src/credentials.rs :: CredentialBundle.private_key_multibase",
    "vta-sdk/src/did_secrets.rs :: SecretEntry.private_key_multibase",
    "vta-sdk/src/protocols/auth.rs :: TokenBundle.access_token",
    "vta-sdk/src/protocols/auth.rs :: TokenBundle.refresh_token",
    "vta-sdk/src/protocols/backup_management/descriptors.rs :: BundleDescriptor.transport_token",
    "vta-sdk/src/protocols/backup_management/descriptors.rs :: FinalizeImportBody.password",
    "vta-sdk/src/protocols/backup_management/descriptors.rs :: InitiateExportBody.password",
    "vta-sdk/src/protocols/context_management/secrets.rs :: ContextSecretEntry.private_key_multibase",
    "vta-sdk/src/protocols/did_management/create.rs :: CreateDidWebvhResultBody.mnemonic",
    "vta-sdk/src/protocols/key_management/create.rs :: CreateKeyBody.mnemonic",
    "vta-sdk/src/protocols/key_management/import.rs :: ImportKeyBody.private_key_jwe",
    "vta-sdk/src/protocols/key_management/import.rs :: ImportKeyBody.private_key_multibase",
    "vta-sdk/src/protocols/key_management/import.rs :: ImportKeyBody.private_key_sealed",
    "vta-sdk/src/protocols/key_management/secret.rs :: GetKeySecretResultBody.private_key_multibase",
    "vta-sdk/src/protocols/seed_management/rotate.rs :: RotateSeedBody.mnemonic",
    "vta-sdk/src/provision_client/intent.rs :: AdminCredentialReply.admin_private_key_mb",
    "vta-sdk/src/sealed_transfer/bundle.rs :: LabeledKey.key_b64",
    "vta-sdk/src/sealed_transfer/bundle.rs :: RawPrivateKey.key_bytes_b64",
    "vta-sdk/src/sealed_transfer/bundle.rs :: SeedMnemonicBundle.mnemonic",
    "vta-sdk/src/sealed_transfer/calendar.rs :: CalendarCredentialPayload.password",
    "vta-sdk/src/sealed_transfer/external.rs :: ExternalCredentialPayload.secret_access_key",
    "vta-sdk/src/sealed_transfer/external.rs :: ExternalCredentialPayload.session_token",
    "vta-sdk/src/sealed_transfer/external.rs :: ExternalCredentialPayload.token",
    "vta-sdk/src/sealed_transfer/external.rs :: ExternalSecretPayload.secret",
    "vta-sdk/src/sealed_transfer/template_bootstrap.rs :: KeyPair.private_key_multibase",
    "vta-sdk/src/sealed_transfer/template_bootstrap.rs :: SlotKeyPair.private_key_multibase",
    "vta-sdk/src/session.rs :: Session.access_token",
    "vta-sdk/src/session.rs :: Session.private_key",
    "vta-sdk/src/session.rs :: SessionInfo.private_key_multibase",
    "vta-sdk/src/session.rs :: TokenResult.access_token",
    "vta-sdk/src/trust_task_sign.rs :: HolderKey.private_key_multibase",
    "vta-service/src/operations/calendar_connectors/provider.rs :: Endpoints.google_token_endpoint",
    "vta-service/src/operations/room_groups/custody.rs :: RepairTarget.signature_key",
    "vta-service/src/server.rs :: AppState.persona_correlation_key",
    "vta-service/src/setup/from_toml.rs :: HostingRegistrationInput.invite_token",
    "vta-service/src/webvh_host.rs :: AccountAdmission.token",
    "vtc-service/src/backup/mod.rs :: BackupConfig.jwt_signing_key",
    "vtc-service/src/backup/mod.rs :: BackupPayload.key_bundle_hex",
    "vtc-service/src/badges/share.rs :: Shared.token",
    "vtc-service/src/config.rs :: SecretsConfig.k8s_secret_key",
    "vtc-service/src/config.rs :: SecretsConfig.secret",
    "vtc-service/src/config.rs :: SecretsConfig.vault_approle_secret_id",
    "vtc-service/src/config.rs :: SecretsConfig.vault_secret_key",
    "vtc-service/src/config.rs :: SecretsConfig.vault_token",
    "vtc-service/src/install/state_machine.rs :: InstallTokenState.ephemeral_signing_key",
    "vtc-service/src/oid4vp/mod.rs :: VerifierIdentityRecord.private_key_multibase",
    "vtc-service/src/oid4vp/session.rs :: WalletSession.response_key",
    "vtc-service/src/oid4vp/trust_statement.rs :: CheckedStatement.jwt",
    "vtc-service/src/setup/bundle.rs :: AdditionalSigningKey.private_key_multibase",
    "vti-common/src/auth/backend.rs :: RefreshInput.refresh_token",
    "vti-common/src/auth/session.rs :: Session.refresh_token",
    "vti-common/src/config.rs :: AuthConfig.jwt_signing_key",
    "vti-common/src/store/vsock.rs :: VsockKeyspaceHandle.encryption_key",
    "vti-common/src/vault/mod.rs :: TotpSeed.secret",
    "vti-common/src/vault/mod.rs :: VaultSecret.access_token",
    "vti-common/src/vault/mod.rs :: VaultSecret.passphrase",
    "vti-common/src/vault/mod.rs :: VaultSecret.password",
    "vti-common/src/vault/mod.rs :: VaultSecret.private_key",
    "vti-common/src/vault/mod.rs :: VaultSecret.private_key",
    "vti-common/src/vault/mod.rs :: VaultSecret.refresh_token",
    "vti-common/src/vault/mod.rs :: VaultSecret.token",
    "vti-mcp-common/src/listen.rs :: Gate.token",
    "vti-rooms/src/files.rs :: FileManifest.file_key",
    "vti-secrets/src/config.rs :: SecretsConfig.k8s_secret_key",
    "vti-secrets/src/config.rs :: SecretsConfig.seed",
    "vti-secrets/src/config.rs :: SecretsConfig.vault_approle_secret_id",
    "vti-secrets/src/config.rs :: SecretsConfig.vault_secret_key",
    "vti-secrets/src/config.rs :: SecretsConfig.vault_token",
    "vti-secrets/src/seed_store/vault.rs :: VaultAuth.secret_id",
    "vti-secrets/src/seed_store/vault.rs :: VaultAuth.token",
    "vti-voting/src/service/mod.rs :: Admitted.receipt_token",
    "vti-webauthn/src/rp/attestation/info.rs :: AttestationInfo.key_identifiers",
    "vti-webauthn/src/rp/mds.rs :: MdsEntry.key_identifiers",
];

/// `file :: Type.field` deriving `Serialize` over secret material, when this
/// census was extended (2026-12-07). Only shrinks.
const SERIALIZE_BASELINE: &[&str] = &[
    "room-host/src/mirror.rs :: MirroredRoom.signer_key_multibase",
    "vta-config/src/lib.rs :: OAuthClientConfig.client_secret",
    "vta-config/src/lib.rs :: OAuthProviderConfig.client_secret",
    "vta-keys/src/internal.rs :: StoredInternalSecret.secret",
    "vta-keys/src/seeds.rs :: SeedRecord.seed_enc",
    "vta-keys/src/seeds.rs :: SeedRecord.seed_hex",
    "vta-sdk/src/client/types.rs :: CreateKeyRequest.mnemonic",
    "vta-sdk/src/client/types.rs :: ImportKeyRequest.private_key_jwe",
    "vta-sdk/src/client/types.rs :: ImportKeyRequest.private_key_multibase",
    "vta-sdk/src/client/types.rs :: ImportKeyRequest.private_key_sealed",
    "vta-sdk/src/client/types.rs :: RotateSeedRequest.mnemonic",
    "vta-sdk/src/credentials.rs :: CredentialBundle.private_key_multibase",
    "vta-sdk/src/did_secrets.rs :: SecretEntry.private_key_multibase",
    "vta-sdk/src/protocols/auth.rs :: TokenBundle.access_token",
    "vta-sdk/src/protocols/auth.rs :: TokenBundle.refresh_token",
    "vta-sdk/src/protocols/backup_management/descriptors.rs :: BundleDescriptor.transport_token",
    "vta-sdk/src/protocols/backup_management/descriptors.rs :: FinalizeImportBody.password",
    "vta-sdk/src/protocols/backup_management/descriptors.rs :: InitiateExportBody.password",
    "vta-sdk/src/protocols/backup_management/types.rs :: BackupPayload.active_seed_hex",
    "vta-sdk/src/protocols/backup_management/types.rs :: BackupPayload.jwt_signing_key",
    "vta-sdk/src/protocols/backup_management/types.rs :: ImportedSecretBackup.private_key_hex",
    "vta-sdk/src/protocols/backup_management/types.rs :: SeedRecordBackup.seed_enc",
    "vta-sdk/src/protocols/backup_management/types.rs :: SeedRecordBackup.seed_hex",
    "vta-sdk/src/protocols/context_management/secrets.rs :: ContextSecretEntry.private_key_multibase",
    "vta-sdk/src/protocols/did_management/create.rs :: CreateDidWebvhResultBody.mnemonic",
    "vta-sdk/src/protocols/key_management/create.rs :: CreateKeyBody.mnemonic",
    "vta-sdk/src/protocols/key_management/import.rs :: ImportKeyBody.private_key_jwe",
    "vta-sdk/src/protocols/key_management/import.rs :: ImportKeyBody.private_key_multibase",
    "vta-sdk/src/protocols/key_management/import.rs :: ImportKeyBody.private_key_sealed",
    "vta-sdk/src/protocols/key_management/secret.rs :: GetKeySecretResultBody.private_key_multibase",
    "vta-sdk/src/protocols/seed_management/rotate.rs :: RotateSeedBody.mnemonic",
    "vta-sdk/src/provision_client/setup_key.rs :: PersistedKey.private_key_multibase",
    "vta-sdk/src/sealed_transfer/bundle.rs :: LabeledKey.key_b64",
    "vta-sdk/src/sealed_transfer/bundle.rs :: RawPrivateKey.key_bytes_b64",
    "vta-sdk/src/sealed_transfer/bundle.rs :: SeedMnemonicBundle.mnemonic",
    "vta-sdk/src/sealed_transfer/calendar.rs :: CalendarCredentialPayload.password",
    "vta-sdk/src/sealed_transfer/external.rs :: ExternalCredentialPayload.secret_access_key",
    "vta-sdk/src/sealed_transfer/external.rs :: ExternalCredentialPayload.session_token",
    "vta-sdk/src/sealed_transfer/external.rs :: ExternalCredentialPayload.token",
    "vta-sdk/src/sealed_transfer/external.rs :: ExternalSecretPayload.secret",
    "vta-sdk/src/sealed_transfer/template_bootstrap.rs :: KeyPair.private_key_multibase",
    "vta-sdk/src/sealed_transfer/template_bootstrap.rs :: SlotKeyPair.private_key_multibase",
    "vta-sdk/src/session.rs :: Session.access_token",
    "vta-sdk/src/session.rs :: Session.private_key",
    "vta-service/src/operations/pcs_member.rs :: FormHold.verification_key",
    "vta-service/src/operations/pcs_member.rs :: MemberState.verification_key",
    "vta-service/src/operations/pcs_trustee.rs :: TrusteeState.key_share",
    "vta-service/src/setup/from_toml.rs :: HostingRegistrationInput.invite_token",
    "vta-service/src/setup/from_toml.rs :: SecretsBackendInput.approle_secret_id",
    "vta-service/src/setup/from_toml.rs :: SecretsBackendInput.secret_key",
    "vta-service/src/setup/from_toml.rs :: SecretsBackendInput.secret_key",
    "vta-service/src/setup/from_toml.rs :: SecretsBackendInput.token",
    "vta-tee/src/kms_bootstrap.rs :: RestoredSecretsRow.data_key_ciphertext",
    "vta-tee/src/kms_bootstrap.rs :: RestoredSecretsRow.jwt_ciphertext",
    "vta-tee/src/kms_bootstrap.rs :: RestoredSecretsRow.seed_ciphertext",
    "vtc-service/src/backup/mod.rs :: BackupConfig.jwt_signing_key",
    "vtc-service/src/backup/mod.rs :: BackupPayload.key_bundle_hex",
    "vtc-service/src/badges/share.rs :: Shared.token",
    "vtc-service/src/config.rs :: SecretsConfig.k8s_secret_key",
    "vtc-service/src/config.rs :: SecretsConfig.secret",
    "vtc-service/src/config.rs :: SecretsConfig.vault_approle_secret_id",
    "vtc-service/src/config.rs :: SecretsConfig.vault_secret_key",
    "vtc-service/src/config.rs :: SecretsConfig.vault_token",
    "vtc-service/src/install/state_machine.rs :: InstallTokenState.ephemeral_signing_key",
    "vtc-service/src/oid4vp/mod.rs :: VerifierIdentityRecord.private_key_multibase",
    "vtc-service/src/oid4vp/session.rs :: WalletSession.response_key",
    "vtc-service/src/recognition/recognise.rs :: RecogniseData.access_token",
    "vtc-service/src/setup/bundle.rs :: AdditionalSigningKey.private_key_multibase",
    "vtc-service/src/step_up_approver.rs :: RedeemCeremony.invite_key",
    "vtc-service/src/step_up_passkey.rs :: RedeemCeremony.invite_key",
    "vti-common/src/auth/session.rs :: Session.refresh_token",
    "vti-common/src/config.rs :: AuthConfig.jwt_signing_key",
    "vti-common/src/outbox_store.rs :: LiveMeta.ordering_key",
    "vti-common/src/vault/mod.rs :: TotpSeed.secret",
    "vti-common/src/vault/mod.rs :: VaultSecret.access_token",
    "vti-common/src/vault/mod.rs :: VaultSecret.passphrase",
    "vti-common/src/vault/mod.rs :: VaultSecret.password",
    "vti-common/src/vault/mod.rs :: VaultSecret.private_key",
    "vti-common/src/vault/mod.rs :: VaultSecret.private_key",
    "vti-common/src/vault/mod.rs :: VaultSecret.refresh_token",
    "vti-common/src/vault/mod.rs :: VaultSecret.token",
    "vti-passkey/src/store.rs :: Enrollment.token",
    "vti-rooms-wasm/src/identity.rs :: IdentityFile.seed",
    "vti-rooms/src/files.rs :: FileManifest.file_key",
    "vti-secrets/src/config.rs :: SecretsConfig.k8s_secret_key",
    "vti-secrets/src/config.rs :: SecretsConfig.seed",
    "vti-secrets/src/config.rs :: SecretsConfig.vault_approle_secret_id",
    "vti-secrets/src/config.rs :: SecretsConfig.vault_secret_key",
    "vti-secrets/src/config.rs :: SecretsConfig.vault_token",
    "vti-webauthn/src/rp/attestation/info.rs :: AttestationInfo.key_identifiers",
];

/// The fields `census_of(derive)` flags, excusing `NOT_SECRET`, as
/// `file :: Type.field` lines (a line can repeat: an enum's variants, or two
/// types of one name in a file).
fn flagged(derive: &str) -> (usize, Vec<String>) {
    let (inspected, found) = census_of(derive);
    let lines = found
        .iter()
        .filter(|f| {
            !NOT_SECRET
                .iter()
                .any(|(file, ty, field, _)| *file == f.file && *ty == f.ty && *field == f.field)
        })
        .map(|f| format!("{} :: {}.{}", f.file, f.ty, f.field))
        .collect();
    (inspected, lines)
}

/// Compare what is flagged for `derive` against its frozen baseline.
fn hold_to_baseline(derive: &str, baseline: &[&str]) {
    let (inspected, found) = flagged(derive);
    assert!(
        inspected > 500,
        "the census inspected only {inspected} {derive}-deriving types — the walk has \
         stopped finding them, so a pass here would prove nothing"
    );
    let mut rest: Vec<&str> = baseline.to_vec();
    let mut drift = Vec::new();
    for f in &found {
        match rest.iter().position(|e| e == f) {
            Some(i) => {
                rest.remove(i);
            }
            None => drift.push(format!("  NEW   {f}")),
        }
    }
    drift.extend(rest.iter().map(|e| format!("  GONE  {e}")));
    assert!(
        drift.is_empty(),
        "secret fields in types deriving `{derive}` differ from the baseline:\n\n{}\n\n\
         NEW: hold the secret in a type that does not derive `{derive}` (`Zeroizing`, \
         `SecretBox`, a custody handle), or, if the field holds no secret, add it to \
         NOT_SECRET with what it holds. GONE: remove the entry; the baseline only shrinks.",
        drift.join("\n")
    );
}

#[test]
fn no_new_type_derives_clone_over_secret_material() {
    hold_to_baseline("Clone", CLONE_BASELINE);
}

#[test]
fn no_new_type_derives_serialize_over_secret_material() {
    hold_to_baseline("Serialize", SERIALIZE_BASELINE);
}
