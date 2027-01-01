//! The signing-door census: every operation that makes a signature or a proof
//! with a key this VTA holds is either a **door** — it signs a document the
//! caller supplied, as a held DID — and consults the signing classification
//! (`operations::signing_classification`, VTI-KEY-089), or is named here as
//! signing only what this VTA builds, or a format no approval intake accepts.
//!
//! A source scan of `vta-service/src` and `vta-mcp/src` production code —
//! comments, literals and every `#[cfg(test)]` item blanked, so code after a
//! test module is still read — for the signing primitives (a Data Integrity
//! proof, a proof set, a JWS signing input, the oracle's chokepoints) and for
//! every construction of a signer over a held key or of the key itself
//! ([`PATTERNS`]). Each site is attributed to its innermost enclosing
//! function. A new function making one fails until it is listed: as a door,
//! whose body must call `general_signer_refusal` or `vault_gate`, and
//! `require_authority_over_signer` (who may have a document that acts here
//! signed as another DID), or be listed in [`DELEGATES`]; or as not
//! one, with why. Every signer type implemented here is listed too
//! ([`SIGNER_IMPLS`]), so a new one is found by its construction.
//!
//! `operations::send_as` signs nothing: it carries documents this VTA built
//! (an event host's invitations and answers) under an identifier's transport
//! keys, and takes no caller-supplied document.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Doors: `(file under the crate, function)`. Each body must call the
/// registry (`general_signer_refusal` or `vault_gate`).
const DOORS: &[(&str, &str)] = &[
    ("src/operations/keys/sign.rs", "sign_document"),
    ("src/operations/keys/sign.rs", "derive_and_sign_document"),
    (
        "src/operations/vault/sign_trust_task.rs",
        "sign_envelope_with_uv",
    ),
    // The vault handler: chooses the entry's key and runs item 7a for the
    // types `vault_gate` holds to it, before the signer above.
    ("src/trust_tasks/vault.rs", "sign_trust_task"),
    ("src/operations/room_act.rs", "sign_as"),
    ("src/trust_tasks/room_act.rs", "sign_body"),
];

/// Doors that sign through another door, which makes the check of the signer:
/// `(file, function, callee)`. The callee is itself in [`DOORS`].
const DELEGATES: &[(&str, &str, &str)] = &[(
    "src/trust_tasks/vault.rs",
    "sign_trust_task",
    "sign_envelope_with_uv",
)];

/// Not doors: `(file, function, why)`. Each signs, or builds a signer over a
/// held key for, only what this VTA builds; or never a document's proof.
const NOT_DOORS: &[(&str, &str, &str)] = &[
    // ── The custody and signing layers themselves ──────────────────────────
    (
        "src/operations/key_custody.rs",
        "derive_record_key_in",
        "key custody's record door, delegating to derive_record_key; its callers are listed",
    ),
    (
        "src/operations/keys/sign.rs",
        "sign_payload_bytes",
        "the oracle's raw chokepoint; reached only from the functions listed here",
    ),
    (
        "src/operations/keys/sign.rs",
        "sign_payload_recorded",
        "the oracle's audited chokepoint; reached only from the functions listed here",
    ),
    (
        "src/operations/keys/secret.rs",
        "get_key_secret_internal",
        "internal-authority key load; its callers (collection, credentials) are listed",
    ),
    (
        "src/operations/keys/secret.rs",
        "get_key_signer_internal",
        "internal-authority signer; its callers (credentials, provisioning, the vault) are listed",
    ),
    (
        "src/operations/keys/secret.rs",
        "key_secret_for_test_support",
        "the test harness's key load, compiled for test support only",
    ),
    (
        "src/operations/keys/secret.rs",
        "release_key_secret",
        "keys/export-secret: releases a key under its own capability, export policy and audit; \
         signs nothing",
    ),
    (
        "src/operations/keys/secret.rs",
        "sign",
        "InternalKeySigner's Signer impl; built only by get_key_signer_internal",
    ),
    (
        "src/operations/vault/mod.rs",
        "load_entry_signer",
        "the vault entry's signer; used by vault/sign-trust-task's door and the SIOP id_token",
    ),
    (
        "src/operations/vault/mod.rs",
        "entry_siop_id_token",
        "vault/proxy-login's SIOP id_token, a JWT this VTA builds; never a Trust Task",
    ),
    (
        "src/trust_tasks/vault.rs",
        "handle_upsert",
        "vault/upsert: asks which key the entry would sign with, to refuse one that is not its \
         DID's; signs nothing",
    ),
    // ── keys/* operations over formats with no Trust Task proof ────────────
    (
        "src/operations/keys/sign.rs",
        "sign_payload",
        "keys/sign: caller bytes framed under the opaque signing domain, never a DI proof or JWS",
    ),
    (
        "src/operations/keys/sign.rs",
        "derive_and_sign",
        "keys/derive-and-sign: super-admin only, confined to m/26'/9'",
    ),
    (
        "src/operations/keys/sign.rs",
        "sign_attestation_bytes",
        "vta/dids/attest: only a VC or status list credential (array type) parsed as one",
    ),
    (
        "src/operations/keys/sign.rs",
        "sign_csr",
        "keys/sign-csr: a PKCS#10 CertificationRequestInfo built here",
    ),
    (
        "src/operations/keys/sign.rs",
        "sign_http_message",
        "keys/sign-http-message: an RFC 9421 signature base built here",
    ),
    (
        "src/operations/keys/sign.rs",
        "sign_jws",
        "keys/sign-jws: no approval intake (VTA or VTC) accepts a JWS; they verify DI proofs",
    ),
    (
        "src/operations/keys/sign.rs",
        "sign_sshsig",
        "keys/sign-sshsig: an SSHSIG statement under its namespace",
    ),
    // ── DID logs and identity documents this VTA builds ────────────────────
    (
        "src/operations/keys/sign.rs",
        "sign_history_entry",
        "a did:webvh log entry this VTA builds",
    ),
    (
        "src/operations/keys/sign.rs",
        "sign_raise_entry",
        "vta/dids/upgrade: the level-raising did:webvh entry this VTA builds",
    ),
    (
        "src/operations/did_attest.rs",
        "attest_inner",
        "vta/dids/attest: a proof set over a VC parsed as one",
    ),
    (
        "src/operations/did_webs/lifecycle.rs",
        "signer_for",
        "a KERI event signer for the DID's own key; signs KERI events this VTA builds",
    ),
    (
        "src/operations/did_webs/mod.rs",
        "sign",
        "CustodyKeySigner's KERI KeySigner impl; signs KERI events this VTA builds",
    ),
    (
        "src/operations/did_webvh/key_role_append.rs",
        "sign_entry",
        "a key-role did:webvh log entry this VTA builds",
    ),
    (
        "src/operations/did_webvh/key_roles.rs",
        "update_secret",
        "the pending did:webvh update key, for log entries this VTA builds",
    ),
    (
        "src/operations/did_webvh/mod.rs",
        "load_key_as_secret",
        "a key record as the secret a did:webvh creation this VTA builds is signed with",
    ),
    (
        "src/operations/did_webvh/update/xwing.rs",
        "derived_from",
        "compares a published X-Wing key with the record's; signs nothing",
    ),
    // ── The VTA's own keys ──────────────────────────────────────────────────
    (
        "src/operations/own_key_switch.rs",
        "load_own_live_keys",
        "the VTA's own messaging keys, loaded at boot and on a key switch",
    ),
    (
        "src/server.rs",
        "init_auth",
        "the VTA's own authentication key, for its sessions and tokens",
    ),
    (
        "src/server.rs",
        "load_own_ml_kem_secrets",
        "the VTA's own ML-KEM key-agreement keys; decryption only",
    ),
    (
        "src/server.rs",
        "load_pq_tsp",
        "the VTA's own post-quantum TSP keys, for TSP messages it sends",
    ),
    (
        "src/status.rs",
        "own_record_key",
        "the VTA's own key records, for its offline status report",
    ),
    (
        "src/operations/collection.rs",
        "collection_secrets",
        "the principal's messaging secrets for the collector: to unpack, and to send the \
         replies this VTA builds as the identifier",
    ),
    (
        "src/main.rs",
        "auth_sign_challenge",
        "offline `vta auth sign-challenge`: the operator signs vta unseal's 32-byte challenge",
    ),
    (
        "src/main.rs",
        "reconstruct_credential",
        "offline: re-derives the admin key to rebuild its credential bundle",
    ),
    (
        "src/keys_cli.rs",
        "run_keys_secrets",
        "offline `vta keys secrets`: the operator's own export at the console",
    ),
    // ── Credentials, presentations and assertions this VTA builds ──────────
    (
        "src/operations/credentials.rs",
        "issue_credential",
        "a VC this VTA issues, of a credential type, never a Trust Task",
    ),
    (
        "src/operations/credentials.rs",
        "load_vta_issuer_signer",
        "the VTA's VC-issuance signer, for the VCs issue_credential builds",
    ),
    (
        "src/operations/credentials.rs",
        "load_vta_issuer_secret_from_store",
        "the VTA's VC-issuance key for the offline CLI's VCs",
    ),
    (
        "src/operations/provision_integration/vta_keys.rs",
        "build_did_signed_assertion",
        "this VTA's own sealed-transfer producer assertion over bytes it builds; signs no \
         document",
    ),
    (
        "src/operations/provision_integration/vta_keys.rs",
        "load_vta_vc_issuance_signer",
        "the VTA's key for the VtaAuthorization VC it issues",
    ),
    (
        "src/operations/provision_integration/vta_keys.rs",
        "sealed_transfer_signer",
        "the producer assertion of a sealed transfer, under its own domain tag",
    ),
    (
        "src/operations/holder_keys.rs",
        "keys_for_record",
        "a holder key for presentations and key-binding JWTs this VTA builds over stored \
         credentials",
    ),
    (
        "src/operations/holder_keys.rs",
        "resolve_mdoc_device_keys",
        "an mdoc device key for the DeviceAuth this VTA builds",
    ),
    (
        "src/operations/holder_keys.rs",
        "sign",
        "HolderSigner's DI and COSE impls; built only by the two resolvers above",
    ),
    (
        "src/operations/holder_keys.rs",
        "sign_jwt",
        "HolderSigner's JWT impl: the kb-jwt and holder JWTs this VTA builds",
    ),
    // ── Rooms, witnesses and the PCS engine: types this VTA builds ─────────
    (
        "src/operations/room_host.rs",
        "send_room_task_typed",
        "a rooms/* task this VTA builds as a room's owner",
    ),
    (
        "src/operations/room_issuance.rs",
        "sign_as_room",
        "a credential this VTA issues as a room's own DID",
    ),
    (
        "src/operations/room_issuance.rs",
        "sign",
        "RoomKeySigner's Signer impl (sign_payload, ProtocolDefined), which VtaKeySigner wraps; \
         every construction of either is pinned and its caller listed",
    ),
    (
        "src/trust_tasks/keys.rs",
        "handle_sign",
        "keys/sign: sign_payload under the opaque signing domain, never a DI proof or JWS",
    ),
    (
        "src/operations/room_issuance.rs",
        "new",
        "RoomKeySigner / VtaKeySigner constructors; their callers are listed",
    ),
    (
        "src/operations/room_oracle.rs",
        "present_as_until",
        "a presentation this VTA builds",
    ),
    (
        "src/operations/room_revocation.rs",
        "sign_next_as",
        "a room revocation list this VTA builds",
    ),
    (
        "src/operations/witness.rs",
        "sign_as",
        "a witness submission or presentation this VTA builds",
    ),
    (
        "src/operations/pcs_voter.rs",
        "sign",
        "PersonaTicketSigner::sign (the TicketSigner impl), used by pcs_member, pcs_trustee and \
         the voter over the fixed vtc/* types this VTA builds",
    ),
    (
        "src/operations/pcs_voter.rs",
        "sign_read",
        "vta/pcs/voter/read: a fixed election read (vtc/elections/list or show, or at 0.7 a \
         tombstone show), held by the caller to that type and schema",
    ),
    (
        "src/operations/pcs_member.rs",
        "attest",
        "vta/pcs/member/attest: the attendance document and attestation this VTA builds",
    ),
    (
        "src/operations/pcs_member.rs",
        "enrol_request",
        "vta/pcs/member/enrol-request: the vtc/events/classes/enrol request this VTA builds",
    ),
    (
        "src/operations/pcs_member.rs",
        "enrol_request_form",
        "vta/pcs/member/enrol-request/0.2: the vtc/events/feedback/enrol request this VTA builds",
    ),
    (
        "src/operations/pcs_trustee.rs",
        "signer",
        "the trustee's PersonaTicketSigner, for the trustee reads this VTA builds",
    ),
    (
        "src/trust_tasks/pcs.rs",
        "handle_voter_read",
        "vta/pcs/voter/read: signs only vtc/elections/list, show or (0.7) a tombstone show, each \
         held to its schema (sign_read)",
    ),
    (
        "src/trust_tasks/pcs.rs",
        "handle_voter_register",
        "vta/pcs/voter/register: the tickets/issue request this VTA builds (ticket_document)",
    ),
    // ── This VTA's own requests and responses ───────────────────────────────
    (
        "src/trust_tasks/mod.rs",
        "attach_proof_in_place_with",
        "this VTA's own responses, requests and approval prompts, as its own DID",
    ),
    (
        "src/operations/room_issuance.rs",
        "<outside fn> signer::Signer;",
        "the trait `RoomKeySigner` and `VtaKeySigner` implement; each construction is \
         found by its own pattern",
    ),
    (
        "src/trust_tasks/mod.rs",
        "attach_proof_set",
        "this VTA's own responses, requests and approval prompts, as its own DID",
    ),
];

/// What a site is found by: the signing primitives, and every construction of
/// a signer over a held key (or the key itself), so a new door is found by
/// what it builds, not by what it calls the result.
const PATTERNS: &[&str] = &[
    // Proof and signing-input builders, and the oracle's chokepoints.
    "DataIntegrityProof::sign(",
    "di::prepare_document(",
    // `prepare_proof_set(` and `prepare_proof_set_for(` alike.
    "prepare_proof_set",
    // A raw signature by a resident key through a signer trait (`Signer::sign`
    // on a `Secret`, as a proof set's members are made): the trait brought
    // into scope however it is named — `as _`, a plain `use` at module level,
    // or `vta_signing`'s own — and the qualified call.
    "signer::Signer as _",
    "signer::Signer;",
    "signer::{",
    "vta_signing::Signer",
    "Signer::sign(",
    "prepare_jws(",
    "sign_payload_bytes(",
    "sign_payload_recorded(",
    // Held keys and the signers built over them.
    "derive_record_key",
    "sign_message(",
    "get_key_signer_internal(",
    "get_key_secret_internal(",
    "entry_signing_key(",
    "VtaKeySigner::new(",
    "HolderSigner::new(",
    "PersonaTicketSigner::for_member",
    "RoomKeySigner {",
    "RoomKeySigner::",
    "CustodyKeySigner::",
    "sign_payload(",
    "SigningDomain::ProtocolDefined",
    "InternalKeySigner {",
    "HistoryEntrySigner {",
    "RaiseEntrySigner {",
    "CustodyKeySigner {",
];

/// The signer types implemented here. A new one fails until listed, and its
/// construction is added to [`PATTERNS`].
const SIGNER_IMPLS: &[&str] = &[
    "CustodyKeySigner",
    "HistoryEntrySigner",
    "HolderSigner",
    "InternalKeySigner",
    "PersonaTicketSigner",
    "RaiseEntrySigner",
    "RoomKeySigner",
    "VtaKeySigner",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every `.rs` file under `dir` that is compiled outside tests: a file whose
/// module is declared `#[cfg(test)] mod name;` — and every file under that
/// module — is test code, read no more than a `#[cfg(test)]` item inside a
/// file is. A module given a `#[path]` is not followed, so it stays scanned,
/// and so does any file a `#[path]` attribute anywhere names: it may also be
/// compiled under that other declaration.
fn production_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    rust_files(dir, &mut files);
    let named_by_path = path_attribute_targets(&files);
    let test_only: Vec<PathBuf> = test_only_modules(&files)
        .into_iter()
        .filter(|m| {
            !named_by_path
                .iter()
                .any(|n| n == m || n.starts_with(m.with_extension("")))
        })
        .collect();
    files
        .into_iter()
        .filter(|f| {
            !test_only
                .iter()
                .any(|m| f == m || f.starts_with(m.with_extension("")))
        })
        .collect()
}

/// Every file a `#[path = "…"]` attribute in `files` names, resolved against
/// the declaring file's directory (and against its module directory, the
/// other reading), with `..` and `.` folded.
fn path_attribute_targets(files: &[PathBuf]) -> Vec<PathBuf> {
    let fold = |p: PathBuf| {
        let mut out = PathBuf::new();
        for part in p.components() {
            match part {
                std::path::Component::ParentDir => {
                    out.pop();
                }
                std::path::Component::CurDir => {}
                other => out.push(other),
            }
        }
        out
    };
    let mut out = Vec::new();
    for path in files {
        let Ok(src) = std::fs::read_to_string(path) else {
            continue;
        };
        let parent = path.parent().unwrap_or(Path::new(""));
        let module_dir = parent.join(path.file_stem().unwrap_or_default());
        let mut rest = src.as_str();
        while let Some(n) = rest.find("#[path") {
            rest = &rest[n + "#[path".len()..];
            let Some(open) = rest.find('"') else { break };
            let Some(len) = rest[open + 1..].find('"') else {
                break;
            };
            let target = &rest[open + 1..open + 1 + len];
            out.push(fold(parent.join(target)));
            out.push(fold(module_dir.join(target)));
            rest = &rest[open + 1 + len..];
        }
    }
    out
}

/// The files (`name.rs`, or a `name` directory's `mod.rs`) of every module
/// declared `#[cfg(test)] mod name;` in `files`.
fn test_only_modules(files: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for path in files {
        let Ok(src) = std::fs::read_to_string(path) else {
            continue;
        };
        let code = blank_comments_and_literals(&src);
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let parent = path.parent().unwrap_or(Path::new(""));
        let module_dir = if ["mod", "lib", "main"].contains(&stem) {
            parent.to_path_buf()
        } else {
            parent.join(stem)
        };
        let mut from = 0;
        while let Some(n) = code[from..].find("#[cfg(test)]") {
            from += n + "#[cfg(test)]".len();
            let mut rest = code[from..].trim_start();
            let mut has_path = false;
            // Further attributes, then visibility.
            while rest.starts_with("#[") {
                has_path |= rest[2..].trim_start().starts_with("path");
                let Some(close) = rest.find(']') else { break };
                rest = rest[close + 1..].trim_start();
            }
            if let Some(after) = rest.strip_prefix("pub") {
                rest = after.trim_start();
                if rest.starts_with('(')
                    && let Some(close) = rest.find(')')
                {
                    rest = rest[close + 1..].trim_start();
                }
            }
            let Some(after) = rest.strip_prefix("mod ") else {
                continue;
            };
            let name: String = after
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let declared = after.trim_start()[name.len()..].trim_start();
            if name.is_empty() || has_path || !declared.starts_with(';') {
                continue;
            }
            out.push(module_dir.join(format!("{name}.rs")));
            out.push(module_dir.join(&name).join("mod.rs"));
        }
    }
    out
}

/// `src` with comments and the contents of string and character literals
/// blanked (newlines kept, so offsets and lines are unchanged).
fn blank_comments_and_literals(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut out[from..to] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = src[i..].find('\n').map_or(b.len(), |n| i + n);
                blank(&mut out, i, end);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let (mut depth, mut j) = (1, i + 2);
                while j < b.len() && depth > 0 {
                    if b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                        depth += 1;
                        j += 2;
                    } else if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
                        depth -= 1;
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                blank(&mut out, i, j);
                i = j;
            }
            b'r' if (b.get(i + 1) == Some(&b'"') || b.get(i + 1) == Some(&b'#'))
                && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')) =>
            {
                let mut j = i + 1;
                let mut hashes = 0;
                while b.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if b.get(j) != Some(&b'"') {
                    i += 1;
                    continue;
                }
                let close = format!("\"{}", "#".repeat(hashes));
                let end = src[j + 1..]
                    .find(&close)
                    .map_or(b.len(), |n| j + 1 + n + close.len());
                blank(&mut out, j + 1, end.saturating_sub(close.len()));
                i = end;
            }
            b'"' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                blank(&mut out, i + 1, j.min(b.len()));
                i = j + 1;
            }
            b'\'' => {
                // A character literal ('x', '\n', '\u{..}'), not a lifetime.
                if b.get(i + 1) == Some(&b'\\') {
                    let end = src[i + 2..].find('\'').map_or(b.len(), |n| i + 2 + n + 1);
                    blank(&mut out, i + 1, end - 1);
                    i = end;
                } else if let Some(c) = src[i + 1..].chars().next()
                    && src[i + 1 + c.len_utf8()..].starts_with('\'')
                {
                    blank(&mut out, i + 1, i + 1 + c.len_utf8());
                    i += 2 + c.len_utf8();
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The index just past the brace-balanced block opening at `open` (a `{`).
fn block_end(code: &str, open: usize) -> usize {
    let mut depth = 0usize;
    for (k, c) in code[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return open + k + 1;
                }
            }
            _ => {}
        }
    }
    code.len()
}

/// `code` with every `#[cfg(test)]` item blanked: the attribute, any
/// attributes after it, and the item to its `;` or its balanced braces.
/// Production code after a test module stays.
fn blank_test_items(code: &str) -> String {
    let mut out = code.as_bytes().to_vec();
    let mut from = 0;
    while let Some(n) = code[from..].find("#[cfg(") {
        let at = from + n;
        let attr_end = code[at..].find(']').map_or(code.len(), |k| at + k);
        if !is_test_only(&code[at + 6..attr_end]) {
            from = attr_end;
            continue;
        }
        let end = attributed_item_end(code, attr_end + 1);
        for c in &mut out[at..end] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
        from = end;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The end of the item an attribute ending just before `from` applies to:
/// further attributes are skipped, then the item runs to its `;`, its `,`
/// (a field, variant or argument), the enclosing `}` / `)` that closes the
/// list it is in, or the end of its own braced block (and a `;` or `,`
/// straight after it). Only the attributed item, never what follows it.
fn attributed_item_end(code: &str, from: usize) -> usize {
    let b = code.as_bytes();
    let mut i = from;
    // Further attributes on the same item.
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if b.get(i) == Some(&b'#') && b.get(i + 1) == Some(&b'[') {
            let mut depth = 0usize;
            while i < b.len() {
                match b[i] {
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
        } else {
            break;
        }
    }
    // A field (`name: Type` or `pub name: Type`) counts angle brackets, so
    // the `,` inside `HashMap<K, V>` does not end it.
    let head = code[i..]
        .trim_start_matches("pub(crate) ")
        .trim_start_matches("pub ");
    let ident_len = head
        .bytes()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
        .count();
    let after = head[ident_len..].trim_start();
    let field = ident_len > 0 && after.starts_with(':') && !after.starts_with("::");
    let (mut paren, mut angle) = (0usize, 0usize);
    while i < b.len() {
        let c = b[i];
        match c {
            b'(' | b'[' => paren += 1,
            b')' | b']' if paren > 0 => paren -= 1,
            b')' | b'}' => return i,
            b'<' if field => angle += 1,
            b'>' if field && angle > 0 && b[i - 1] != b'-' && b[i - 1] != b'=' => angle -= 1,
            b';' | b',' if paren == 0 && angle == 0 => return i + 1,
            b'{' if paren == 0 => {
                let end = block_end(code, i);
                let rest = code[end..].trim_start();
                return if rest.starts_with(';') || rest.starts_with(',') {
                    end + (code[end..].len() - rest.len()) + 1
                } else {
                    end
                };
            }
            _ => {}
        }
        i += 1;
    }
    code.len()
}

/// Whether a `cfg(…)` predicate holds only under test: `test`, or
/// `all(test, …)`. `any(test, …)` and `not(test)` are production code.
fn is_test_only(predicate: &str) -> bool {
    let p: String = predicate.chars().filter(|c| !c.is_whitespace()).collect();
    p == "test)"
        || p.starts_with("all(test,")
        || p.contains(",test,") && p.starts_with("all(")
        || p.starts_with("all(") && p.trim_end_matches(')').ends_with(",test")
}

/// A file's production code, with comments, literals and test items blanked.
fn production_code(crate_dir: &Path, path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    // Judged below the crate: the checkout itself may lie under a `tests` directory.
    let shown = format!("/{}", rel(crate_dir, path));
    if name.ends_with("_tests.rs")
        || name == "tests.rs"
        || name == "signing_door_census.rs"
        || shown.contains("test_support")
        || shown.contains("/tests/")
    {
        return None;
    }
    let src = std::fs::read_to_string(path).ok()?;
    Some(blank_test_items(&blank_comments_and_literals(&src)))
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Every `fn name` in `code` with the span of its body.
fn fn_spans(code: &str) -> Vec<(String, usize, usize)> {
    let b = code.as_bytes();
    let mut spans = Vec::new();
    let mut from = 0;
    while let Some(n) = code[from..].find("fn ") {
        let at = from + n;
        from = at + 3;
        if at > 0 && is_ident(b[at - 1]) {
            continue;
        }
        let name: String = code[at + 3..]
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            continue;
        }
        // The body opens at the first `{` outside brackets; a `;` there first
        // is a declaration without one. A `;` inside brackets
        // (`-> [u8; 32]`) is part of the signature.
        let mut depth = 0usize;
        let mut open = None;
        for (k, c) in code[at..].char_indices() {
            match c {
                '(' | '[' => depth += 1,
                ')' | ']' => depth = depth.saturating_sub(1),
                ';' if depth == 0 => break,
                '{' if depth == 0 => {
                    open = Some(at + k);
                    break;
                }
                _ => {}
            }
        }
        let Some(open) = open else {
            continue;
        };
        spans.push((name, at, block_end(code, open)));
    }
    spans
}

fn rel(crate_dir: &Path, path: &Path) -> String {
    path.strip_prefix(crate_dir)
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/")
}

/// `(file relative to the crate, innermost enclosing function)` for every
/// pattern found in production code.
fn signing_sites(crate_dir: &Path) -> BTreeSet<(String, String)> {
    let files = production_files(&crate_dir.join("src"));
    let mut sites = BTreeSet::new();
    for path in files {
        let Some(code) = production_code(crate_dir, &path) else {
            continue;
        };
        let spans = fn_spans(&code);
        for pattern in PATTERNS {
            let mut from = 0;
            while let Some(n) = code[from..].find(pattern) {
                let at = from + n;
                from = at + pattern.len();
                // Part of a longer name (`try_derive_record_key`) is not it.
                if at > 0 && is_ident(code.as_bytes()[at - 1]) {
                    continue;
                }
                // The type's own definition or impl header is not a use.
                let before = code[..at].trim_end();
                if ["struct", "enum", "impl", "for"].iter().any(|kw| {
                    before.ends_with(kw)
                        && !before[..before.len() - kw.len()]
                            .ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                }) {
                    continue;
                }
                let enclosing = spans
                    .iter()
                    .filter(|(_, s, e)| *s <= at && at < *e)
                    .min_by_key(|(_, s, e)| e - s);
                let Some((name, start, _)) = enclosing else {
                    // Outside any function (a const, a static): listed by
                    // the pattern, so it fails until reviewed.
                    sites.insert((rel(crate_dir, &path), format!("<outside fn> {pattern}")));
                    continue;
                };
                // A function's own signature names itself: not a use.
                if code[*start..at].find('{').is_none() {
                    continue;
                }
                sites.insert((rel(crate_dir, &path), name.clone()));
            }
        }
    }
    sites
}

/// The `impl … Signer for T` types in production code.
fn signer_impls(crate_dir: &Path) -> BTreeSet<String> {
    let files = production_files(&crate_dir.join("src"));
    let mut types = BTreeSet::new();
    for path in files {
        let Some(code) = production_code(crate_dir, &path) else {
            continue;
        };
        for line in code.lines() {
            let line = line.trim();
            let Some(rest) = line.strip_prefix("impl") else {
                continue;
            };
            let Some((trait_part, ty)) = rest.split_once(" for ") else {
                continue;
            };
            if !trait_part.trim_end().ends_with("Signer") && !trait_part.contains("Signer<") {
                continue;
            }
            let ty: String = ty
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            types.insert(ty);
        }
    }
    types
}

/// The body of `function` in `file`, production code only.
fn body_of(crate_dir: &Path, file: &str, function: &str) -> String {
    let code = production_code(crate_dir, &crate_dir.join(file)).expect("door file");
    let spans = fn_spans(&code);
    let (_, start, end) = spans
        .iter()
        .find(|(name, _, _)| name == function)
        .unwrap_or_else(|| panic!("{file} has no fn {function}"));
    code[*start..*end].to_string()
}

/// Whether `body` calls `name` (`name(` or `path::name(`, not a mention).
fn calls(body: &str, name: &str) -> bool {
    let b = body.as_bytes();
    let mut from = 0;
    while let Some(n) = body[from..].find(name) {
        let at = from + n;
        from = at + name.len();
        let before_ok = at == 0 || !is_ident(b[at - 1]);
        let after = body[at + name.len()..].trim_start();
        if before_ok && after.starts_with('(') {
            return true;
        }
    }
    false
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn every_signing_site_is_a_listed_door_or_not_one() {
    let dir = manifest_dir();
    let listed: BTreeSet<(String, String)> = DOORS
        .iter()
        .map(|(f, n)| ((*f).to_string(), (*n).to_string()))
        .chain(
            NOT_DOORS
                .iter()
                .map(|(f, n, _)| ((*f).to_string(), (*n).to_string())),
        )
        .collect();
    let found = signing_sites(&dir);
    let unlisted: Vec<_> = found.difference(&listed).collect();
    assert!(
        unlisted.is_empty(),
        "these functions sign with a held key and are in neither DOORS nor NOT_DOORS of \
         vta-service/src/operations/signing_door_census.rs. A function that signs a document \
         the caller supplied, as a held DID, is a door and must consult \
         signing_classification (general_signer_refusal or vault_gate): {unlisted:#?}"
    );
    let stale: Vec<_> = listed.difference(&found).collect();
    assert!(
        stale.is_empty(),
        "listed but no longer signing (remove them): {stale:#?}"
    );
}

/// Each door reads the registry: the check that would have caught a door
/// (the vault) that kept a list of its own.
#[test]
fn every_door_consults_the_signing_classification() {
    let dir = manifest_dir();
    for (file, function) in DOORS {
        let body = body_of(&dir, file, function);
        assert!(
            calls(&body, "general_signer_refusal") || calls(&body, "vault_gate"),
            "{file}::{function} signs a caller's document as a held DID and does not consult \
             signing_classification"
        );
    }
}

/// Each door asks who may have the document signed as its signer
/// (`operations::standing_documents`), itself or through the door it calls, so
/// a new door cannot be listed without it.
#[test]
fn every_door_checks_the_callers_authority_over_the_signer() {
    const CHECK: &str = "require_authority_over_signer";
    let dir = manifest_dir();
    for (file, function) in DOORS {
        let body = body_of(&dir, file, function);
        let delegate = DELEGATES
            .iter()
            .find(|(f, n, _)| f == file && n == function);
        let covered = match delegate {
            Some((_, _, callee)) => {
                assert!(
                    DOORS.iter().any(|(_, n)| n == callee)
                        && !DELEGATES.iter().any(|(_, n, _)| n == callee),
                    "{callee} makes no check of its own"
                );
                calls(&body, callee)
            }
            None => calls(&body, CHECK),
        };
        assert!(
            covered,
            "{file}::{function} signs a caller's document as a held DID and does not call \
             standing_documents::{CHECK}"
        );
    }
}

/// Each door holds the method its proof names to be the signer it asked about,
/// itself, through the door it calls, or by asking about the method's own DID
/// (`sign_body`).
#[test]
fn every_door_names_a_method_of_the_signer_it_checked() {
    const CHECK: &str = "require_own_method";
    let dir = manifest_dir();
    for (file, function) in DOORS {
        let body = body_of(&dir, file, function);
        let covered = match DELEGATES
            .iter()
            .find(|(f, n, _)| f == file && n == function)
        {
            Some((_, _, callee)) => calls(&body, callee),
            None if *function == "sign_body" => body.contains("key.verification_method"),
            None => calls(&body, CHECK),
        };
        assert!(
            covered,
            "{file}::{function} does not call standing_documents::{CHECK}"
        );
    }
}

/// The vault's handler runs item 7a for every `UserVerified` type, whatever
/// purpose it is signed for, and the wallet sign-in gate before the signer.
#[test]
fn the_vault_handler_reads_the_registry_before_signing() {
    let dir = manifest_dir();
    let src = production_code(&dir, &dir.join("src/trust_tasks/vault.rs")).unwrap();
    let gate = src
        .find("signing_classification::vault_gate")
        .expect("vault_gate");
    let oob = src
        .find("oob_sign_in::authorize_v0_4")
        .expect("sign-in gate");
    let sign = src.find("sign_envelope_with_uv(").expect("signer");
    assert!(gate < sign && oob < sign, "the gates run before the signer");
}

/// The MCP bridge signs nothing itself: whatever it asks for goes through
/// one of the VTA's doors.
#[test]
fn the_mcp_bridge_makes_no_signature_of_its_own() {
    let mcp = manifest_dir().join("../vta-mcp");
    let found = signing_sites(&mcp);
    assert!(
        found.is_empty(),
        "vta-mcp signs with a key of its own; list it as a door: {found:#?}"
    );
}

/// Every signer type is known, so its construction is among [`PATTERNS`].
#[test]
fn every_signer_type_is_listed() {
    let found = signer_impls(&manifest_dir());
    let listed: BTreeSet<String> = SIGNER_IMPLS.iter().map(|s| (*s).to_string()).collect();
    assert_eq!(
        found, listed,
        "a signer type was added or removed: list it in SIGNER_IMPLS and add its construction \
         to PATTERNS"
    );
}

/// The scanner itself: production code after a test module is still read,
/// and comments and literals are not.
#[test]
fn the_scanner_reads_past_test_items_and_skips_comments() {
    let src = "fn a() { x(); }\n#[cfg(test)]\nmod tests { fn t() { sign_message(1); } }\n\
               fn b() { // sign_message(2)\n let s = \"sign_message(3)\"; sign_message(4); }\n";
    let code = blank_test_items(&blank_comments_and_literals(src));
    assert_eq!(code.matches("sign_message(").count(), 1);
    let spans = fn_spans(&code);
    let at = code.find("sign_message(").unwrap();
    let (name, _, _) = spans
        .iter()
        .filter(|(_, s, e)| *s <= at && at < *e)
        .min_by_key(|(_, s, e)| e - s)
        .unwrap();
    assert_eq!(name, "b");
    assert!(calls(
        "{ general_signer_refusal(&d) }",
        "general_signer_refusal"
    ));
    assert!(!calls(
        "{ let general_signer_refusal = 1; }",
        "general_signer_refusal"
    ));
}

/// A `#[cfg(test)]` field blanks only that field, not the code after its
/// struct; a `;` in a signature does not end the function.
#[test]
fn a_test_only_field_hides_only_itself() {
    let src = "struct S {\n    a: u8,\n    #[cfg(test)]\n    b: HashMap<u8, u8>,\n    c: u8,\n}\n\
               impl S { fn f(&self) { sign_message(1); } }\n\
               struct T { x: u8, #[cfg(test)] y: u8 }\n\
               fn g() -> [u8; 32] { sign_message(2); [0; 32] }\n";
    let code = blank_test_items(&blank_comments_and_literals(src));
    assert!(code.contains("a: u8,") && code.contains("c: u8,"), "{code}");
    assert!(!code.contains("b: HashMap"), "{code}");
    assert!(!code.contains("y: u8"), "{code}");
    assert!(code.contains("x: u8"), "{code}");
    assert_eq!(code.matches("sign_message(").count(), 2, "{code}");
    let spans = fn_spans(&code);
    for (want, needle) in [("f", "sign_message(1"), ("g", "sign_message(2")] {
        let at = code.find(needle).unwrap();
        let (name, _, _) = spans
            .iter()
            .filter(|(_, s, e)| *s <= at && at < *e)
            .min_by_key(|(_, s, e)| e - s)
            .unwrap();
        assert_eq!(name, want);
    }
}

/// A file whose module is declared `#[cfg(test)] mod name;` is test code and
/// is not read, nor any file under it; a module declared without the
/// attribute is.
#[test]
fn a_test_only_module_file_is_not_read() {
    let dir = std::env::temp_dir().join(format!("door-census-mod-{}", std::process::id()));
    let src = dir.join("src");
    std::fs::create_dir_all(src.join("fixtures")).unwrap();
    std::fs::write(
        src.join("lib.rs"),
        "#[cfg(test)]\nmod sweep;\n#[cfg(test)]\n#[allow(dead_code)]\npub(crate) mod fixtures;\nmod live;\n",
    )
    .unwrap();
    let signs = "fn f() { let _ = derive_record_key_offline(); }\n";
    std::fs::write(src.join("sweep.rs"), signs).unwrap();
    std::fs::write(src.join("fixtures/mod.rs"), "mod deep;\n").unwrap();
    std::fs::write(src.join("fixtures/deep.rs"), signs).unwrap();
    std::fs::write(src.join("live.rs"), signs).unwrap();
    let found = signing_sites(&dir);
    std::fs::remove_dir_all(&dir).ok();
    let files: BTreeSet<&str> = found.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(files, BTreeSet::from(["src/live.rs"]), "{found:?}");
}

/// A test-only module file that a `#[path]` attribute also names is read: it
/// may be compiled outside tests under that declaration.
#[test]
fn a_test_only_module_file_a_path_names_is_read() {
    let dir = std::env::temp_dir().join(format!("door-census-path-{}", std::process::id()));
    let src = dir.join("src");
    std::fs::create_dir_all(src.join("other")).unwrap();
    std::fs::write(src.join("lib.rs"), "#[cfg(test)]\nmod sweep;\nmod other;\n").unwrap();
    std::fs::write(
        src.join("other.rs"),
        "#[path = \"../sweep.rs\"]\nmod again;\n",
    )
    .unwrap();
    std::fs::write(
        src.join("sweep.rs"),
        "fn f() { let _ = derive_record_key_offline(); }\n",
    )
    .unwrap();
    let found = signing_sites(&dir);
    std::fs::remove_dir_all(&dir).ok();
    assert!(found.iter().any(|(f, _)| f == "src/sweep.rs"), "{found:?}");
}

/// A pattern outside any function is listed, not skipped.
#[test]
fn a_checkout_under_a_tests_directory_is_still_read() {
    let temp = tempfile::tempdir().unwrap();
    let crate_dir = temp.path().join("tests").join("test_support").join("crate");
    let src = crate_dir.join("src");
    std::fs::create_dir_all(src.join("tests")).unwrap();
    for file in ["lib.rs", "tests/helper.rs"] {
        std::fs::write(src.join(file), "fn f() {}").unwrap();
    }
    assert!(production_code(&crate_dir, &src.join("lib.rs")).is_some());
    assert!(production_code(&crate_dir, &src.join("tests/helper.rs")).is_none());
}

#[test]
fn a_pattern_outside_a_function_is_listed() {
    let dir = std::env::temp_dir().join(format!("door-census-{}", std::process::id()));
    let src = dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("lib.rs"),
        "static K: Lazy<Key> = Lazy::new(|| derive_record_key_offline());\n",
    )
    .unwrap();
    let found = signing_sites(&dir);
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        found
            .iter()
            .any(|(f, n)| f == "src/lib.rs" && n.starts_with("<outside fn>")),
        "{found:?}"
    );
}
