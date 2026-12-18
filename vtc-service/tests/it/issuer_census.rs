//! Every credential the community signs goes through `credentials::Issuer`
//! (or, for an identity its VTA holds, `credentials::issuer::sign_held`).
//!
//! At key assurance level 2 a credential is an attestation artefact the
//! service cannot sign: the attestation key is held only by the VTA
//! (VTI-KEY-080, VTI-KEY-110, VTI-KEY-111), and the key a level-2 service
//! does hold — its operational key, in the same slot the one key occupies at
//! level 1 — signs a credential that verifies against nothing the community
//! publishes for `assertionMethod`. So a site that signs a credential with
//! `LocalSigner` directly, or asks the VTA for `keys/sign-document`, works at
//! level 1 and is wrong at level 2. This census fails on any such site
//! outside the issuer and the signer it wraps, unless it is listed below with
//! the reason it is not a credential.

use std::path::{Path, PathBuf};

/// What signs a credential, or asks the VTA to.
const SIGNING_CALLS: &[&str] = &[
    ".sign_doc(",
    "sign_attested_response(",
    "TASK_KEYS_SIGN_DOCUMENT",
    "keys/sign-document",
    "DataIntegrityProof::sign(",
    "DataIntegrityProof::sign_multi(",
    "ed25519_signing_key(",
    ".sign(&mut ",
    "dids_attest::",
];

/// The issuer and the signer it wraps: the one place these calls belong.
const OWNERS: &[&str] = &["credentials/issuer.rs", "credentials/signer.rs"];

/// Sites that sign something which is not a credential the community issues,
/// each with the reason. `(file, call)`; keep the reason honest.
const NOT_CREDENTIALS: &[(&str, &str, &str)] = &[(
    "trust_tasks/oob_tasks.rs",
    "sign_attested_response(",
    "goes through `Issuer::sign_attested_response`, which refuses at level 2 \
         (VTI-KEY-087)",
)];

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "tests") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The file's code before its first `#[cfg(test)]` module, with line
/// comments dropped. Test modules sign with throwaway keys on purpose.
fn production_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("#[cfg(test)]")
            && lines.get(i + 1).is_some_and(|next| {
                next.trim_start().starts_with("mod ")
                    || next.trim_start().starts_with("pub(crate) mod ")
                    || next.trim_start().starts_with("#[path")
            })
        {
            break;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        out.push((i + 1, line.to_string()));
    }
    out
}

fn is_test_file(rel: &str) -> bool {
    rel.ends_with("_tests.rs")
        || rel.ends_with("/tests.rs")
        || rel.ends_with("_test.rs")
        || rel == "test_support.rs"
}

/// VTI-KEY-080, VTI-KEY-110: no credential-signing site bypasses `Issuer`.
#[test]
fn no_credential_signing_site_bypasses_the_issuer() {
    let root = src_dir();
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    files.sort();

    let mut offenders = Vec::new();
    let mut used = vec![false; NOT_CREDENTIALS.len()];
    for path in files {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if OWNERS.contains(&rel.as_str()) || is_test_file(&rel) {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("readable");
        for (line_no, line) in production_lines(&text) {
            for call in SIGNING_CALLS {
                if !line.contains(call) {
                    continue;
                }
                match NOT_CREDENTIALS
                    .iter()
                    .position(|(f, c, _)| *f == rel && c == call)
                {
                    Some(i) => used[i] = true,
                    None => offenders.push(format!("{rel}:{line_no}: `{call}` — {}", line.trim())),
                }
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "these sites sign without `credentials::Issuer` / `issuer::sign_held`; at key \
         assurance level 2 a credential must be attested by the VTA (VTI-KEY-080, \
         VTI-KEY-111) and anything else is operational (VTI-KEY-081):\n  {}\n\nRoute a \
         credential through `Issuer::attest` / `attest_typed` (or `sign_held` for an \
         identity the VTA holds); an invitation through `Issuer::sign_invitation`; an \
         operational document through `LocalSigner::sign_operational_doc` / \
         `sign_authentication_doc`. Only a site that signs no credential belongs in \
         `NOT_CREDENTIALS`, with its reason.",
        offenders.join("\n  ")
    );
    let stale: Vec<_> = NOT_CREDENTIALS
        .iter()
        .zip(&used)
        .filter(|(_, u)| !**u)
        .map(|((f, c, _), _)| format!("{f} `{c}`"))
        .collect();
    assert!(
        stale.is_empty(),
        "these NOT_CREDENTIALS rows match nothing any more; remove them: {stale:?}"
    );
}
