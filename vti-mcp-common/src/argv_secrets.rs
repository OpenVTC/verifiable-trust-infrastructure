//! Refusing key material on the command line.
//!
//! A process's argument vector is readable by every other account on the
//! machine (`ps`, `/proc/<pid>/cmdline` on Linux without `hidepid`); its
//! environment and a `0600` file are not. The bridges used to accept a signing
//! key or an inline secrets bundle as a flag and log a warning; a warning in a
//! log nobody reads does not take the key back out of `ps`. They now refuse at
//! startup and name the environment variable to use instead (SEC-4254,
//! CWE-214).
//!
//! Two shapes of flag:
//!
//! - a **key flag** (`--agent-key`) carries the key itself, so any value on
//!   the command line is refused;
//! - a **bundle flag** (`--agent-secrets`) takes a path *or* the inline JSON.
//!   A path is not a secret and stays allowed; inline JSON is refused.

/// A flag whose value is the key itself.
#[derive(Debug, Clone, Copy)]
pub struct KeyFlag {
    /// The long flag, with its dashes (`--agent-key`).
    pub flag: &'static str,
    /// The environment variable that carries the same value.
    pub env: &'static str,
}

/// A flag whose value is a path to a secrets bundle, or the bundle inline.
#[derive(Debug, Clone, Copy)]
pub struct BundleFlag {
    /// The long flag, with its dashes (`--agent-secrets`).
    pub flag: &'static str,
    /// The environment variable that carries the same value.
    pub env: &'static str,
}

/// Every value given for `flag` on `argv`, in either the `--flag value` or the
/// `--flag=value` form. Stops at a bare `--`, after which nothing is a flag.
fn values_of<'a>(argv: &'a [String], flag: &str) -> Vec<Option<&'a str>> {
    let prefix = format!("{flag}=");
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "--" {
            break;
        }
        if a == flag {
            out.push(argv.get(i + 1).map(String::as_str));
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix(&prefix) {
            out.push(Some(v));
        }
        i += 1;
    }
    out
}

/// Whether a bundle flag's value is the bundle itself rather than a path.
fn looks_inline(value: &str) -> bool {
    let v = value.trim_start();
    v.starts_with('{') || v.starts_with('[')
}

/// Refuse key material on `argv`.
///
/// Returns an error naming the first offending flag and the environment
/// variable (or, for a bundle, the file path form) to use instead. `argv` is
/// the full argument vector including the program name; pass
/// `std::env::args().collect::<Vec<_>>()`.
pub fn refuse_secrets_on_argv(
    argv: &[String],
    keys: &[KeyFlag],
    bundles: &[BundleFlag],
) -> Result<(), String> {
    let argv = argv.get(1..).unwrap_or_default();
    for k in keys {
        if !values_of(argv, k.flag).is_empty() {
            return Err(format!(
                "{flag} on the command line is no longer accepted: the argument list is \
                 readable by every account on this machine (ps, /proc/<pid>/cmdline). \
                 Set {env} in the environment instead (for an MCP host, its \"env\" block)",
                flag = k.flag,
                env = k.env,
            ));
        }
    }
    for b in bundles {
        for v in values_of(argv, b.flag) {
            if v.is_some_and(looks_inline) {
                return Err(format!(
                    "an inline secrets bundle for {flag} on the command line is no longer \
                     accepted: the argument list is readable by every account on this machine. \
                     Write the bundle to an owner-only (0600) file and pass its path to {flag}, \
                     or set {env} in the environment",
                    flag = b.flag,
                    env = b.env,
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEYS: &[KeyFlag] = &[KeyFlag {
        flag: "--agent-key",
        env: "X_AGENT_KEY",
    }];
    const BUNDLES: &[BundleFlag] = &[BundleFlag {
        flag: "--agent-secrets",
        env: "X_AGENT_SECRETS",
    }];

    fn check(args: &[&str]) -> Result<(), String> {
        let mut argv = vec!["bin".to_string()];
        argv.extend(args.iter().map(|s| s.to_string()));
        refuse_secrets_on_argv(&argv, KEYS, BUNDLES)
    }

    #[test]
    fn a_key_on_argv_is_refused_and_names_the_env_var() {
        for args in [&["--agent-key", "z6Mk"][..], &["--agent-key=z6Mk"]] {
            let err = check(args).unwrap_err();
            assert!(err.contains("--agent-key"), "{err}");
            assert!(err.contains("X_AGENT_KEY"), "{err}");
        }
    }

    #[test]
    fn an_inline_bundle_is_refused_but_a_path_is_allowed() {
        let err = check(&["--agent-secrets", r#"{"did":"d"}"#]).unwrap_err();
        assert!(err.contains("0600"), "{err}");
        assert!(check(&["--agent-secrets= {\"did\":1}"]).is_err());
        check(&["--agent-secrets", "/etc/agent.json"]).unwrap();
        check(&["--agent-secrets=agent.json"]).unwrap();
    }

    #[test]
    fn unrelated_flags_and_values_pass() {
        check(&[]).unwrap();
        check(&["--agent-did", "did:key:z6Mk", "--read-only"]).unwrap();
        // A value that merely mentions the flag is not the flag.
        check(&["--device-name", "--agent-key-holder"]).unwrap();
        // After `--` nothing is a flag.
        check(&["--", "--agent-key", "z"]).unwrap();
    }

    #[test]
    fn the_program_name_is_never_read_as_a_flag() {
        let argv = vec!["--agent-key".to_string()];
        refuse_secrets_on_argv(&argv, KEYS, BUNDLES).unwrap();
    }
}
