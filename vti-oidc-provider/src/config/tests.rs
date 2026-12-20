use super::*;

const BASE: &str = r#"
[server]
public_url = "https://signin.example.org"
listen = "0.0.0.0:8443"
trusted_proxies = ["10.0.0.0/8"]

[identity]
service_did = "did:webvh:QmSCID:signin.example.org"
service_name = "Example sign-in"

[store]
data_dir = "/var/lib/vti-oidc-provider"

[secrets]
keyring_service = "vti-oidc-provider"

[admission]
allow_file = "/etc/vti-oidc-provider/allow.toml"
"#;

const CLIENT: &str = r#"
[[clients]]
client_id = "app-1"
client_secret_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
redirect_uris = ["https://app.example.org/oidc/callback"]
"#;

fn parse(raw: &str) -> anyhow::Result<ProviderConfig> {
    ProviderConfig::from_toml_str(raw)
}

fn err_of(raw: &str) -> String {
    parse(raw).expect_err("must be refused").to_string()
}

fn with_server(line: &str) -> String {
    BASE.replace(
        "public_url = \"https://signin.example.org\"",
        &format!("public_url = \"{line}\""),
    )
}

#[test]
fn a_valid_file_parses_with_the_documented_defaults() {
    let config = parse(&format!("{BASE}{CLIENT}")).expect("parses");
    assert_eq!(config.server.link_host, "link.trustoverip.org");
    assert_eq!(config.tokens, TokensConfig::default());
    assert_eq!(config.tokens.code_ttl_secs, 60);
    assert_eq!(config.tokens.session_max_secs, 3600);
    let client = &config.clients[0];
    assert_eq!(client.token_endpoint_auth_method, "client_secret_basic");
    assert_eq!(client.id_token_signed_response_alg, "ES256");
    assert_eq!(client.email, "none");
    assert!(!client.refresh_tokens && !client.groups);
    assert_eq!(client.sector().as_deref(), Some("app.example.org"));
}

#[test]
fn config_refuses_http_public_url() {
    let err = err_of(&with_server("http://signin.example.org"));
    assert!(err.contains("must be https"), "{err}");
}

#[test]
fn config_refuses_a_port() {
    for url in [
        "https://signin.example.org:8443",
        "https://signin.example.org:443",
    ] {
        let err = err_of(&with_server(url));
        assert!(err.contains("must not carry a port"), "{url}: {err}");
    }
}

#[test]
fn the_public_url_is_the_bare_origin_the_issuer_is_exactly() {
    for url in [
        "https://signin.example.org/",
        "https://signin.example.org/oidc",
        "https://signin.example.org?x=1",
        "https://user@signin.example.org",
    ] {
        parse(&with_server(url)).expect_err(url);
    }
    let err = err_of(&with_server("https://203.0.113.9"));
    assert!(err.contains("DNS host"), "{err}");
    let err = err_of(&with_server("https://Signin.Example.org"));
    assert!(err.contains("must be written as"), "{err}");
}

#[test]
fn config_refuses_world_readable_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "correct horse\n").unwrap();
    let raw = BASE.replace(
        "keyring_service = \"vti-oidc-provider\"",
        &format!(
            "backend = \"encrypted_file\"\n[secrets.encrypted_file]\nkek = {{ source = \"passphrase\", file = \"{}\" }}",
            passphrase.display()
        ),
    );
    let config = parse(&raw).expect("parses: the modes are a file check");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&passphrase, std::fs::Permissions::from_mode(0o644)).unwrap();
        let errors = config.validate_files();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("readable by others"), "{errors:?}");

        std::fs::set_permissions(&passphrase, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(config.validate_files().is_empty());
    }
    #[cfg(not(unix))]
    let _ = config;
}

#[test]
fn config_refuses_a_config_seed_secret_store() {
    let raw = BASE.replace(
        "keyring_service = \"vti-oidc-provider\"",
        "backend = \"config_seed\"\nseed = \"00\"",
    );
    let err = err_of(&raw);
    assert!(err.contains("provider.toml"), "{err}");
}

#[test]
fn config_refuses_an_rs256_client() {
    let raw = format!("{BASE}{CLIENT}id_token_signed_response_alg = \"RS256\"\n");
    let err = err_of(&raw);
    assert!(err.contains("RS256 is not offered"), "{err}");
    for ok in OFFERED_ID_TOKEN_ALGS {
        let raw = format!("{BASE}{CLIENT}id_token_signed_response_alg = \"{ok}\"\n");
        parse(&raw).expect(ok);
    }
    let raw = format!("{BASE}{CLIENT}id_token_signed_response_alg = \"PS256\"\n");
    assert!(err_of(&raw).contains("must be one of"));
}

#[test]
fn config_refuses_unknown_keys() {
    let err = err_of(&format!("{BASE}colour = \"blue\"\n"));
    assert!(err.contains("colour"), "{err}");
    let raw = BASE.replace("listen =", "lisen = \"x\"\nlisten =");
    assert!(err_of(&raw).contains("lisen"));
    // `SecretsConfig` accepts unknown keys itself; the whole-file pass catches them.
    let raw = BASE.replace(
        "keyring_service = \"vti-oidc-provider\"",
        "keyring_service = \"vti-oidc-provider\"\nkeyring_servce = \"typo\"",
    );
    assert!(err_of(&raw).contains("keyring_servce"));
    let raw = format!("{BASE}{CLIENT}extra = 1\n");
    assert!(err_of(&raw).contains("extra"));
}

#[test]
fn config_requires_a_sector_identifier_for_redirects_on_several_hosts() {
    let two_hosts = format!("{BASE}{CLIENT}").replace(
        "redirect_uris = [\"https://app.example.org/oidc/callback\"]",
        "redirect_uris = [\"https://app.example.org/cb\", \"https://other.example.net/cb\"]",
    );
    let err = err_of(&two_hosts);
    assert!(err.contains("sector_identifier"), "{err}");
    let named = format!("{two_hosts}sector_identifier = \"app.example.org\"\n");
    parse(&named).expect("a named sector is accepted");
    let bad = format!("{two_hosts}sector_identifier = \"https://app.example.org/x\"\n");
    assert!(err_of(&bad).contains("host name"));
}

#[test]
fn config_refuses_a_link_host_on_the_provider_domain() {
    for host in ["signin.example.org", "example.org", "localhost"] {
        let raw = BASE.replace(
            "listen = \"0.0.0.0:8443\"",
            &format!("listen = \"0.0.0.0:8443\"\nlink_host = \"{host}\""),
        );
        let err = err_of(&raw);
        assert!(err.contains("server.link_host"), "{host}: {err}");
    }
    let raw = BASE.replace(
        "listen = \"0.0.0.0:8443\"",
        "listen = \"0.0.0.0:8443\"\nlink_host = \"link.example.net\"",
    );
    parse(&raw).expect("a separate host is accepted");
}

#[test]
fn require_pkce_defaults_to_true() {
    let config = parse(&format!("{BASE}{CLIENT}")).unwrap();
    assert!(config.clients[0].require_pkce);
    let off = format!("{BASE}{CLIENT}require_pkce = false\n");
    assert!(!parse(&off).unwrap().clients[0].require_pkce);
}

#[test]
fn a_public_client_always_requires_pkce_and_holds_no_secret() {
    let public = r#"
[[clients]]
client_id = "spa"
token_endpoint_auth_method = "none"
redirect_uris = ["https://spa.example.org/cb"]
"#;
    let config = parse(&format!("{BASE}{public}")).expect("public client");
    assert!(config.clients[0].is_public() && config.clients[0].require_pkce);
    let err = err_of(&format!("{BASE}{public}require_pkce = false\n"));
    assert!(err.contains("always requires PKCE"), "{err}");
    let err = err_of(&format!(
        "{BASE}{public}client_secret_sha256 = \"{}\"\n",
        "0".repeat(64)
    ));
    assert!(err.contains("holds no secret"), "{err}");
}

#[test]
fn a_confidential_client_needs_a_well_formed_digest() {
    let none = r#"
[[clients]]
client_id = "app-1"
redirect_uris = ["https://app.example.org/cb"]
"#;
    assert!(err_of(&format!("{BASE}{none}")).contains("client_secret_sha256"));
    let short = format!("{BASE}{none}client_secret_sha256 = \"abc\"\n");
    assert!(err_of(&short).contains("64 lowercase hex"));
    let upper = format!(
        "{BASE}{none}client_secret_sha256 = \"{}\"\n",
        "A".repeat(64)
    );
    assert!(err_of(&upper).contains("64 lowercase hex"));
}

#[test]
fn config_refuses_an_http_redirect_uri() {
    for uri in [
        "http://app.example.org/cb",
        "https://app.example.org/cb#frag",
        "https://app.example.org/*",
        "/relative",
        "myapp://callback",
    ] {
        let raw = format!("{BASE}{CLIENT}").replace("https://app.example.org/oidc/callback", uri);
        parse(&raw).expect_err(uri);
    }
}

#[test]
fn a_duplicate_client_id_and_an_empty_redirect_list_are_refused() {
    let twice = format!("{BASE}{CLIENT}{CLIENT}");
    assert!(err_of(&twice).contains("appears twice"));
    let none = format!("{BASE}{CLIENT}").replace(
        "redirect_uris = [\"https://app.example.org/oidc/callback\"]",
        "redirect_uris = []",
    );
    assert!(err_of(&none).contains("redirect_uris must not be empty"));
}

#[test]
fn a_synthetic_email_needs_its_domain() {
    let raw = format!("{BASE}{CLIENT}email = \"synthetic\"\n");
    assert!(err_of(&raw).contains("synthetic_email_domain"));
    let ok = format!("{raw}synthetic_email_domain = \"users.signin.example.org\"\n");
    parse(&ok).expect("accepted");
    let bad = format!("{raw}synthetic_email_domain = \"not a domain\"\n");
    assert!(err_of(&bad).contains("domain name"));
}

#[test]
fn token_lifetimes_are_bounded() {
    let raw = format!(
        "{BASE}[tokens]\ncode_ttl_secs = 0\nrefresh_token_max_secs = 99999\nsession_max_secs = 0\n"
    );
    let err = err_of(&raw);
    assert!(err.contains("code_ttl_secs"), "{err}");
    assert!(err.contains("refresh_token_max_secs"), "{err}");
    assert!(
        !err.contains("session_max_secs"),
        "0 turns the session off: {err}"
    );
}

#[test]
fn every_problem_is_reported_in_one_pass() {
    let raw = with_server("http://signin.example.org:80").replace("0.0.0.0:8443", "nowhere");
    let err = err_of(&raw);
    assert!(err.contains("server.public_url"), "{err}");
    assert!(err.contains("server.listen"), "{err}");
}

#[test]
fn the_debug_of_a_client_shows_no_digest() {
    let config = parse(&format!("{BASE}{CLIENT}")).unwrap();
    let shown = format!("{config:?}");
    assert!(!shown.contains(&"0".repeat(64)), "{shown}");
    assert!(shown.contains("app-1"));
}

#[test]
fn a_configuration_round_trips_through_toml() {
    let config = parse(&format!("{BASE}{CLIENT}")).unwrap();
    let again = parse(&config.to_toml_string().unwrap()).expect("re-parses");
    assert_eq!(again.server.public_url, config.server.public_url);
    assert_eq!(again.clients.len(), 1);
}

const VTC: &str = r#"
[vtc]
did = "did:webvh:QmCommunity:vtc.example.org"
rest_url = "https://vtc.example.org/v1"
"#;

fn vtc_file() -> String {
    BASE.replace(
        "[admission]\nallow_file = \"/etc/vti-oidc-provider/allow.toml\"\n",
        "[admission]\nsource = \"vtc\"\n",
    ) + VTC
}

#[test]
fn the_vtc_source_parses_with_the_documented_defaults() {
    let config = parse(&vtc_file()).expect("parses");
    assert_eq!(config.admission.source, AdmissionSource::Vtc);
    let vtc = config.vtc.expect("[vtc]");
    assert_eq!(vtc.transport, VtcTransportChoice::Auto);
    assert_eq!(
        (vtc.refresh_secs, vtc.max_age_secs, vtc.request_timeout_secs),
        (60, 600, 5)
    );
    assert_eq!(vtc.refresh_timeout_secs, 30);
    assert_eq!(vtc.decide_cache_secs, 0);
    assert!(vtc.admit_roles.is_none() && vtc.group_map.is_empty());
    // The allow list stays the default source.
    assert_eq!(
        parse(&format!("{BASE}{CLIENT}")).unwrap().admission.source,
        AdmissionSource::AllowList
    );
}

#[test]
fn config_refuses_both_admission_sources() {
    // The vtc source with an allow file still set.
    let both = vtc_file().replace(
        "source = \"vtc\"",
        "source = \"vtc\"\nallow_file = \"/etc/x.toml\"",
    );
    assert!(
        err_of(&both).contains("one admission source"),
        "{}",
        err_of(&both)
    );
    // [vtc] beside the allow-list source.
    let stray = format!("{BASE}{VTC}");
    assert!(
        err_of(&stray).contains("admission.source"),
        "{}",
        err_of(&stray)
    );
    // The vtc source with no [vtc].
    let none = BASE.replace(
        "[admission]\nallow_file = \"/etc/vti-oidc-provider/allow.toml\"\n",
        "[admission]\nsource = \"vtc\"\n",
    );
    assert!(
        err_of(&none).contains("needs a [vtc] table"),
        "{}",
        err_of(&none)
    );
}

#[test]
fn config_requires_max_age_at_least_twice_refresh() {
    let bad = vtc_file() + "refresh_secs = 60\nmax_age_secs = 119\n";
    assert!(err_of(&bad).contains("at least twice"), "{}", err_of(&bad));
    let ok = vtc_file() + "refresh_secs = 60\nmax_age_secs = 120\n";
    parse(&ok).expect("exactly twice is allowed");
}

#[test]
fn config_refuses_unknown_vtc_keys() {
    let typo = vtc_file() + "refresh_sec = 5\n";
    assert!(parse(&typo).is_err());
    let transport = vtc_file() + "transport = \"smtp\"\n";
    assert!(parse(&transport).is_err());
}

#[test]
fn vtc_roles_and_the_group_map_are_checked() {
    let application = vtc_file() + "admit_roles = [\"member\", \"application\"]\n";
    assert!(err_of(&application).contains("application"));
    let odd = vtc_file() + "admit_roles = [\"custom:Editor\", \"boss\"]\n";
    let message = err_of(&odd);
    assert!(
        message.contains("custom:Editor") && message.contains("boss"),
        "{message}"
    );
    let ok = vtc_file()
        + "admit_roles = [\"member\", \"custom:editor\"]\n[vtc.group_map]\n\"custom:editor\" = \"editors\"\nmoderator = \"\"\n";
    let config = parse(&ok).expect("parses");
    assert_eq!(config.vtc.unwrap().group_map.len(), 2);
}

#[test]
fn vtc_https_needs_a_base_and_timeouts_are_bounded() {
    let no_base = vtc_file().replace("rest_url = \"https://vtc.example.org/v1\"\n", "")
        + "transport = \"https\"\n";
    assert!(err_of(&no_base).contains("rest_url"));
    let zero = vtc_file() + "request_timeout_secs = 0\n";
    assert!(err_of(&zero).contains("request_timeout_secs"));
    let cache = vtc_file() + "decide_cache_secs = 301\n";
    assert!(err_of(&cache).contains("decide_cache_secs"));
}

#[test]
fn a_synthetic_email_domain_is_never_the_apps_own_domain_or_its_parent() {
    let raw = format!("{BASE}{CLIENT}email = \"synthetic\"\n");
    // CLIENT's redirect URI is on app.example.org.
    for domain in ["app.example.org", "example.org", "APP.example.org"] {
        let bad = format!("{raw}synthetic_email_domain = \"{domain}\"\n");
        assert!(err_of(&bad).contains("domain of the app"), "{domain}");
    }
    for domain in [
        "users.signin.example.org",
        "example.com",
        "xapp.example.org",
    ] {
        let ok = format!("{raw}synthetic_email_domain = \"{domain}\"\n");
        parse(&ok).unwrap_or_else(|e| panic!("{domain}: {e}"));
    }
}

#[test]
fn step_4a_metrics_are_off_unless_an_address_is_set() {
    let config = parse(&format!("{BASE}{CLIENT}")).unwrap();
    assert_eq!(config.metrics.listen, None);
}

#[test]
fn step_4a_a_metrics_address_parses() {
    let raw = format!("{BASE}{CLIENT}\n[metrics]\nlisten = \"127.0.0.1:9464\"\n");
    assert_eq!(
        parse(&raw).unwrap().metrics.listen.as_deref(),
        Some("127.0.0.1:9464")
    );
}

#[test]
fn step_4a_the_metrics_address_may_not_be_the_public_one() {
    let raw = format!("{BASE}{CLIENT}\n[metrics]\nlisten = \"0.0.0.0:8443\"\n");
    assert!(err_of(&raw).contains("never served on the public port"));
}

#[test]
fn step_4a_a_metrics_address_must_be_a_socket_address() {
    for bad in ["9464", "localhost:9464", "127.0.0.1"] {
        let raw = format!("{BASE}{CLIENT}\n[metrics]\nlisten = \"{bad}\"\n");
        assert!(err_of(&raw).contains("metrics.listen"), "{bad}");
    }
}

#[test]
fn step_4a_an_unknown_metrics_key_is_refused() {
    let raw = format!("{BASE}{CLIENT}\n[metrics]\nlisten = \"127.0.0.1:9464\"\nbogus = 1\n");
    assert!(parse(&raw).is_err());
}

// ── step 5: back-channel logout ─────────────────────────────────────────────

fn with_logout(lines: &str) -> String {
    format!("{BASE}{CLIENT}{lines}")
}

#[test]
fn step_5_a_client_has_no_logout_uri_by_default() {
    let config = parse(&format!("{BASE}{CLIENT}")).unwrap();
    let client = &config.clients[0];
    assert_eq!(client.backchannel_logout_uri, None);
    assert!(client.backchannel_logout_session_required);
    assert_eq!(client.backchannel_logout_session_secs, None);
}

#[test]
fn step_5_a_logout_uri_with_the_longest_session_parses() {
    let raw = with_logout(
        "backchannel_logout_uri = \"https://app.example.org/logout\"\n\
         backchannel_logout_session_secs = 3600\n",
    );
    let client = parse(&raw).unwrap().clients.remove(0);
    assert_eq!(
        client.backchannel_logout_uri.as_deref(),
        Some("https://app.example.org/logout")
    );
    assert_eq!(client.backchannel_logout_session_secs, Some(3600));
    assert!(client.backchannel_logout_session_required);
}

#[test]
fn step_5_the_logout_uri_must_be_https_and_public() {
    for bad in [
        "http://app.example.org/logout",
        "https://app.example.org/logout#frag",
        "https://user:pw@app.example.org/logout",
        "https://127.0.0.1/logout",
        "https://localhost/logout",
        "https://10.0.0.5/logout",
        "https://169.254.169.254/latest",
        "/logout",
    ] {
        let raw = with_logout(&format!(
            "backchannel_logout_uri = \"{bad}\"\nbackchannel_logout_session_secs = 60\n"
        ));
        assert!(
            err_of(&raw).contains("backchannel_logout_uri"),
            "{bad}: {}",
            err_of(&raw)
        );
    }
}

#[test]
fn step_5_the_longest_session_is_required_and_bounded() {
    let uri = "backchannel_logout_uri = \"https://app.example.org/logout\"\n";
    assert!(err_of(&with_logout(uri)).contains("backchannel_logout_session_secs"));
    for bad in ["0", "2592001"] {
        let raw = with_logout(&format!("{uri}backchannel_logout_session_secs = {bad}\n"));
        assert!(
            err_of(&raw).contains("backchannel_logout_session_secs must be"),
            "{bad}"
        );
    }
    parse(&with_logout(&format!(
        "{uri}backchannel_logout_session_secs = 2592000\n"
    )))
    .expect("30 days is the limit");
    // A session length with no URI is a mistake, not a setting.
    let orphan = with_logout("backchannel_logout_session_secs = 60\n");
    assert!(err_of(&orphan).contains("needs backchannel_logout_uri"));
}
