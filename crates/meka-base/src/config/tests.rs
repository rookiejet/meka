use super::{
    testing::{disabled_level_sentence, fixture_server},
    *,
};
use crate::{instructions::resolve as resolve_instructions, sandbox::resolve_sandbox_backend};

/// A sub-agent's grants have one spelling each, the one a stored spec holds, and an
/// `agent_spawn` grant reads them in any case, refusing `write` with its reason and a word
/// that is none of them naming the ones it takes.
#[test]
fn a_sub_agent_s_grants_have_their_one_spelling() {
    crate::text::assert_one_spelling(
        &MemoryAccess::ALL,
        &["none", "read", "write"],
        "full",
        "none, read, write",
    );
    crate::text::assert_one_spelling(
        &InstructionAccess::ALL,
        &["none", "inherit"],
        "copy",
        "none, inherit",
    );
    assert_eq!(MemoryAccess::parse_grant(" Read "), Ok(MemoryAccess::Read));
    assert_eq!(
        InstructionAccess::parse_grant("INHERIT"),
        Ok(InstructionAccess::Inherit)
    );
    let write = MemoryAccess::parse_grant("write").expect_err("never granted");
    assert!(write.contains("not available to sub-agents"), "{write}");
    let unknown = MemoryAccess::parse_grant("full").expect_err("not a level");
    assert!(unknown.contains(r#"use "none" or "read""#), "{unknown}");
    let unknown = InstructionAccess::parse_grant("copy").expect_err("not a grant");
    assert!(unknown.contains(r#"use "none" or "inherit""#), "{unknown}");
}

/// A tilde is expanded whichever separator follows it.
///
/// `~\projects` is what a Windows user types, because it is what PowerShell's own expansion
/// produces. Matching a literal `"~/"` would leave it alone, so `/cd` would report the tilde back
/// as a missing directory and `[skills] additional_directories` would resolve to a root that does
/// not exist. `[web].ca_cert_file` is a path setting like the others, so `~` reaches the home
/// directory instead of the web client failing on a file literally named `~/...`.
#[test]
fn the_ca_cert_path_goes_through_tilde_expansion() {
    let home = crate::paths::expand_user_path("~").expect("a home directory");
    let file = WebConfig {
        ca_cert_file: Some("~/certs/corp.pem".to_string()),
        ..WebConfig::default()
    };
    assert_eq!(
        WebClientConfig::from_file(&file).ca_cert_file,
        Some(home.join("certs").join("corp.pem"))
    );
}

#[test]
fn expand_user_path_accepts_either_separator_after_the_tilde() {
    let home = dirs::home_dir().expect("a home directory");

    assert_eq!(expand_user_path("~"), Some(home.clone()));
    assert_eq!(expand_user_path(""), Some(home.clone()));
    assert_eq!(expand_user_path("~/projects"), Some(home.join("projects")));
    #[cfg(windows)]
    assert_eq!(expand_user_path(r"~\projects"), Some(home.join("projects")));

    // Not a tilde-prefixed path: `~foo` is a user reference Meka deliberately does not expand,
    // and it must stay a literal rather than silently becoming `$HOME/foo`.
    assert_eq!(
        expand_user_path("~user/projects"),
        Some(PathBuf::from("~user/projects"))
    );
}

/// `additional_directories` resolution drops what discovery cannot use, and says so each time.
///
/// A repeat, or Meka's own root listed again, makes discovery walk the directory twice and then
/// report every skill in it as shadowed *by itself*, a warning naming one path twice, which
/// an operator can neither act on nor dismiss. The empty entry is the dangerous one: it would
/// expand to `$HOME` and make the whole home directory a skills root.
#[test]
fn additional_directories_drops_repeats_the_native_root_and_empty_entries() {
    let native = PathBuf::from("/config/skills");
    let resolved = resolve_skills_additional_directories(
        &[
            "/a/skills".to_string(),
            "/a/skills".to_string(),
            "/config/skills".to_string(),
            "  ".to_string(),
            "/b/skills".to_string(),
        ],
        Some(native.as_path()),
    );
    assert_eq!(
        resolved,
        vec![PathBuf::from("/a/skills"), PathBuf::from("/b/skills")],
        "order is precedence, so it has to be preserved"
    );

    // With no native root there is nothing to compare against, and the rest still applies.
    assert_eq!(
        resolve_skills_additional_directories(&["/a".to_string(), "/a".to_string()], None),
        vec![PathBuf::from("/a")]
    );
}

/// The empty entry would expand to `$HOME` and, being a directory, be read whole into the
/// prompt; a repeat would put one file's text in twice.
#[test]
fn instruction_files_drop_repeats_and_empty_entries() {
    let resolved = resolve_instruction_files(&[
        "AGENTS.md".to_string(),
        "/srv/notes/site.md".to_string(),
        "AGENTS.md".to_string(),
        " ".to_string(),
    ]);
    assert_eq!(
        resolved,
        vec![
            PathBuf::from("AGENTS.md"),
            PathBuf::from("/srv/notes/site.md")
        ],
        "order is the order in the prompt, so it has to be preserved"
    );
}

/// The overlay a run resolves from `--eager-load-tool` adds each named tool to its server's
/// list once, beside what the file states, and never reaches another server.
#[test]
fn eager_load_overrides_settle_onto_the_named_server_once() {
    let mut servers = vec![fixture_server("notion"), fixture_server("github")];
    servers[0].eager_load_tools = Some(vec!["search".to_string()]);
    let raw = vec![
        "notion:search".to_string(),
        "notion:fetch".to_string(),
        "github:create_issue".to_string(),
    ];
    let overlay = McpOverlay {
        eager_load_tools: eager_load_overrides(&raw, &servers),
        ..Default::default()
    };
    let settled: Vec<McpServerConfig> = servers
        .iter()
        .map(|server| overlay.settled(server))
        .collect();
    assert_eq!(
        settled[0].eager_load_tools.as_deref(),
        Some(&["search".to_string(), "fetch".to_string()][..]),
        "appended once each to the file's list"
    );
    assert_eq!(
        settled[1].eager_load_tools.as_deref(),
        Some(&["create_issue".to_string()][..])
    );
    assert_eq!(
        servers[0].eager_load_tools.as_deref(),
        Some(&["search".to_string()][..]),
        "the entry as the file states it is untouched"
    );
}

/// What a restart alone applies: a section read at startup whose content moved, `[mcp]` for
/// its own keys and never for `[[mcp.servers]]`, which serving the file applies, and nothing
/// for a section written out empty where it was absent.
#[test]
fn the_sections_awaiting_a_restart_are_those_read_at_startup_alone() {
    let table = |text: &str| text.parse::<toml::Table>().expect("toml");
    let started = table(
        "default_profile = \"a\"\n[mcp]\ngrace = \"5s\"\n[[mcp.servers]]\nname = \"x\"\n\
             transport = \"stdio\"\ncommand = \"c\"\n",
    );
    let served_only = table(
        "default_profile = \"b\"\n[profiles.p]\naccount = \"a\"\nmodel = \"m\"\n[mcp]\n\
             grace = \"5s\"\n[[mcp.servers]]\nname = \"y\"\ntransport = \"stdio\"\ncommand = \
             \"c\"\n[display]\n",
    );
    assert_eq!(
        sections_awaiting_restart(&started, &served_only),
        Vec::<&str>::new(),
        "the served sections, and an empty table, are no restart"
    );
    let startup_only = table(
        "default_profile = \"a\"\n[mcp]\ngrace = \"9s\"\n[[mcp.servers]]\nname = \"x\"\n\
             transport = \"stdio\"\ncommand = \"c\"\n[permissions]\ndefault = \"read\"\n",
    );
    assert_eq!(sections_awaiting_restart(&started, &startup_only), [
        "mcp",
        "permissions"
    ]);
}

/// A value missing either side of the colon is dropped; one naming a server the file does
/// not hold yet is kept, for the entry a later add may make; both sides are trimmed.
#[test]
fn eager_load_overrides_keep_every_well_formed_value() {
    let servers = vec![fixture_server("notion")];
    let raw = vec![
        "later:search".to_string(),
        "no-colon".to_string(),
        ":missing-server".to_string(),
        "missing-tool:".to_string(),
        String::new(),
        "  notion : search  ".to_string(),
    ];
    let eager = |server: &str| EagerLoadOverride {
        server: server.to_string(),
        tool: "search".to_string(),
    };
    assert_eq!(eager_load_overrides(&raw, &servers), vec![
        eager("later"),
        eager("notion")
    ]);
}

#[test]
fn web_config_all_fields_parse() {
    let toml_str = r#"
[web]
request_timeout = "60s"
connect_timeout = "5s"
read_timeout = "10s"
max_redirects = 3
proxy = "socks5h://127.0.0.1:1080"
ca_cert_file = "/etc/ssl/corp.pem"
https_only = true
min_tls_version = "1.3"
danger_accept_invalid_certs = true
danger_accept_invalid_hostnames = true
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("parse toml");
    let web = config.web.expect("web present");
    assert_eq!(
        web.request_timeout,
        Some(std::time::Duration::from_secs(60))
    );
    assert_eq!(web.connect_timeout, Some(std::time::Duration::from_secs(5)));
    assert_eq!(web.read_timeout, Some(std::time::Duration::from_secs(10)));
    assert_eq!(web.max_redirects, Some(3));
    assert_eq!(web.proxy.as_deref(), Some("socks5h://127.0.0.1:1080"));
    assert_eq!(web.ca_cert_file.as_deref(), Some("/etc/ssl/corp.pem"));
    assert_eq!(web.https_only, Some(true));
    assert_eq!(web.min_tls_version.as_deref(), Some("1.3"));
    assert_eq!(web.danger_accept_invalid_certs, Some(true));
    assert_eq!(web.danger_accept_invalid_hostnames, Some(true));
}

#[test]
fn web_client_config_defaults_from_empty_file() {
    // Empty [web] → sensible defaults; no user-surprising failures.
    let file = WebConfig::default();
    let config = WebClientConfig::from_file(&file);
    assert_eq!(
        config.headers.get("user-agent"),
        default_web_headers().get("user-agent")
    );
    assert_eq!(config.request_timeout, std::time::Duration::from_secs(30));
    assert!(config.connect_timeout.is_none());
    assert!(config.read_timeout.is_none());
    assert_eq!(config.max_redirects, 10);
    assert!(config.proxy.is_none());
    assert!(config.ca_cert_file.is_none());
    assert!(!config.https_only);
    assert!(config.min_tls_version.is_none());
    assert!(!config.danger_accept_invalid_certs);
    assert!(!config.danger_accept_invalid_hostnames);
}

#[test]
fn web_client_config_resolves_full_file() {
    let file = WebConfig {
        headers: Some(WebHeaders(
            [(
                reqwest::header::USER_AGENT,
                reqwest::header::HeaderValue::from_static("ua"),
            )]
            .into_iter()
            .collect(),
        )),
        request_timeout: Some(std::time::Duration::from_secs(60)),
        connect_timeout: Some(std::time::Duration::from_secs(5)),
        read_timeout: Some(std::time::Duration::from_secs(10)),
        max_redirects: Some(0),
        proxy: Some("http://proxy.local:8080".to_string()),
        ca_cert_file: Some("/tmp/ca.pem".to_string()),
        https_only: Some(true),
        min_tls_version: Some("1.3".to_string()),
        danger_accept_invalid_certs: Some(true),
        danger_accept_invalid_hostnames: Some(true),
        refuse_private_destinations: None,
    };
    let config = WebClientConfig::from_file(&file);
    assert_eq!(
        config
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes()))
            .collect::<Vec<_>>(),
        [("user-agent", b"ua".as_slice())],
        "a stated set replaces Meka's whole"
    );
    assert_eq!(config.request_timeout, std::time::Duration::from_secs(60));
    assert_eq!(
        config.connect_timeout,
        Some(std::time::Duration::from_secs(5))
    );
    assert_eq!(
        config.read_timeout,
        Some(std::time::Duration::from_secs(10))
    );
    assert_eq!(config.max_redirects, 0);
    assert_eq!(config.proxy.as_deref(), Some("http://proxy.local:8080"));
    assert_eq!(
        config.ca_cert_file.as_deref(),
        Some(std::path::Path::new("/tmp/ca.pem"))
    );
    assert!(config.https_only);
    assert_eq!(config.min_tls_version, Some(MinTlsVersion::V1_3));
    assert!(config.danger_accept_invalid_certs);
    assert!(config.danger_accept_invalid_hostnames);
}

/// `[web].headers` keeps the order the file writes; an empty table is a set of none, and unset
/// is Chrome's. A name given twice in any case, a name or a value a header cannot carry, a
/// value that is not a string and a header Meka sets itself are refused naming the key.
#[test]
fn web_headers_keep_their_order_and_refuse_what_a_request_cannot_carry() {
    let headers = |text: &str| -> Option<reqwest::header::HeaderMap> {
        let config: ConfigFile = toml::from_str(text).expect("parse");
        config
            .web
            .and_then(|web| web.headers)
            .map(|headers| headers.0)
    };
    let names = |map: reqwest::header::HeaderMap| -> Vec<String> {
        map.keys().map(ToString::to_string).collect()
    };
    assert_eq!(
        headers("[web.headers]\nZ-Last = \"1\"\nA-First = \"2\"\nM-Middle = \"3\"\n").map(names),
        Some(vec![
            "z-last".to_string(),
            "a-first".to_string(),
            "m-middle".to_string()
        ])
    );
    assert_eq!(
        headers("[web]\nheaders = {}\n").map(|map| map.len()),
        Some(0)
    );
    assert!(
        default_web_headers()
            .keys()
            .all(|name| !is_reserved_web_header(name)),
        "Meka's own set leaves the reserved headers to the client"
    );
    // A server that picks an image's format from `Accept` picks one Meka reads; an APNG is
    // no format a server converts to, only one it serves as it is.
    let accept = default_web_headers()
        .get(reqwest::header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .expect("an Accept");
    for media_type in accept
        .split(',')
        .filter_map(|item| item.split(';').next())
        .filter(|media_type| media_type.starts_with("image/") && *media_type != "image/apng")
    {
        assert!(
            crate::image::is_raster_media_type(media_type),
            "{media_type} is advertised but cannot be read"
        );
    }
    for (text, key) in [
        ("[web.headers]\nHost = \"example.org\"\n", "Host"),
        (
            "[web.headers]\naccept-encoding = \"zstd\"\n",
            "accept-encoding",
        ),
        ("[web.headers]\nX-A = \"1\"\nx-a = \"2\"\n", "x-a"),
        ("[web.headers]\n\"Bad Name\" = \"1\"\n", "Bad Name"),
        ("[web.headers]\nX-Bad = \"line\\nbreak\"\n", "X-Bad"),
        ("[web.headers]\nX-Number = 1\n", "integer"),
    ] {
        let error = toml::from_str::<ConfigFile>(text).expect_err("refused");
        assert!(error.to_string().contains(key), "{text}: {error}");
    }
}

/// `headers` shares the web header parser: names and values are checked the same way, order is
/// kept, an empty value is a value, and a name given twice in any case is refused. A non-string
/// value is refused by the same deserializer that reads `[web].headers`.
#[test]
fn request_headers_keep_their_order_and_refuse_what_a_request_cannot_carry() {
    let parsed = RequestHeaders::from_pairs([
        ("x-trace".to_string(), "1".to_string()),
        ("x-empty".to_string(), String::new()),
    ])
    .expect("header pairs");
    assert_eq!(parsed.names(), ["x-trace", "x-empty"]);

    for (name, value, word) in [
        ("Bad Name", "1", "Bad Name"),
        ("x-bad", "line\nbreak", "x-bad"),
    ] {
        let message = RequestHeaders::from_pairs([(name.to_string(), value.to_string())])
            .expect_err("refused");
        assert!(message.contains(word), "{name}: {message}");
    }
    let duplicate = RequestHeaders::from_pairs([
        ("X-A".to_string(), "1".to_string()),
        ("x-a".to_string(), "2".to_string()),
    ])
    .expect_err("a name in any case is one name");
    assert!(duplicate.contains("`x-a` is given twice"), "{duplicate}");

    let error = toml::from_str::<ConfigFile>(
        "[accounts.work]\nbackend = \"anthropic-messages\"\n\n\
         [accounts.work.headers]\nx-count = 1\n",
    )
    .expect_err("an integer is not a header value");
    assert!(error.to_string().contains("integer"), "{error}");
}

/// `headers` is read by the four API-key backends alone; their reserved header lists name the
/// headers every builder writes, while the subscriptions read none.
#[test]
fn headers_are_read_by_api_key_backends_alone() {
    for backend in Backend::ALL {
        let subscription = matches!(
            backend,
            Backend::ClaudeSubscription
                | Backend::ChatGptSubscription
                | Backend::GoogleAiSubscription
        );
        assert_eq!(
            backend.reads_profile_key("headers"),
            !subscription,
            "{backend}"
        );
        assert_eq!(
            backend.reads_account_key("headers"),
            !subscription,
            "{backend}"
        );
        if subscription {
            assert!(
                backend.reserved_request_headers().is_empty(),
                "{backend} reads no headers"
            );
        } else {
            assert!(
                backend.reserved_request_headers().contains(&"content-type"),
                "{backend} reserves the headers its builder writes"
            );
        }
    }
}

#[test]
fn min_tls_version_parse_accepts_all_valid() {
    assert_eq!(MinTlsVersion::parse("1.0"), Some(MinTlsVersion::V1_0));
    assert_eq!(MinTlsVersion::parse("1.1"), Some(MinTlsVersion::V1_1));
    assert_eq!(MinTlsVersion::parse("1.2"), Some(MinTlsVersion::V1_2));
    assert_eq!(MinTlsVersion::parse("1.3"), Some(MinTlsVersion::V1_3));
    // Whitespace trimming.
    assert_eq!(MinTlsVersion::parse("  1.2  "), Some(MinTlsVersion::V1_2));
}

#[test]
fn min_tls_version_parse_rejects_invalid() {
    assert!(MinTlsVersion::parse("1.5").is_none());
    assert!(MinTlsVersion::parse("tls1.3").is_none());
    assert!(MinTlsVersion::parse("").is_none());
}

#[test]
fn web_client_config_rejects_bad_min_tls_falls_back() {
    // Invalid min_tls_version string logs a warn but doesn't abort; we fall through to
    // reqwest's default rather than failing startup on a typo.
    let file = WebConfig {
        min_tls_version: Some("1.5".to_string()),
        ..WebConfig::default()
    };
    let config = WebClientConfig::from_file(&file);
    assert!(config.min_tls_version.is_none());
}

#[test]
fn mcp_runtime_fields_parse() {
    let toml_str = r#"
[mcp]
default_permission = "read"
default_required = false
grace = "5s"
connect_timeout = "1m"
stdio_concurrency = 2
http_concurrency = 40
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("parse toml");
    let mcp = config.mcp.expect("mcp present");
    assert_eq!(mcp.default_permission, Some(Permission::Read));
    assert_eq!(mcp.default_required, Some(false));
    assert_eq!(mcp.grace, Some(std::time::Duration::from_secs(5)));
    assert_eq!(
        mcp.connect_timeout,
        Some(std::time::Duration::from_secs(60))
    );
    assert_eq!(mcp.stdio_concurrency, Some(2));
    assert_eq!(mcp.http_concurrency, Some(40));
}

/// `[mcp].default_permission`, a server's `permission` and its `tool_permissions` are refused
/// where the file is parsed, with the line, the way `[permissions]` is. Dropping a level Meka
/// does not have with a warning, or failing the one server's connection later, tells the user
/// nothing about where to look.
#[test]
fn an_mcp_permission_level_meka_does_not_have_is_refused_at_parse() {
    for body in [
        "[mcp]\ndefault_permission = \"write\"\n",
        "[[mcp.servers]]\nname = \"s\"\ntransport = \"http\"\nurl = \"http://x\"\npermission = \"write\"\n",
        "[[mcp.servers]]\nname = \"s\"\ntransport = \"http\"\nurl = \"http://x\"\n[mcp.servers.tool_permissions]\nsearch = \"write\"\n",
    ] {
        let error = toml::from_str::<ConfigFile>(body)
            .expect_err("write is not a level")
            .to_string();
        assert!(
            error.contains("write") && error.contains("unrestricted"),
            "names the value and the levels Meka has: {error}"
        );
    }
}

/// Every table of `config.toml` refuses a key it does not model, naming the key and a line,
/// rather than reading the file with the setting silently dropped.
#[test]
fn every_table_refuses_a_key_it_does_not_model_by_name_and_line() {
    let auth = "[[mcp.servers]]\nname = \"s\"\ntransport = \"http\"\nurl = \"http://x\"\n\
                [mcp.servers.auth]\ntype = \"client_credentials\"\nclient_id = \"c\"\n";
    for table in [
        "",
        "[accounts.a]\n",
        "[profiles.p]\n",
        "[mcp]\n",
        "[[mcp.servers]]\nname = \"s\"\n",
        auth,
        "[permissions]\n",
        "[shell]\n",
        "[tools]\n",
        "[subagents]\n",
        "[instructions]\n",
        "[skills]\n",
        "[memory]\n",
        "[schedule]\n",
        "[background]\n",
        "[session]\n",
        "[thinking]\n",
        "[web]\n",
        "[display]\n",
        "[acp]\n",
        "[serve]\n",
        "[[serve.tokens]]\n",
        "[[serve.webhooks]]\n",
    ] {
        let error = toml::from_str::<ConfigFile>(&format!("{table}not_a_key = 1\n"))
            .expect_err("a key no table models must not parse")
            .to_string();
        assert!(
            error.contains("not_a_key") && error.contains("line "),
            "{table:?}: {error}"
        );
    }
}

#[test]
fn mcp_server_disabled_parses() {
    let toml_str = r#"
[[mcp.servers]]
name = "flaky"
transport = "stdio"
command = "npx"
disabled = true
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("parse toml");
    let servers = config.mcp.unwrap().servers.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].disabled, Some(true));
}

#[test]
fn mcp_server_disabled_defaults_false() {
    let toml_str = r#"
[[mcp.servers]]
name = "normal"
transport = "stdio"
command = "npx"
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("parse toml");
    let servers = config.mcp.unwrap().servers.unwrap();
    assert_eq!(servers[0].disabled, None);
}

#[test]
fn config_file_deserialization() {
    let toml_str = r#"
default_profile = "work"

[accounts.work]
backend = "openai-chat-completions"
base_url = "https://api.openai.com/v1"

[profiles.work]
account = "work"
model = "gpt-4o"
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    assert_eq!(config.default_profile.as_deref(), Some("work"));
    let account = config
        .accounts
        .get("work")
        .expect("account should be present");
    assert_eq!(account.backend, "openai-chat-completions");
    assert_eq!(
        account.base_url.as_deref(),
        Some("https://api.openai.com/v1")
    );
    let profile = config
        .profiles
        .get("work")
        .expect("profile should be present");
    assert_eq!(profile.account, "work");
    assert_eq!(profile.model.as_deref(), Some("gpt-4o"));
}

#[test]
fn empty_config_file() {
    let config: ConfigFile = toml::from_str("").expect("failed to parse empty toml");
    assert!(config.accounts.is_empty());
    assert!(config.profiles.is_empty());
    assert!(config.default_profile.is_none());
}

#[test]
fn partial_config_file() {
    let toml_str = r#"
[accounts.main]
backend = "claude-subscription"

[profiles.main]
account = "main"
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let account = config
        .accounts
        .get("main")
        .expect("account should be present");
    assert_eq!(account.backend, "claude-subscription");
    assert!(account.base_url.is_none());
    let profile = config
        .profiles
        .get("main")
        .expect("profile should be present");
    assert!(profile.model.is_none());
}

#[test]
fn a_profile_deserializes_effort_and_thinking_display() {
    let toml_str = r#"
[accounts.work]
backend = "claude-subscription"

[profiles.work]
account = "work"
model = "claude-opus-4-6-20250514"
effort = "medium"
thinking = "budgeted"
thinking_display = "redacted"
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let profile = config
        .profiles
        .get("work")
        .expect("profile should be present");
    assert_eq!(profile.effort.as_deref(), Some("medium"));
    assert_eq!(
        profile.thinking,
        Some(crate::config::ThinkingMode::Budgeted)
    );
    assert_eq!(
        profile.thinking_display,
        Some(crate::config::ThinkingDisplay::Redacted)
    );
}

#[test]
fn the_thinking_block_parses_its_keys() {
    let config: ConfigFile = toml::from_str("[thinking]\nbudget = 10000\n").expect("parse");
    let thinking = config.thinking.expect("[thinking] present");
    assert_eq!(thinking.budget, Some(10_000));
}

#[test]
fn unknown_config_keys_are_rejected() {
    // `deny_unknown_fields`: an unrecognized key errors at load instead of silently doing
    // nothing. An unknown key inside a provider profile (here `reasoning_effort`, which Meka
    // does not accept because the provider owns that default).
    let stale_profile = r#"
[accounts.work]
backend = "chatgpt-subscription"

[profiles.work]
account = "work"
model = "gpt-6-astra"
reasoning_effort = "high"
"#;
    let error = toml::from_str::<ConfigFile>(stale_profile)
        .expect_err("unknown profile key must be rejected")
        .to_string();
    assert!(
        error.contains("reasoning_effort") || error.contains("unknown field"),
        "{error}"
    );
    // A typo'd key inside `[session]`.
    assert!(toml::from_str::<ConfigFile>("[session]\ncontex_window = 1000").is_err());
    // A typo'd top-level section.
    assert!(toml::from_str::<ConfigFile>("[sesion]\nfoo = 1").is_err());
    // The corrected config still parses.
    assert!(toml::from_str::<ConfigFile>("[session]\ncontext_window = 1000000").is_ok());
}

#[test]
fn provider_profile_deserializes_capability_knobs() {
    let toml_str = r#"
[accounts.work]
backend = "openai-chat-completions"

[profiles.work]
account = "work"
model = "gpt-5.5"
context_window = 1000000
vision = false
max_output_tokens = 64000
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let profile = config
        .profiles
        .get("work")
        .expect("profile should be present");
    assert_eq!(profile.context_window, Some(1_000_000));
    assert_eq!(profile.vision, Some(false));
    assert_eq!(profile.max_output_tokens, Some(64_000));
}

#[test]
fn provider_profile_capability_knobs_default_to_none() {
    let toml_str = r#"
[accounts.work]
backend = "openai-chat-completions"

[profiles.work]
account = "work"
model = "gpt-5.5"
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let profile = config.profiles.get("work").expect("profile present");
    assert_eq!(profile.context_window, None);
    assert_eq!(profile.vision, None);
    assert_eq!(profile.max_output_tokens, None);
}

/// Deserialization only: `required` reaches the per-server config, and an omitted one stays
/// `None` so resolution can seed it from `default_required`. What that resolution then
/// produces is covered by `default_required_seeds_required_and_per_server_wins`.
#[test]
fn mcp_required_deserialization() {
    let config: ConfigFile = toml::from_str(
        r#"
[mcp]
default_required = true

[[mcp.servers]]
name = "ida"
transport = "stdio"
command = "ida-mcp"
required = false

[[mcp.servers]]
name = "bridge"
transport = "http"
url = "http://127.0.0.1:9100/mcp"
"#,
    )
    .expect("parse");
    let mcp = config.mcp.expect("mcp table");
    assert_eq!(mcp.default_required, Some(true));
    let servers = mcp.servers.expect("servers");
    assert_eq!(servers[0].required, Some(false), "explicit opt-out");
    assert_eq!(
        servers[1].required, None,
        "inherits default_required at resolve time"
    );
}

#[test]
fn memory_and_skills_config_deserialization() {
    let config: ConfigFile = toml::from_str(
        r#"
[memory]
enabled = false
inline_max_bytes = 4096

[skills]
enabled = true
"#,
    )
    .expect("failed to parse toml");
    let memory = config.memory.as_ref().expect("memory table present");
    assert_eq!(memory.enabled, Some(false));
    assert_eq!(memory.inline_max_bytes, Some(4096));
    assert_eq!(MemoryConfig::inline_max_bytes(config.memory.as_ref()), 4096);
    assert_eq!(
        MemoryConfig::inline_max_bytes(None),
        MEMORY_INLINE_MAX_BYTES_DEFAULT
    );
    assert_eq!(
        config.skills.expect("skills table present").enabled,
        Some(true)
    );
}

#[test]
fn schedule_config_deserialization() {
    let config: ConfigFile = toml::from_str(
        r#"
[schedule]
enabled = true
poll_interval = "5s"
missed_grace = "2h"
gate_timeout = "45s"
max_schedules = 10
"#,
    )
    .expect("failed to parse toml");
    let schedule = ResolvedScheduleConfig::resolve(
        config.schedule,
        crate::permission::EnabledPermissions::DEFAULT,
    );
    assert!(schedule.enabled);
    assert_eq!(schedule.poll_interval, std::time::Duration::from_secs(5));
    assert_eq!(schedule.missed_grace, std::time::Duration::from_secs(7200));
    assert_eq!(schedule.gate_timeout, std::time::Duration::from_secs(45));
    assert_eq!(schedule.max_schedules, 10);
}

#[test]
fn schedule_config_defaults_are_filled_when_absent() {
    let config: ConfigFile = toml::from_str("").expect("empty config parses");
    assert!(config.schedule.is_none());
    let schedule = ResolvedScheduleConfig::resolve(
        config.schedule,
        crate::permission::EnabledPermissions::DEFAULT,
    );
    assert!(schedule.enabled, "scheduling is on unless turned off");
    assert!(!schedule.poll_interval.is_zero());
    assert!(!schedule.gate_timeout.is_zero());
    assert!(schedule.max_schedules > 0);
}

#[test]
fn background_config_deserialization() {
    let config: ConfigFile = toml::from_str(
        "[background]
enabled = true
max_tasks = 3
",
    )
    .expect("config parses");
    let background = ResolvedBackgroundConfig::resolve(config.background);
    assert!(background.enabled);
    assert_eq!(background.max_tasks, 3);
}

#[test]
fn subagents_config_deserialization() {
    let config: ConfigFile = toml::from_str(
        r#"[subagents]
max_depth = 5
disabled_servers = ["mekabridge"]
disabled_tools = ["mcp__notion__create_page", "file_write"]
agent_chosen_profile = true
"#,
    )
    .expect("config parses");
    let subagents = ResolvedSubagentsConfig::resolve(config.subagents);
    assert_eq!(subagents.max_depth, 5);
    assert_eq!(subagents.disabled_servers, vec!["mekabridge".to_string()]);
    assert_eq!(subagents.disabled_tools, vec![
        "mcp__notion__create_page".to_string(),
        "file_write".to_string()
    ]);
    assert!(subagents.agent_chosen_profile);
}

/// Absent `[subagents]` denies nothing. What a sub-agent *receives* is not configured at all:
/// it is granted per `agent_spawn` call and defaults to nothing.
#[test]
fn subagents_defaults_deny_nothing() {
    let config: ConfigFile = toml::from_str("").expect("empty config parses");
    assert!(config.subagents.is_none());
    let subagents = ResolvedSubagentsConfig::resolve(config.subagents);
    assert_eq!(subagents.max_depth, DEFAULT_SUBAGENT_MAX_DEPTH);
    assert!(subagents.disabled_servers.is_empty());
    assert!(subagents.disabled_tools.is_empty());
    assert!(
        !subagents.agent_chosen_profile,
        "a worker runs on its parent's profile unless the operator opens the choice"
    );
}

/// `[subagents]` deliberately has no `memory` key: config withholds capabilities, and the
/// memory store is context a parent can copy into a prompt regardless. Setting one must be an
/// error rather than silently ignored.
#[test]
fn subagents_has_no_memory_key() {
    let error = toml::from_str::<ConfigFile>("[subagents]\nmemory = \"none\"\n")
        .expect_err("an unrecognized key must not be silently ignored");
    assert!(error.to_string().contains("memory"), "{error}");
}

/// Sub-agents can be granted read access but never write: a sub-agent recording what it
/// inferred from one narrow task puts it in front of every future turn.
#[test]
fn memory_grant_parsing_refuses_write() {
    assert_eq!(MemoryAccess::parse_grant("none"), Ok(MemoryAccess::None));
    assert_eq!(MemoryAccess::parse_grant("  READ "), Ok(MemoryAccess::Read));
    let error = MemoryAccess::parse_grant("write").expect_err("write is not grantable");
    assert!(error.contains("not available to sub-agents"), "{error}");
    assert!(error.contains("yourself"), "and says what to do instead");
    assert!(MemoryAccess::parse_grant("readonly").is_err());
}

#[test]
fn instruction_grant_parsing() {
    assert_eq!(
        InstructionAccess::parse_grant("inherit"),
        Ok(InstructionAccess::Inherit)
    );
    assert_eq!(
        InstructionAccess::parse_grant("None"),
        Ok(InstructionAccess::None)
    );
    assert!(InstructionAccess::parse_grant("yes").is_err());
    assert_eq!(InstructionAccess::default(), InstructionAccess::None);
}

/// `min` is "the more restrictive of two", which is what clamps a grant against what the
/// granting agent itself holds.
#[test]
fn memory_access_orders_restrictive_first() {
    assert!(MemoryAccess::None < MemoryAccess::Read);
    assert!(MemoryAccess::Read < MemoryAccess::Write);
    assert_eq!(
        MemoryAccess::Read.min(MemoryAccess::None),
        MemoryAccess::None
    );
    assert_eq!(
        InstructionAccess::Inherit.min(InstructionAccess::None),
        InstructionAccess::None
    );
}

/// The one capability block that is off unless asked for. See [`BackgroundConfig`] for why it
/// departs from `[schedule]` / `[skills]` / `[memory]`.
#[test]
fn background_is_off_by_default() {
    let config: ConfigFile = toml::from_str("").expect("empty config parses");
    assert!(config.background.is_none());
    let background = ResolvedBackgroundConfig::resolve(config.background);
    assert!(
        !background.enabled,
        "background tasks are off unless turned on"
    );
    assert!(background.max_tasks > 0);
}

#[test]
fn background_config_rejects_unknown_keys() {
    assert!(
        toml::from_str::<ConfigFile>(
            "[background]
detach = true
"
        )
        .is_err()
    );
}

#[test]
fn schedule_config_rejects_unknown_keys() {
    assert!(
        toml::from_str::<ConfigFile>(
            "[schedule]
on_exit = \"make build\"
"
        )
        .is_err()
    );
}

/// Absent tables must stay absent rather than deserializing to something opinionated; the
/// default-on decision lives in `ResolvedConfig::resolve`'s `unwrap_or(true)`, not in the
/// parsed shape.
#[test]
fn memory_and_skills_absent_by_default() {
    let config: ConfigFile = toml::from_str("").expect("empty config parses");
    assert!(config.memory.is_none());
    assert!(config.skills.is_none());
    assert!(MemoryConfig::default().enabled.is_none());
    assert!(SkillsConfig::default().enabled.is_none());
}

/// Both tables are `deny_unknown_fields`, so a typo is a startup error rather than a setting
/// that silently does nothing.
#[test]
fn memory_and_skills_reject_unknown_keys() {
    assert!(
        toml::from_str::<ConfigFile>(
            "[memory]
enabeld = false
"
        )
        .is_err()
    );
    assert!(
        toml::from_str::<ConfigFile>(
            "[skills]
path = \"/tmp\"
"
        )
        .is_err()
    );
}

#[test]
fn session_config_deserialization() {
    let toml_str = r#"
[session]
context_ceiling_percent = 85
retention = "90d"
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let session = config.session.expect("session should be present");
    assert_eq!(session.context_ceiling_percent, Some(85));
    assert_eq!(
        session.retention,
        Some(std::time::Duration::from_secs(90 * 86_400))
    );
}

/// Load warns about every key a profile states that its backend never sends, and not about a
/// blank string, which states nothing.
#[test]
fn load_warns_about_each_stated_key_the_backend_never_sends() {
    let file: ConfigFile = toml::from_str(
        "[accounts.chat]\nbackend = \"openai-chat-completions\"\n\n[profiles.inert]\naccount = \
             \"chat\"\nmodel = \"m\"\nreasoning_summary = true\ncyber_access_program = \
             \"daybreak_blue\"\n\n[profiles.blank]\naccount = \"chat\"\nmodel = \
             \"m\"\ncyber_access_program = \" \"\n",
    )
    .expect("a config");
    let captured = crate::streams::capture::capture_logs(tracing::Level::WARN);
    warn_about_inert_profile_keys(&file.accounts, &file.profiles);
    let logged = captured.logged();
    for key in ["reasoning_summary", "cyber_access_program"] {
        assert!(
            logged.contains(&format!("profile 'inert' sets `{key}`")),
            "{logged}"
        );
    }
    assert!(!logged.contains("profile 'blank'"), "{logged}");
}

/// Unset, the key takes the endpoint's answer: native where the endpoint is fixed or official,
/// append behind a `base_url` and on the two backends with no mechanism of their own. Every
/// backend reads the key, and no default is a value its backend refuses.
#[test]
fn deferred_tools_defaults_to_native_on_an_official_endpoint_only() {
    use Backend::*;
    for (backend, has_base_url, expected) in [
        (ClaudeSubscription, false, DeferredTools::Native),
        (ClaudeSubscription, true, DeferredTools::Native),
        (ChatGptSubscription, false, DeferredTools::Native),
        (ChatGptSubscription, true, DeferredTools::Native),
        (AnthropicMessages, false, DeferredTools::Native),
        (AnthropicMessages, true, DeferredTools::Append),
        (OpenAiResponses, false, DeferredTools::Native),
        (OpenAiResponses, true, DeferredTools::Append),
        (OpenAiChatCompletions, false, DeferredTools::Append),
        (OpenAiChatCompletions, true, DeferredTools::Append),
        (GeminiInteractions, false, DeferredTools::Native),
        (GeminiInteractions, true, DeferredTools::Append),
        (GoogleAiSubscription, false, DeferredTools::Append),
        (GoogleAiSubscription, true, DeferredTools::Append),
    ] {
        assert_eq!(
            DeferredTools::default_for(backend, has_base_url),
            expected,
            "{backend} base_url={has_base_url}"
        );
        assert_eq!(expected.refusal_on(backend), None, "{backend}");
    }
    for backend in Backend::ALL {
        assert!(backend.reads_profile_key("deferred_tools"), "{backend}");
    }
}

/// `native` is the endpoint's own mechanism, so it is refused by name on the two backends whose
/// protocol has none; `append` and `indirect` are taken everywhere. The three names read back as
/// the values they name.
#[test]
fn native_deferred_tools_is_refused_where_the_protocol_has_no_mechanism() {
    use Backend::*;
    for backend in Backend::ALL {
        for setting in [DeferredTools::Append, DeferredTools::Indirect] {
            assert_eq!(setting.refusal_on(backend), None, "{setting} on {backend}");
        }
        let refusal = DeferredTools::Native.refusal_on(backend);
        if matches!(backend, OpenAiChatCompletions | GoogleAiSubscription) {
            let refusal = refusal.expect("no mechanism to ask for");
            for said in ["`deferred_tools`", "'native'", backend.name()] {
                assert!(refusal.contains(said), "{said}: {refusal}");
            }
        } else {
            assert_eq!(refusal, None, "{backend}");
        }
    }
    for setting in DeferredTools::ALL {
        assert_eq!(setting.name().parse::<DeferredTools>(), Ok(setting));
    }
    assert_eq!(DeferredTools::Indirect.name(), "indirect");
    assert!(DeferredTools::ALL.is_sorted_by_key(|setting| setting.name()));
}

/// The renderer has one spelling per value, as the flag and the file take it; anything else is
/// refused naming the words it takes.
#[test]
fn the_renderer_has_one_spelling_and_refuses_the_rest() {
    crate::text::assert_one_spelling(
        &Renderer::ALL,
        &["screen", "append"],
        "retained",
        "screen, append",
    );
}

/// `[display].renderer` is the standing preference and `--renderer` the per-run one; the flag
/// wins, and a run with neither opens on the screen.
#[test]
fn the_renderer_follows_the_file_and_the_flag() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("config.toml"),
        "[display]\nrenderer = \"append\"\n",
    )
    .expect("write config.toml");
    let directories = Directories::new(Some(dir.path().to_path_buf()), None);
    let resolve = |renderer| {
        ResolvedConfig::resolve(
            CliOverrides {
                renderer,
                ..CliOverrides::default()
            },
            &Environment::default(),
            &directories,
        )
        .renderer
    };
    assert_eq!(resolve(None), Renderer::Append, "the file's standing word");
    assert_eq!(
        resolve(Some(Renderer::Screen)),
        Renderer::Screen,
        "the flag overrides it"
    );
    let unknown = toml::from_str::<ConfigFile>("[display]\nrenderer = \"retained\"\n")
        .expect_err("a word that is not a renderer must not parse")
        .to_string();
    assert!(
        unknown.contains("'retained' is not a renderer"),
        "{unknown}"
    );

    let empty = tempfile::tempdir().expect("tempdir");
    let directories = Directories::new(Some(empty.path().to_path_buf()), None);
    assert_eq!(
        ResolvedConfig::resolve(
            CliOverrides::default(),
            &Environment::default(),
            &directories
        )
        .renderer,
        Renderer::Screen,
        "the screen is the default"
    );
}

#[test]
fn the_status_row_is_a_list_of_facts_in_order() {
    let parsed = toml::from_str::<ConfigFile>("[display]\nstatus_row = [\"profile\", \"path\"]\n")
        .expect("a list of facts parses");
    assert_eq!(
        parsed.display.and_then(|display| display.status_row),
        Some(vec![StatusFact::Profile, StatusFact::Path])
    );
    let unknown = toml::from_str::<ConfigFile>("[display]\nstatus_row = [\"badge\"]\n")
        .expect_err("a word that is not a fact must not parse");
    assert!(
        unknown
            .to_string()
            .contains("'badge' is not a status row fact"),
        "{unknown}"
    );
    assert_eq!(
        StatusFact::DEFAULT_ROW,
        [
            StatusFact::Profile,
            StatusFact::Path,
            StatusFact::Project,
            StatusFact::Context,
            StatusFact::Tasks,
            StatusFact::Subagents
        ],
        "the default is every fact but the model, in the order each side shows them"
    );
    assert_eq!(
        "model".parse::<StatusFact>(),
        Ok(StatusFact::Model),
        "the model is a fact of its own"
    );
}

/// The depth cap is read beside the other sub-agent floors and the send class beside the other
/// screen settings.
#[test]
fn the_depth_cap_and_the_send_class_are_read_in_their_sections() {
    let config: ConfigFile =
        toml::from_str("[subagents]\nmax_depth = 2\n\n[display]\nsend_class = \"followup\"\n")
            .expect("the keys parse in their sections");
    assert_eq!(
        ResolvedSubagentsConfig::resolve(config.subagents).max_depth,
        2
    );
    assert_eq!(
        config.display.and_then(|display| display.send_class),
        Some(SendClass::Followup)
    );
}

/// `[display].prompt_padding` reads its three words; a boolean is refused, naming the key,
/// rather than read as one of them.
#[test]
fn prompt_padding_reads_its_words_and_refuses_a_boolean() {
    for padding in PromptPadding::ALL {
        let config: ConfigFile =
            toml::from_str(&format!("[display]\nprompt_padding = \"{padding}\"\n"))
                .expect("each word parses");
        assert_eq!(
            config.display.and_then(|display| display.prompt_padding),
            Some(padding)
        );
    }
    for value in ["true", "false", "\"wide\""] {
        let error = toml::from_str::<ConfigFile>(&format!("[display]\nprompt_padding = {value}\n"))
            .expect_err("only the three words parse");
        assert!(error.to_string().contains("prompt_padding"), "{error}");
    }
}

/// The breakpoint key is read by the backend whose provider places the breakpoint at request
/// time (`anthropic-messages`); `claude-subscription`'s is pinned by its captured wire. The two
/// CLI write doors and the load-time check all ask.
#[test]
fn the_cache_control_key_is_read_wherever_the_breakpoint_may_move() {
    for backend in Backend::ALL {
        assert_eq!(
            backend.reads_profile_key("cache_control"),
            matches!(backend, Backend::AnthropicMessages),
            "{backend}"
        );
    }
}

/// `gemini-interactions` reads the keys its wire has a field for and none of another backend's: on
/// a profile the summary switch, how deferred tools load and `parameters` beside the keys every
/// backend reads, on an account the tool-name cap alone. Its name parses, and sorts where the list
/// a user is shown puts it.
#[test]
fn the_interactions_backend_reads_its_own_keys_alone() {
    let backend = Backend::GeminiInteractions;
    for key in [
        "effort",
        "max_output_tokens",
        "max_request_bytes",
        "reasoning_summary",
        "deferred_tools",
        "parameters",
    ] {
        assert!(backend.reads_profile_key(key), "{key}");
    }
    for key in [
        "thinking",
        "thinking_budget",
        "thinking_display",
        "cache_control",
        "encrypted_reasoning",
        "cyber_access_program",
    ] {
        assert!(!backend.reads_profile_key(key), "{key}");
    }
    assert!(backend.reads_account_key("max_tool_name_bytes"));
    for key in [
        "client_id",
        "oauth_token_url",
        "interleaved_thinking",
        "prompt_cache_key",
        "stream_usage",
    ] {
        assert!(!backend.reads_account_key(key), "{key}");
    }
    assert!(!backend.takes_thinking());
    assert_eq!(backend.max_tool_name_bytes(), 128);
    assert_eq!(backend.default_max_request_bytes(), None);
    assert_eq!("gemini-interactions".parse::<Backend>(), Ok(backend));
    assert!(Backend::ALL.is_sorted_by_key(|backend| backend.name()));
    assert!(Backend::ALL.is_sorted());
}

/// `google-ai-subscription` reads what a subscription reads and nothing its wire has no field for:
/// no effort, since a model id carries its tier, no `parameters`, since its request copies a
/// client's, and on an account the two OAuth overrides alone. Its name parses, and sorts fifth.
#[test]
fn the_google_ai_subscription_backend_reads_a_subscription_s_keys_alone() {
    let backend = Backend::GoogleAiSubscription;
    for key in [
        "max_output_tokens",
        "max_request_bytes",
        "context_window",
        "deferred_tools",
    ] {
        assert!(backend.reads_profile_key(key), "{key}");
    }
    for key in [
        "effort",
        "parameters",
        "reasoning_summary",
        "encrypted_reasoning",
        "thinking",
        "thinking_budget",
        "thinking_display",
        "cache_control",
        "cyber_access_program",
    ] {
        assert!(!backend.reads_profile_key(key), "{key}");
    }
    for key in ["client_id", "oauth_token_url"] {
        assert!(backend.reads_account_key(key), "{key}");
    }
    for key in [
        "max_tool_name_bytes",
        "interleaved_thinking",
        "prompt_cache_key",
        "stream_usage",
    ] {
        assert!(!backend.reads_account_key(key), "{key}");
    }
    assert!(!backend.takes_thinking());
    assert!(backend.reserved_request_fields().is_empty());
    assert_eq!(backend.max_tool_name_bytes(), 64);
    assert_eq!(backend.default_max_request_bytes(), None);
    assert_eq!("google-ai-subscription".parse::<Backend>(), Ok(backend));
    assert_eq!(Backend::ALL.get(4), Some(&backend));
    assert!(Backend::ALL.is_sorted_by_key(|backend| backend.name()));
    assert!(Backend::ALL.is_sorted());
}

/// The account key is read by the backend whose provider sends the interleaved-thinking beta
/// when the flag says the endpoint takes it: the API-key Messages provider.
/// `claude-subscription` pins its own answer to the captured wire.
#[test]
fn the_interleaved_thinking_key_is_read_by_the_messages_providers() {
    for backend in Backend::ALL {
        assert_eq!(
            backend.reads_account_key("interleaved_thinking"),
            matches!(backend, Backend::AnthropicMessages),
            "{backend}"
        );
    }
}

/// As for `interleaved_thinking`: the drop-past-reasoning key is read by the API-key Messages
/// provider, which resolves it against the model name at the builder. The subscription backend
/// derives its answer on its fixed endpoint and reads no key.
#[test]
fn the_binding_drop_past_reasoning_key_is_read_by_the_api_key_messages_providers() {
    for backend in Backend::ALL {
        assert_eq!(
            backend.reads_account_key("binding_drop_past_reasoning"),
            matches!(backend, Backend::AnthropicMessages),
            "{backend}"
        );
    }
}

/// A config that does not parse must stop Meka, not be swapped for defaults: one mistyped key
/// would otherwise silently run the agent with no profiles, no MCP servers and default
/// permissions, off one warn line among the rest of startup.
#[test]
fn unparseable_config_is_reported_not_ignored() {
    // `load_config_file` carries the parse failure; `validate` is what turns it into an exit.
    let (file, error) = {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("config.toml"), "[session]\nnot_a_key = 1\n")
            .expect("write config");
        load_config_file(&Directories::new(Some(dir.path().to_path_buf()), None))
    };
    assert!(
        file.session.is_none(),
        "a failed parse yields defaults, not partial config"
    );
    let error = error.expect("the parse failure must be reported");
    assert!(error.contains("not_a_key"), "{error}");
}

#[test]
fn session_config_partial() {
    let toml_str = r#"
[session]
context_ceiling_percent = 50
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let session = config.session.expect("session should be present");
    assert_eq!(session.context_ceiling_percent, Some(50));
    assert!(session.retention.is_none());
}

#[test]
fn session_defaults_applied() {
    let file_session = SessionConfig::default();
    // Retention has no default: unset means keep every session forever.
    assert!(file_session.retention.is_none());
}

#[test]
fn mcp_config_deserialization() {
    let toml_str = r#"
[[mcp.servers]]
name = "postgres"
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-postgres"]
permission = "read"

[[mcp.servers]]
name = "web-api"
transport = "http"
url = "http://localhost:8080/mcp"
permission = "workspace"
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let mcp = config.mcp.expect("mcp should be present");
    let servers = mcp.servers.expect("servers should be present");
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0].name, "postgres");
    assert_eq!(servers[0].transport, McpTransport::Stdio);
    assert_eq!(servers[0].command.as_deref(), Some("npx"));
    assert_eq!(
        servers[0].args.as_deref(),
        Some(
            ["-y", "@modelcontextprotocol/server-postgres"]
                .map(String::from)
                .as_slice()
        )
    );
    assert_eq!(servers[0].permission, Some(Permission::Read));
    assert_eq!(servers[1].name, "web-api");
    assert_eq!(servers[1].transport, McpTransport::Http);
    assert_eq!(servers[1].url.as_deref(), Some("http://localhost:8080/mcp"));
    assert_eq!(servers[1].permission, Some(Permission::Workspace));
}

#[test]
fn mcp_config_empty() {
    let config: ConfigFile = toml::from_str("").expect("failed to parse empty toml");
    assert!(config.mcp.is_none());
}

#[test]
fn session_config_overrides_defaults() {
    let toml_str = r#"
[session]
context_ceiling_percent = 50
retention = "30d"
turn_retention = "36h"
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let file_session = config.session.unwrap_or_default();

    assert_eq!(file_session.context_ceiling_percent, Some(50));
    assert_eq!(
        file_session.retention,
        Some(std::time::Duration::from_secs(30 * 86_400))
    );
    // The same grammar as `retention`, so a window shorter than a day is a plain string too.
    assert_eq!(
        file_session.turn_retention,
        Some(std::time::Duration::from_secs(36 * 3_600))
    );
}

#[test]
fn mcp_auth_client_credentials() {
    let toml_str = r#"
[[mcp.servers]]
name = "api"
transport = "http"
url = "https://api.example.com/mcp"

[mcp.servers.auth]
type = "client_credentials"
client_id = "my-client"
scopes = ["read", "write"]
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let servers = config.mcp.unwrap().servers.unwrap();
    assert_eq!(servers.len(), 1);
    let auth = servers[0].auth.as_ref().expect("auth should be present");
    match auth {
        McpAuthConfig::ClientCredentials { client_id, scopes } => {
            assert_eq!(client_id, "my-client");
            assert_eq!(
                scopes.as_deref(),
                Some(["read".to_string(), "write".to_string()].as_slice())
            );
        }
        other => panic!("expected ClientCredentials, got {other:?}"),
    }
}

#[test]
fn mcp_auth_client_credentials_jwt() {
    let toml_str = r#"
[[mcp.servers]]
name = "api"
transport = "http"
url = "https://api.example.com/mcp"

[mcp.servers.auth]
type = "client_credentials_jwt"
client_id = "my-client"
signing_key_path = "/path/to/key.pem"
signing_algorithm = "ES256"
scopes = ["admin"]
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let servers = config.mcp.unwrap().servers.unwrap();
    let auth = servers[0].auth.as_ref().expect("auth should be present");
    match auth {
        McpAuthConfig::ClientCredentialsJwt {
            client_id,
            signing_key_path,
            signing_algorithm,
            scopes,
        } => {
            assert_eq!(client_id, "my-client");
            assert_eq!(signing_key_path, "/path/to/key.pem");
            assert_eq!(signing_algorithm.as_deref(), Some("ES256"));
            assert_eq!(scopes.as_deref(), Some(["admin".to_string()].as_slice()));
        }
        other => panic!("expected ClientCredentialsJwt, got {other:?}"),
    }
}

#[test]
fn mcp_auth_oauth() {
    let toml_str = r#"
[[mcp.servers]]
name = "github"
transport = "http"
url = "https://mcp.example.com"

[mcp.servers.auth]
type = "oauth"
client_id = "my-app"
scopes = ["repo", "user"]
redirect_port = 9000
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let servers = config.mcp.unwrap().servers.unwrap();
    let auth = servers[0].auth.as_ref().expect("auth should be present");
    match auth {
        McpAuthConfig::OAuth {
            client_id,
            scopes,
            redirect_port,
        } => {
            assert_eq!(client_id.as_deref(), Some("my-app"));
            assert_eq!(
                scopes.as_deref(),
                Some(["repo".to_string(), "user".to_string()].as_slice())
            );
            assert_eq!(*redirect_port, Some(9000));
        }
        other => panic!("expected OAuth, got {other:?}"),
    }
}

#[test]
fn mcp_auth_oauth_minimal() {
    let toml_str = r#"
[[mcp.servers]]
name = "api"
transport = "http"
url = "https://api.example.com/mcp"

[mcp.servers.auth]
type = "oauth"
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let servers = config.mcp.unwrap().servers.unwrap();
    let auth = servers[0].auth.as_ref().expect("auth should be present");
    match auth {
        McpAuthConfig::OAuth {
            client_id,
            scopes,
            redirect_port,
        } => {
            assert!(client_id.is_none());
            assert!(scopes.is_none());
            assert!(redirect_port.is_none());
        }
        other => panic!("expected OAuth, got {other:?}"),
    }
}

#[test]
fn mcp_no_auth() {
    let toml_str = r#"
[[mcp.servers]]
name = "simple"
transport = "http"
url = "https://api.example.com/mcp"
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let servers = config.mcp.unwrap().servers.unwrap();
    assert!(servers[0].auth.is_none());
}

#[test]
fn tools_config_deserialization() {
    let toml_str = r#"
[tools]
allowed_tools = ["file_read", "file_find"]
disabled_tools = ["web_fetch"]

[tools.tool_permissions]
shell_execute = "workspace"
file_read = "unrestricted"
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("failed to parse toml");
    let tools = config.tools.expect("tools should be present");
    assert_eq!(
        tools.allowed_tools.as_deref(),
        Some(["file_read".to_string(), "file_find".to_string()].as_slice())
    );
    assert_eq!(
        tools.disabled_tools.as_deref(),
        Some(["web_fetch".to_string()].as_slice())
    );
    let permissions = tools.tool_permissions.expect("tool_permissions set");
    assert_eq!(
        permissions.get("shell_execute").copied(),
        Some(Permission::Workspace)
    );
    assert_eq!(
        permissions.get("file_read").copied(),
        Some(Permission::Unrestricted)
    );
}

#[test]
fn tools_config_missing_is_none() {
    let config: ConfigFile = toml::from_str("").expect("failed to parse empty toml");
    assert!(config.tools.is_none());
}

/// A level Meka does not have is refused where the file is parsed, naming the value and the
/// levels it has, rather than dropped with a warning that leaves the tool at its built-in
/// level.
#[test]
fn a_tool_permission_level_meka_does_not_have_is_refused_at_parse() {
    let error =
        toml::from_str::<ConfigFile>("[tools.tool_permissions]\nfile_write = \"superuser\"\n")
            .expect_err("superuser is not a level")
            .to_string();
    assert!(
        error.contains("superuser") && error.contains("unrestricted"),
        "{error}"
    );
}

/// The conventional path is the tier with no configuration at all, so a regression here is
/// invisible: instructions simply stop applying and nothing says so.
#[test]
fn instructions_resolve_from_the_conventional_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("instructions.md"), "  from the file  \n")
        .expect("write instructions.md");

    let resolved = resolve_instructions(
        &StandingInstructions::select(None, &Environment::default()),
        &Directories::new(Some(dir.path().to_path_buf()), None),
    );

    let found = resolved.expect("ok").expect("some");
    assert_eq!(found.text, "from the file", "trimmed");
    assert!(matches!(
        found.source,
        crate::instructions::InstructionsSource::Files(_)
    ));
}

/// Splitting a grown `instructions.md` into a directory should be a rename, so the directory
/// has to win rather than the two silently concatenating or the file shadowing it.
#[test]
fn instructions_directory_wins_over_the_single_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("instructions.md"), "single file").expect("write file");
    std::fs::create_dir(dir.path().join("instructions")).expect("mkdir");
    std::fs::write(dir.path().join("instructions/10-a.md"), "split one").expect("write a");
    std::fs::write(dir.path().join("instructions/20-b.md"), "split two").expect("write b");

    let resolved = resolve_instructions(
        &StandingInstructions::select(None, &Environment::default()),
        &Directories::new(Some(dir.path().to_path_buf()), None),
    );

    assert_eq!(
        resolved.expect("ok").expect("some").text,
        "split one\n\nsplit two"
    );
}

/// The `mekabox` case: the config directory is mounted read-only, so the container's own
/// instructions can only arrive as a string. If the env tier ever stopped beating the
/// conventional file, that wrapper would silently run with the host's instructions instead.
#[test]
fn inline_env_beats_the_conventional_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("instructions.md"), "FROM THE FILE").expect("write");

    let environment = Environment {
        instructions: Some("FROM THE ENV".to_string()),
        ..Environment::default()
    };
    let resolved = resolve_instructions(
        &StandingInstructions::select(None, &environment),
        &Directories::new(Some(dir.path().to_path_buf()), None),
    );

    let found = resolved.expect("ok").expect("some");
    assert_eq!(found.text, "FROM THE ENV");
    assert_eq!(found.source, crate::instructions::InstructionsSource::Env);
}

#[test]
fn instructions_file_env_reads_the_named_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("elsewhere.md");
    std::fs::write(&path, "from the named path").expect("write");

    let environment = Environment {
        instructions_file: Some(path),
        ..Environment::default()
    };
    let resolved = resolve_instructions(
        &StandingInstructions::select(None, &environment),
        &Directories::new(None, None),
    );

    assert_eq!(
        resolved.expect("ok").expect("some").text,
        "from the named path"
    );
}

/// The tiers in order, each beating the next: the flag, the inline variable, the file variable,
/// the conventional path; and both variables at once resolve to a refusal rather than to
/// either.
#[test]
fn the_instructions_tiers_are_taken_in_order() {
    let file = Environment {
        instructions_file: Some(PathBuf::from("/somewhere.md")),
        ..Environment::default()
    };
    let both = Environment {
        instructions: Some("inline".to_string()),
        ..file.clone()
    };
    let inline = Environment {
        instructions: Some("inline".to_string()),
        ..Environment::default()
    };
    assert_eq!(
        StandingInstructions::select(None, &Environment::default()),
        StandingInstructions::Conventional
    );
    assert_eq!(
        StandingInstructions::select(None, &file),
        StandingInstructions::File(PathBuf::from("/somewhere.md"))
    );
    assert_eq!(
        StandingInstructions::select(None, &both),
        StandingInstructions::Conflict
    );
    assert_eq!(
        StandingInstructions::select(None, &inline),
        StandingInstructions::Inline("inline".to_string())
    );
    assert_eq!(
        StandingInstructions::select(Some("flag"), &inline),
        StandingInstructions::Flag("flag".to_string())
    );
}

/// The variable takes a duration string; a bare number and a zero both fall to the default
/// rather than to a timeout nobody asked for.
#[test]
fn the_tool_timeout_variable_takes_a_duration_and_nothing_else() {
    assert_eq!(
        parse_mcp_tool_timeout("90s"),
        Some(std::time::Duration::from_secs(90))
    );
    assert_eq!(
        parse_mcp_tool_timeout(" 2m "),
        Some(std::time::Duration::from_secs(120))
    );
    assert_eq!(parse_mcp_tool_timeout(""), None);
    assert_eq!(parse_mcp_tool_timeout("600000"), None);
    assert_eq!(parse_mcp_tool_timeout("0s"), None);
    assert_eq!(parse_mcp_tool_timeout("soon"), None);
}

/// The provenance a `[serve]` token reports is whether the environment supplied it: a
/// `${VAR:-default}` that fell to its default is a value written in the file, which is what the
/// inline-token warning exists to name.
#[test]
fn a_serve_value_is_env_sourced_only_when_the_environment_supplied_it() {
    let (expanded, from_environment) =
        substitute_env("token", "${CARGO_MANIFEST_DIR}").expect("cargo sets it for every test");
    assert!(!expanded.is_empty() && from_environment);
    let (expanded, from_environment) = substitute_env(
        "token",
        "${MEKA_TEST_UNSET_SERVE_TOKEN:-written-in-the-file}",
    )
    .expect("a default covers the miss");
    assert_eq!(expanded, "written-in-the-file");
    assert!(
        !from_environment,
        "the default is the file's, not the environment's"
    );
    assert!(substitute_env("token", "${MEKA_TEST_UNSET_SERVE_TOKEN}").is_err());
}

/// A reference the grammar has no reading of is refused, never written into a token: an
/// unclosed `${`, an empty name, and a default that opens another reference all read as a
/// literal to a grammar that stops at the first `}`, and a bearer token that is a literal
/// placeholder is a guessable credential. The refusal names the key and none of the value, which
/// around an unclosed `${` is the rest of the token itself.
#[test]
fn a_malformed_reference_in_a_serve_value_is_refused() {
    for value in ["tok-${SECRETTAIL", "${}", "${MEKA_TOKEN:-${MEKA_FALLBACK}}"] {
        let error = substitute_env("token", value).expect_err(value);
        assert!(
            error.starts_with("`token` holds a reference that is not"),
            "{value}: {error}"
        );
        assert!(
            !error.contains("SECRETTAIL") && !error.contains("MEKA_"),
            "{value}: {error}"
        );
    }
}

/// A reference to a variable the environment does not supply is refused by the key that holds it
/// and the variable's name, with none of the value around the reference.
#[test]
fn an_unset_variable_in_a_serve_value_is_refused_by_its_key_and_its_name() {
    let error = substitute_env(
        "url",
        "https://hooks.example/SECRETPART/${MEKA_TEST_UNSET_SERVE_TOKEN}",
    )
    .expect_err("the environment does not supply it");
    assert!(
        error.contains("`url`") && error.contains("`MEKA_TEST_UNSET_SERVE_TOKEN`"),
        "{error}"
    );
    assert!(
        !error.contains("SECRETPART") && !error.contains("hooks.example"),
        "{error}"
    );
}

/// No reading of "both set" means both, so resolving one silently would hide the mistake until
/// the agent behaved unexpectedly.
#[test]
fn both_instruction_env_vars_is_an_error() {
    let environment = Environment {
        instructions: Some("inline".to_string()),
        instructions_file: Some(PathBuf::from("/nonexistent.md")),
        ..Environment::default()
    };
    let resolved = resolve_instructions(
        &StandingInstructions::select(None, &environment),
        &Directories::new(None, None),
    );

    let error = resolved.expect_err("must refuse").to_string();
    assert!(error.contains("MEKA_INSTRUCTIONS"), "{error}");
    assert!(error.contains("MEKA_INSTRUCTIONS_FILE"), "{error}");
}

#[test]
fn flag_beats_every_env_tier_and_trims() {
    let environment = Environment {
        instructions: Some("from the env".to_string()),
        ..Environment::default()
    };
    let directories = Directories::new(None, None);
    let resolved = resolve_instructions(
        &StandingInstructions::select(Some("  from the flag  "), &environment),
        &directories,
    );
    let blank = resolve_instructions(
        &StandingInstructions::select(Some("   \n\t "), &environment),
        &directories,
    );

    assert_eq!(resolved.expect("ok").expect("some").text, "from the flag");
    assert!(
        blank.expect("ok").is_none(),
        "an all-whitespace flag is no instructions, not empty ones"
    );
}

/// `MEKA_INSTRUCTIONS` beats the conventional file when `--instructions` is not given.
#[test]
fn env_var_overrides_config_file_instructions() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("instructions.md"), "FROM THE FILE")
        .expect("write instructions.md");

    let environment = Environment {
        instructions: Some("FROM ENV VAR".to_string()),
        ..Environment::default()
    };
    let resolved = resolve_instructions(
        &StandingInstructions::select(None, &environment),
        &Directories::new(Some(dir.path().to_path_buf()), None),
    )
    .expect("instructions resolve");

    assert_eq!(
        resolved.as_ref().map(|found| found.text.as_str()),
        Some("FROM ENV VAR"),
        "MEKA_INSTRUCTIONS should override the conventional instructions file",
    );
}

/// One spelling per backend, as the flag and the file take it; anything else is refused
/// naming the variable and the backends, rather than dropped for the backend picked without
/// it. Blank is unset.
#[test]
fn the_sandbox_backend_variable_takes_one_spelling_and_refuses_the_rest() {
    assert_eq!(
        parse_sandbox_backend_override("landlock"),
        Ok(Some(SandboxBackend::Landlock))
    );
    assert_eq!(
        parse_sandbox_backend_override("  landlock  "),
        Ok(Some(SandboxBackend::Landlock)),
        "value is trimmed"
    );
    assert_eq!(parse_sandbox_backend_override(""), Ok(None));
    assert_eq!(parse_sandbox_backend_override("   "), Ok(None));
    for refused in ["Bubblewrap", "bubblewrap_landlock", "nonsense"] {
        let refusal = parse_sandbox_backend_override(refused).expect_err("refused");
        assert!(
            refusal.contains("MEKA_SANDBOX_BACKEND")
                && refusal.contains(refused)
                && refusal.contains(&SandboxBackend::supported()),
            "{refused}: {refusal}"
        );
    }
}

#[test]
fn sandbox_backend_from_str() {
    assert_eq!(
        "landlock".parse::<SandboxBackend>(),
        Ok(SandboxBackend::Landlock)
    );
    assert_eq!(
        "bubblewrap".parse::<SandboxBackend>(),
        Ok(SandboxBackend::Bubblewrap)
    );
    assert_eq!(
        "bubblewrap-landlock".parse::<SandboxBackend>(),
        Ok(SandboxBackend::BubblewrapLandlock)
    );
    assert!(
        "jailbroker".parse::<SandboxBackend>().is_err(),
        "the platform's backend is not a name a user may set"
    );
    assert!(
        "Bubblewrap".parse::<SandboxBackend>().is_err(),
        "one spelling per backend"
    );
    assert_eq!(
        "restricted-token".parse::<SandboxBackend>(),
        Ok(SandboxBackend::RestrictedToken)
    );
    assert_eq!(
        "appcontainer".parse::<SandboxBackend>(),
        Ok(SandboxBackend::AppContainer)
    );
    assert_eq!(
        SandboxBackend::supported(),
        "appcontainer, bubblewrap, bubblewrap-landlock, landlock, restricted-token",
        "the refusal lists every spelling, sorted"
    );
    // Unlike the env path, the CLI parse surfaces an error for a bad value.
    assert!("bogus".parse::<SandboxBackend>().is_err());
}

/// `write_file_atomic` makes each *write* atomic, which does nothing for a lost update: two
/// editors that each read, mutate and write back will silently discard whichever finished
/// first. The lock is what makes the read and the write one critical section.
#[tokio::test]
async fn the_config_lock_serializes_a_read_modify_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let directories = Directories::new(Some(dir.path().to_path_buf()), None);

    let path = dir.path().join("config.toml");
    std::fs::write(&path, "counter = 0\n").expect("seed");

    // Each thread does the full read-modify-write under the lock. Without it the two reads
    // race and one increment is lost; with it the file ends at 2.
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let path = path.clone();
            let directories = directories.clone();
            std::thread::spawn(move || {
                let _lock = lock_config_file(&directories).expect("lock");
                let contents = std::fs::read_to_string(&path).expect("read");
                let current: u32 = contents
                    .trim()
                    .strip_prefix("counter = ")
                    .and_then(|value| value.parse().ok())
                    .expect("parse");
                // Widen the window the lock has to cover, so an unlocked version loses
                // reliably rather than occasionally.
                std::thread::sleep(std::time::Duration::from_millis(50));
                write_file_atomic(&path, &format!("counter = {}\n", current + 1)).expect("write");
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("thread");
    }

    let final_contents = std::fs::read_to_string(&path).expect("read");
    assert_eq!(
        final_contents.trim(),
        "counter = 2",
        "both increments must survive; one lost means the reads interleaved"
    );
}

/// `flock` is per open file description, so a second `open` in the same process conflicts with
/// the first exactly as another process would. Nesting is not hypothetical: `meka mcp add` on
/// an HTTPS URL holds the lock through `run_add` and then calls `persist_auth_block_for`,
/// which wants it too.
#[tokio::test]
async fn the_config_lock_can_be_taken_again_by_the_thread_already_holding_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let directories = Directories::new(Some(dir.path().to_path_buf()), None);

    let outer = lock_config_file(&directories).expect("outer");
    let inner = lock_config_file(&directories).expect("a nested acquisition must not block");
    drop(inner);
    // Still held by the outer guard, so a third nested take is also fine.
    let another = lock_config_file(&directories).expect("still reentrant");
    drop(another);
    drop(outer);

    // Once the outermost is dropped the file is free again, so a fresh acquisition takes the
    // real lock rather than believing it is still nested.
    let reacquired = lock_config_file(&directories).expect("reacquire after full release");
    assert!(matches!(reacquired, ConfigFileLock::Held { .. }));
    drop(reacquired);
}

/// Taking the lock must not add a file to the config directory. People keep that directory in a
/// dotfiles repository, and a lock file there is a working-tree change Meka had no reason to
/// make. Windows is excluded because it writes `.config.toml.lock` there by design; see
/// [`open_config_lock_target`].
#[cfg(unix)]
#[tokio::test]
async fn taking_the_config_lock_adds_nothing_to_the_config_directory() {
    let dir = tempfile::tempdir().expect("tempdir");

    let held =
        lock_config_file(&Directories::new(Some(dir.path().to_path_buf()), None)).expect("lock");
    let entries: Vec<String> = std::fs::read_dir(dir.path())
        .expect("read config dir")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    drop(held);

    // The directory is the lock, so a command that takes it and then bails writes nothing at
    // all, not even an empty `config.toml`.
    assert!(entries.is_empty(), "locking created {entries:?}");
}

/// A write must not end the critical section it happens inside.
///
/// Callers hold the lock past their write: `purge_server` revokes a credential over the network
/// after writing `config.toml`. Keying the lock to the file's inode would let the next arrival
/// in the instant the publishing `rename` lands, while the holder is still working.
#[tokio::test]
async fn writing_the_config_does_not_release_the_lock_held_across_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let directories = Directories::new(Some(dir.path().to_path_buf()), None);

    let path = dir.path().join("config.toml");
    std::fs::write(&path, "counter = 0\n").expect("seed");

    let held = lock_config_file(&directories).expect("lock");
    write_file_atomic(&path, "counter = 1\n").expect("publish over the file being guarded");

    let contender = {
        let directories = directories.clone();
        std::thread::spawn(move || drop(lock_config_file(&directories).expect("contender")))
    };
    std::thread::sleep(std::time::Duration::from_millis(250));
    let contender_got_in = contender.is_finished();

    drop(held);
    contender.join().expect("contender");

    assert!(
        !contender_got_in,
        "the write let a second process in while the first was still holding the lock"
    );
}

fn enabled_set(levels: &[Permission]) -> EnabledPermissions {
    EnabledPermissions::from_levels(levels.iter().copied()).unwrap()
}

#[test]
fn resolve_permission_no_config() {
    let (permission, enabled, _requested) =
        resolve_permission(None, None, None, None).expect("resolves");
    assert_eq!(permission, Permission::Read);
    assert_eq!(enabled, EnabledPermissions::DEFAULT);
}

#[test]
fn resolve_permission_explicit_enabled_all() {
    let list = [
        Permission::None,
        Permission::Read,
        Permission::Workspace,
        Permission::Unrestricted,
    ];
    let (_permission, enabled, _requested) =
        resolve_permission(None, None, None, Some(&list)).expect("resolves");
    assert!(enabled.is_enabled(Permission::Workspace));
    assert_eq!(enabled.iter().count(), 4);
}

/// A level Meka does not have, `ask` or any other, is refused where the file is parsed, with its
/// line, the way an unknown key is, rather than dropped with a warning and replaced by `read`.
#[test]
fn a_permission_level_meka_does_not_have_is_refused_at_parse() {
    let error = toml::from_str::<ConfigFile>("[permissions]\ndefault = \"ask\"\n")
        .expect_err("ask is not a level")
        .to_string();
    assert!(
        error.contains("ask") && error.contains("unrestricted"),
        "names the value and the levels Meka has: {error}"
    );
    let error = toml::from_str::<ConfigFile>("[permissions]\nenabled = [\"read\", \"lol\"]\n")
        .expect_err("lol is not a level")
        .to_string();
    assert!(error.contains("lol"), "{error}");
}

/// An empty list must not resolve to a set *wider* than the one written.
///
/// `EnabledPermissions::DEFAULT` holds four levels including `unrestricted`, so falling back to
/// it would answer `enabled = []`, which asks for nothing, with the full ladder reachable by
/// Shift+Tab. The fallback has to move down the ladder, never up.
#[test]
fn an_empty_enabled_list_falls_back_to_read_alone() {
    let list: [Permission; 0] = [];
    let (permission, enabled, _requested) =
        resolve_permission(None, None, None, Some(&list)).expect("resolves");
    assert_eq!(enabled, enabled_set(&[Permission::Read]));
    assert!(
        !enabled.is_enabled(Permission::Unrestricted),
        "an empty list must not enable a level the user did not write"
    );
    assert_eq!(permission, Permission::Read);
}

/// A `default` outside `enabled` is a file that contradicts itself, refused naming the key in
/// the words every door that sets a level uses, rather than replaced by another level.
#[test]
fn a_default_outside_the_enabled_list_is_refused() {
    let list = [Permission::Read];
    let refusal = resolve_permission(None, None, Some(Permission::Unrestricted), Some(&list))
        .expect_err("refused, not replaced");
    assert!(
        refusal.contains("`[permissions].default`")
            && refusal.contains(&disabled_level_sentence("unrestricted", &["read"])),
        "{refusal}"
    );
}

#[test]
fn resolve_permission_default_falls_to_the_lowest_level_when_read_is_not_enabled() {
    let list = [Permission::Workspace, Permission::Unrestricted];
    let (permission, _enabled, _requested) =
        resolve_permission(None, None, None, Some(&list)).expect("resolves");
    assert_eq!(permission, Permission::Workspace);
}

#[test]
fn resolve_permission_explicit_default_used() {
    let (permission, _enabled, _requested) =
        resolve_permission(None, None, Some(Permission::Unrestricted), None).expect("resolves");
    assert_eq!(permission, Permission::Unrestricted);
}

/// A start level asked for on the command line or in the environment and outside the enabled
/// set is refused, naming where it was asked, as `/permission` and `POST /v1/sessions` refuse
/// one, rather than started at the default.
#[test]
fn a_requested_level_outside_the_enabled_list_is_refused() {
    let list = [Permission::None, Permission::Read];
    for (cli, env, source) in [
        (Some(Permission::Workspace), None, "`--permission`"),
        (None, Some("workspace"), "`MEKA_PERMISSION`"),
    ] {
        let refusal = resolve_permission(cli, env, Some(Permission::Read), Some(&list))
            .expect_err("refused, not replaced");
        assert!(
            refusal.contains(source)
                && refusal.contains(&disabled_level_sentence("workspace", &["none", "read"])),
            "{source}: {refusal}"
        );
    }
}

#[test]
fn resolve_permission_cli_override_enabled_wins() {
    let list = [
        Permission::None,
        Permission::Read,
        Permission::Workspace,
        Permission::Unrestricted,
    ];
    let (permission, _enabled, _requested) =
        resolve_permission(Some(Permission::Workspace), None, None, Some(&list)).expect("resolves");
    assert_eq!(permission, Permission::Workspace);
}

#[test]
fn resolve_permission_env_override_used() {
    let (permission, _enabled, _requested) =
        resolve_permission(None, Some("unrestricted"), None, None).expect("resolves");
    assert_eq!(permission, Permission::Unrestricted);
}

/// A `MEKA_PERMISSION` that names no level is refused naming the variable, the word and the
/// levels, as `--permission` refuses one, rather than dropped for the file's default. Empty and
/// blank are unset, and a level is read trimmed.
#[test]
fn a_meka_permission_that_names_no_level_is_refused() {
    let refusal = resolve_permission(None, Some("raed"), Some(Permission::Unrestricted), None)
        .expect_err("refused, not dropped");
    assert!(
        refusal.contains("`MEKA_PERMISSION`")
            && refusal.contains("'raed'")
            && refusal.contains(&Permission::supported()),
        "{refusal}"
    );
    for unset in ["", "  "] {
        let (permission, _enabled, requested) =
            resolve_permission(None, Some(unset), Some(Permission::Workspace), None)
                .expect("blank is unset");
        assert_eq!(
            (permission, requested),
            (Permission::Workspace, None),
            "{unset:?}"
        );
    }
    let (permission, _enabled, _requested) =
        resolve_permission(None, Some(" unrestricted "), None, None).expect("trimmed");
    assert_eq!(permission, Permission::Unrestricted);
}

/// The flag wins over a variable Meka accepts, and a variable the flag overrides is not read,
/// as `MEKA_SANDBOX_BACKEND` is not under `--sandbox-backend`: one that names no level stops
/// nothing then.
#[test]
fn resolve_permission_cli_beats_env() {
    let (permission, _enabled, _requested) =
        resolve_permission(Some(Permission::None), Some("unrestricted"), None, None)
            .expect("resolves");
    assert_eq!(permission, Permission::None);
    let (permission, _enabled, requested) =
        resolve_permission(Some(Permission::Read), Some("raed"), None, None)
            .expect("a variable the flag overrides is not read");
    assert_eq!(
        (permission, requested),
        (Permission::Read, Some(Permission::Read))
    );
}

#[test]
fn permissions_config_deserialization() {
    let toml_str = r#"
[permissions]
default = "workspace"
enabled = ["read", "workspace"]
"#;
    let config: ConfigFile = toml::from_str(toml_str).expect("parse toml");
    let permissions = config.permissions.expect("permissions present");
    assert_eq!(permissions.default, Some(Permission::Workspace));
    assert_eq!(
        permissions.enabled,
        Some(vec![Permission::Read, Permission::Workspace])
    );
    assert_eq!(permissions.confine_reads, None, "off unless stated");
}

/// The read boundary is two keys in two sections: the switch is policy and sits with the
/// level; the extra paths are a fact about the machine and sit with the sandbox.
#[test]
fn the_read_boundary_is_a_permissions_switch_and_a_shell_path_list() {
    let config: ConfigFile = toml::from_str(
        r#"
[permissions]
confine_reads = true

[shell]
additional_readable_directories = ["/opt/tools", "/snap"]
"#,
    )
    .expect("parse toml");
    assert_eq!(
        config.permissions.expect("permissions").confine_reads,
        Some(true)
    );
    assert_eq!(
        config.shell.expect("shell").additional_readable_directories,
        Some(vec![PathBuf::from("/opt/tools"), PathBuf::from("/snap")])
    );
    let bare: ConfigFile = toml::from_str("").expect("parse toml");
    assert!(bare.permissions.is_none() && bare.shell.is_none());
}

/// The network is a `[permissions]` key with two spellings, since it is a boundary that
/// reaches `web_fetch` as well as the shell, and the web guard a `[web]` switch; the narrower
/// of two settings is `none` under either.
#[test]
fn the_network_is_a_permissions_key_and_the_private_guard_a_web_switch() {
    let config: ConfigFile = toml::from_str(
        r#"
[permissions]
network = "none"

[web]
refuse_private_destinations = true
"#,
    )
    .expect("parse toml");
    assert_eq!(
        config.permissions.expect("permissions").network,
        Some(Network::None)
    );
    assert!(
        toml::from_str::<ConfigFile>("[shell]\nnetwork = \"none\"\n").is_err(),
        "the key has one home"
    );
    assert_eq!(
        config.web.expect("web").refuse_private_destinations,
        Some(true)
    );
    let error = toml::from_str::<ConfigFile>("[permissions]\nnetwork = \"wifi\"\n")
        .expect_err("an unknown setting is refused")
        .to_string();
    assert!(
        error.contains("'wifi' is not a network setting") && error.contains("host, none, remote"),
        "{error}"
    );
    assert_eq!(Network::Host.narrowest(Network::Host), Network::Host);
    assert_eq!(Network::Host.narrowest(Network::None), Network::None);
    assert_eq!(Network::None.narrowest(Network::Host), Network::None);
    assert_eq!(Network::None.narrowest(Network::None), Network::None);
    // `remote` sits between the two: narrower than `host`, wider than `none`, either way
    // round.
    assert_eq!(Network::Host.narrowest(Network::Remote), Network::Remote);
    assert_eq!(Network::Remote.narrowest(Network::Host), Network::Remote);
    assert_eq!(Network::Remote.narrowest(Network::None), Network::None);
    assert_eq!(Network::None.narrowest(Network::Remote), Network::None);
    assert_eq!(Network::Remote.narrowest(Network::Remote), Network::Remote);
}

/// `sandbox_backend = "bubblewrap"` and `"landlock"` deserialize cleanly. Any other value,
/// including the obvious abbreviation `"bwrap"`, must be rejected; we don't want alias creep
/// that would silently desync generated configs from hand-edited ones.
#[test]
fn sandbox_backend_deserializes_strict_values() {
    let bubblewrap: ShellConfig =
        toml::from_str(r#"sandbox_backend = "bubblewrap""#).expect("deserialize bubblewrap");
    assert_eq!(bubblewrap.sandbox_backend, Some(SandboxBackend::Bubblewrap));
    let landlock: ShellConfig =
        toml::from_str(r#"sandbox_backend = "landlock""#).expect("deserialize landlock");
    assert_eq!(landlock.sandbox_backend, Some(SandboxBackend::Landlock));
    // No aliases / case variants accepted.
    assert!(toml::from_str::<ShellConfig>(r#"sandbox_backend = "bwrap""#).is_err());
    assert!(toml::from_str::<ShellConfig>(r#"sandbox_backend = "Bubblewrap""#).is_err());
    assert!(toml::from_str::<ShellConfig>(r#"sandbox_backend = "none""#).is_err());
}

/// `[shell].jailbroker_socket` is the operator's spelling of where the daemon listens; an
/// omitted key leaves the resolver to use the daemon's own default.
#[test]
fn jailbroker_socket_takes_the_path_the_operator_wrote() {
    let configured: ShellConfig =
        toml::from_str(r#"jailbroker_socket = "/var/run/meka-jailbroker.sock""#)
            .expect("deserialize a socket path");
    assert_eq!(
        configured.jailbroker_socket.as_deref(),
        Some(std::path::Path::new("/var/run/meka-jailbroker.sock"))
    );
    let omitted: ShellConfig = toml::from_str("").expect("an empty [shell]");
    assert!(omitted.jailbroker_socket.is_none());
    assert_eq!(
        std::path::Path::new(DEFAULT_JAILBROKER_SOCKET),
        std::path::Path::new("/var/run/jailbroker.sock")
    );
}

/// A socket path for the resolver tests, whose platform ignores it.
fn ignored_socket() -> &'static std::path::Path {
    std::path::Path::new(DEFAULT_JAILBROKER_SOCKET)
}

/// When the user pins `sandbox_backend = "..."` explicitly, the resolver returns that choice
/// with `auto_resolved == false`: no silent fallback even if the probe would suggest
/// otherwise.
#[cfg(target_os = "linux")]
#[test]
fn resolve_sandbox_backend_explicit_value_is_binding() {
    let resolution = resolve_sandbox_backend(Some(SandboxBackend::Landlock), ignored_socket());
    assert_eq!(resolution.backend, SandboxBackend::Landlock);
    assert!(!resolution.auto_resolved);
    assert!(resolution.fallback_from.is_none());

    let resolution = resolve_sandbox_backend(Some(SandboxBackend::Bubblewrap), ignored_socket());
    assert_eq!(resolution.backend, SandboxBackend::Bubblewrap);
    assert!(!resolution.auto_resolved);
}

/// When the user has not pinned a backend, resolve_sandbox_backend must surface `auto_resolved
/// == true`. The exact backend it picks depends on whether the host has bwrap installed and
/// supports user namespaces, so we just assert the auto flag is set and one of the two backends
/// came back.
#[cfg(target_os = "linux")]
#[test]
fn resolve_sandbox_backend_auto_resolves_when_unset() {
    let resolution = resolve_sandbox_backend(None, ignored_socket());
    assert!(resolution.auto_resolved);
    assert!(matches!(
        resolution.backend,
        SandboxBackend::Bubblewrap | SandboxBackend::Landlock
    ));
    assert_eq!(
        resolution.fallback_from.is_some(),
        resolution.backend == SandboxBackend::Landlock,
        "the fallback carries the probe that made it one"
    );
}

/// An unset value resolves to the platform's own sandbox on macOS, Windows and FreeBSD: a probe
/// that reflects what this host has, surfaced as `Ok(...)` so the consumer can drop into the
/// platform's spawn path, or `Missing` with the reason.
#[cfg(not(target_os = "linux"))]
#[test]
fn resolve_sandbox_backend_uses_platform_sandbox_on_non_linux() {
    use crate::sandbox::{BackendProbe, SandboxCapability};

    let resolution = resolve_sandbox_backend(None, ignored_socket());
    // Checked with a predicate rather than a pattern, because `Ok(Unavailable)` is the one
    // incoherent answer and a pattern naming it would leave every other arm unreachable on a
    // platform where `detect()` can return it.
    #[cfg(target_os = "freebsd")]
    assert_eq!(
        resolution.backend,
        SandboxBackend::Jailbroker,
        "FreeBSD's backend is the jailbroker, and is reported as itself"
    );
    match resolution.probe {
        BackendProbe::Ok(capability) => assert!(
            !matches!(capability, SandboxCapability::Unavailable),
            "Ok(Unavailable) is incoherent: expected a real capability or Missing"
        ),
        BackendProbe::Missing { .. } => {}
        other => panic!("unexpected probe variant on non-Linux: {other:?}"),
    }
}

/// `[display] stream` is the standing preference and `--no-stream` the per-run one; either
/// saying no wins.
#[test]
fn streaming_follows_the_file_and_the_flag() {
    assert!(streaming_enabled(false, None));
    assert!(!streaming_enabled(false, Some(false)));
    assert!(!streaming_enabled(true, Some(true)));
    assert!(streaming_enabled(false, Some(true)));
}

/// Builds a `ResolvedConfig` from a real config file, so resolution is exercised rather than
/// re-implemented in the test.
fn resolve_with_config(body: &str) -> ResolvedConfig {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("config.toml"), body).expect("write config");
    let directories = Directories::new(Some(dir.path().to_path_buf()), None);
    ResolvedConfig::resolve(
        CliOverrides::default(),
        &Environment::default(),
        &directories,
    )
}

/// The default shell resolves `--shell` over `MEKA_SHELL` over `[shell].default` over the host
/// shell, and a value that is not a shell is refused in the environment's own words.
#[test]
fn the_default_shell_follows_the_flag_the_environment_and_the_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("config.toml"),
        "[shell]\ndefault = \"wsl\"\n",
    )
    .expect("write config.toml");
    let directories = Directories::new(Some(dir.path().to_path_buf()), None);
    let resolve = |shell: Option<SessionShell>, environment: &str| {
        let environment = Environment {
            shell: Some(environment.to_string()),
            ..Environment::default()
        };
        ResolvedConfig::resolve(
            CliOverrides {
                shell,
                ..CliOverrides::default()
            },
            &environment,
            &directories,
        )
    };
    assert_eq!(
        resolve(None, "").default_shell,
        SessionShell::Wsl,
        "the file"
    );
    assert_eq!(
        resolve(None, "host").default_shell,
        SessionShell::Host,
        "the environment over the file"
    );
    assert_eq!(
        resolve(Some(SessionShell::Wsl), "host").default_shell,
        SessionShell::Wsl,
        "the flag over the environment"
    );
    let refused = resolve(None, "zsh");
    assert_eq!(refused.default_shell, SessionShell::Host);
    assert!(
        refused
            .require_readable_config()
            .expect_err("a word that is not a shell must not resolve")
            .to_string()
            .contains("`MEKA_SHELL`: 'zsh' is not a shell"),
        "{refused:?}"
    );

    let empty = tempfile::tempdir().expect("tempdir");
    let directories = Directories::new(Some(empty.path().to_path_buf()), None);
    assert_eq!(
        ResolvedConfig::resolve(
            CliOverrides::default(),
            &Environment::default(),
            &directories
        )
        .default_shell,
        SessionShell::Host,
        "no file, no flag, no environment: the host shell"
    );
}

/// A WSL shell is admitted only where its target is configured: the distribution named, the
/// sandbox on, and on a served process `wsl` among the command targets. The host shell is
/// admitted everywhere.
#[test]
fn a_wsl_shell_is_admitted_only_where_its_target_is_configured() {
    let bare = resolve_with_config("");
    assert!(bare.check_shell(SessionShell::Host).is_ok());
    #[cfg(windows)]
    assert!(
        bare.check_shell(SessionShell::Wsl)
            .expect_err("no target")
            .contains("[shell.wsl]"),
        "{:?}",
        bare.check_shell(SessionShell::Wsl)
    );
    #[cfg(not(windows))]
    assert!(bare.check_shell(SessionShell::Wsl).is_err());

    #[cfg_attr(
        not(windows),
        allow(unused_variables, reason = "the WSL assertions run only on Windows")
    )]
    let target = resolve_with_config(
        "[shell]\nsandbox = true\n\n[shell.wsl]\ndistribution = [\"Ubuntu\"]\n",
    );
    #[cfg(windows)]
    assert!(target.check_shell(SessionShell::Wsl).is_ok());

    #[cfg_attr(
        not(windows),
        allow(unused_variables, reason = "the WSL assertions run only on Windows")
    )]
    let sandboxed_off = resolve_with_config(
        "[shell]\nsandbox = false\n\n[shell.wsl]\ndistribution = [\"Ubuntu\"]\n",
    );
    #[cfg(windows)]
    assert!(
        sandboxed_off
            .check_shell(SessionShell::Wsl)
            .expect_err("sandbox off")
            .contains("[shell].sandbox = true"),
        "{:?}",
        sandboxed_off.check_shell(SessionShell::Wsl)
    );
}

/// Every distribution `[shell.wsl].distribution` names admits a directory: the pairing admits
/// the `wsl` shell over either, the managed admission admits either, and a target built for a
/// directory runs in that directory's own distribution. A directory in a distribution nobody
/// named is refused, naming the admitted ones. The first named distribution is the one a route
/// with no directory of its own runs in.
#[test]
fn every_named_distribution_admits_a_directory_and_runs_in_its_own() {
    let config = resolve_with_config(
        "[shell]\nsandbox = true\n\n[shell.wsl]\ndistribution = [\"Ubuntu\", \"Debian\"]\n",
    );
    #[cfg(windows)]
    {
        for name in ["Ubuntu", "Debian"] {
            let directory =
                std::path::PathBuf::from(format!(r"\\wsl.localhost\{name}\home\dev\project"));
            let guest = WslDirectory::from_run_directory(&directory)
                .expect("classifies")
                .expect("a WSL directory");
            assert!(
                config
                    .check_shell_in_directory(SessionShell::Wsl, &directory)
                    .is_ok(),
                "{name}: the native pairing admits it"
            );
            assert!(
                config.check_wsl_working_directory(&guest).is_ok(),
                "{name}: the managed admission admits it"
            );
            let native = config
                .native_wsl(Some(&directory))
                .expect("builds")
                .expect("a native target");
            assert_eq!(
                native.distribution(),
                name,
                "the native target runs in the directory's distribution"
            );
            let managed = config
                .managed_wsl(Some(&directory))
                .expect("builds")
                .expect("a managed target");
            assert_eq!(
                managed.distribution(),
                name,
                "the managed target runs in the directory's distribution"
            );
        }
        // No directory names a distribution, so the first named one is the default.
        let native = config
            .native_wsl(None)
            .expect("builds")
            .expect("a native target");
        assert_eq!(native.distribution(), "Ubuntu");

        let unlisted = std::path::Path::new(r"\\wsl.localhost\Fedora\home\dev\project");
        let refused = config
            .check_shell_in_directory(SessionShell::Wsl, unlisted)
            .expect_err("a distribution nobody named");
        assert!(
            refused.contains("\"Ubuntu\"") && refused.contains("\"Debian\""),
            "the refusal names the admitted distributions: {refused}"
        );
        assert_eq!(
            config.admitted_wsl_distributions(),
            ["Ubuntu", "Debian"],
            "discovery states every admitted distribution"
        );
    }
    #[cfg(not(windows))]
    {
        assert!(
            config.admitted_wsl_distributions().is_empty(),
            "no distribution is admitted off Windows"
        );
    }
}

/// An empty `[shell.wsl].distribution` admits none and refuses at load naming the remedy; a
/// repeated name is one distribution named twice; a name no target can run in refuses there.
#[test]
fn an_empty_or_repeated_distribution_list_is_held_at_load() {
    let empty = resolve_with_config("[shell.wsl]\ndistribution = []\n");
    let refused = empty
        .require_readable_config()
        .expect_err("an empty list admits none")
        .to_string();
    assert!(
        refused.contains("`[shell.wsl].distribution` is empty")
            && refused.contains("distribution = [\"Ubuntu\"]"),
        "{refused}"
    );

    let repeated = resolve_with_config("[shell.wsl]\ndistribution = [\"Ubuntu\", \"Ubuntu\"]\n");
    #[cfg(windows)]
    assert_eq!(
        repeated.admitted_wsl_distributions(),
        ["Ubuntu"],
        "a repeated name collapses to one"
    );
    #[cfg(not(windows))]
    assert!(
        repeated.admitted_wsl_distributions().is_empty(),
        "nothing is admitted off Windows"
    );

    let bad = resolve_with_config("[shell.wsl]\ndistribution = [\"Bad/Name\"]\n");
    let refused = bad
        .require_readable_config()
        .expect_err("a name no target can run in")
        .to_string();
    assert!(
        refused.contains("[shell.wsl].distribution") && refused.contains("Bad/Name"),
        "{refused}"
    );

    // The retired string spelling is refused by name, with the new shape beside it.
    let string = resolve_with_config("[shell.wsl]\ndistribution = \"Ubuntu\"\n");
    let refused = string
        .require_readable_config()
        .expect_err("the string spelling")
        .to_string();
    assert!(refused.contains("distribution"), "{refused}");
}

/// The native `wsl` shell is paired with its directory: admitted over a WSL directory in a
/// named distribution, refused over a native directory (which names no guest path for it
/// to start in) and over a malformed WSL spelling, each refusal naming the share to use. The
/// host shell admits every directory here. On any other host the pairing refuses
/// the `wsl` shell outright, as [`ResolvedConfig::check_shell`] does.
#[test]
fn the_wsl_shell_is_paired_with_a_directory_in_its_distribution() {
    #[cfg_attr(
        not(windows),
        allow(unused_variables, reason = "the WSL assertions run only on Windows")
    )]
    let target = resolve_with_config(
        "[shell]\nsandbox = true\n\n[shell.wsl]\ndistribution = [\"Ubuntu\"]\n",
    );
    let native = std::path::Path::new(r"C:\Users\dev\project");
    #[cfg(windows)]
    {
        let wsl = std::path::Path::new(r"\\wsl.localhost\Ubuntu\home\dev\project");
        let other = std::path::Path::new(r"\\wsl.localhost\Debian\home\dev\project");
        let malformed = std::path::Path::new(r"\\wsl.localhost\Ubuntu");
        assert!(
            target
                .check_shell_in_directory(SessionShell::Wsl, wsl)
                .is_ok(),
            "the distribution's own directory admits the shell"
        );
        let refused = target
            .check_shell_in_directory(SessionShell::Wsl, native)
            .expect_err("a native directory");
        assert!(
            refused.contains("not a WSL directory") && refused.contains("wsl.localhost"),
            "a native directory: {refused}"
        );
        let refused = target
            .check_shell_in_directory(SessionShell::Wsl, other)
            .expect_err("another distribution's directory");
        assert!(
            refused.contains("is not in a configured WSL distribution (\"Ubuntu\")"),
            "another distribution: {refused}"
        );
        let refused = target
            .check_shell_in_directory(SessionShell::Wsl, malformed)
            .expect_err("a malformed WSL spelling");
        assert!(
            refused.contains("not a valid WSL directory") && refused.contains("distribution root"),
            "{refused}"
        );
        assert!(
            target
                .check_shell_in_directory(SessionShell::Host, native)
                .is_ok(),
            "the host shell admits the native directory"
        );
        assert!(
            target
                .check_shell_in_directory(SessionShell::Host, malformed)
                .is_ok(),
            "the host shell admits every directory here"
        );
    }
    #[cfg(not(windows))]
    {
        assert!(
            target
                .check_shell_in_directory(SessionShell::Wsl, native)
                .is_err(),
            "the wsl shell exists only on Windows"
        );
        assert!(
            target
                .check_shell_in_directory(SessionShell::Host, native)
                .is_ok()
        );
    }
}

/// `[shell.wsl].sandbox_backend` takes the three Linux backends a native WSL shell may run
/// under and refuses the rest in the file's own words, beside the other startup refusals.
#[test]
fn the_native_wsl_sandbox_backend_takes_only_the_linux_backends() {
    for backend in ["bubblewrap", "bubblewrap-landlock", "landlock"] {
        let config = resolve_with_config(&format!(
            "[shell.wsl]\ndistribution = [\"Ubuntu\"]\nsandbox_backend = \"{backend}\"\n"
        ));
        assert!(
            config.require_readable_config().is_ok(),
            "{backend} must be admitted: {:?}",
            config.require_readable_config()
        );
    }
    // A backend that parses as a sandbox backend and is not a Linux one is refused by name.
    for backend in ["appcontainer", "restricted-token"] {
        let config = resolve_with_config(&format!(
            "[shell]\nsandbox_backend = \"{backend}\"\n\n[shell.wsl]\ndistribution = [\"Ubuntu\"]\nsandbox_backend = \"{backend}\"\n"
        ));
        let refused = config
            .require_readable_config()
            .expect_err("a non-Linux backend must be refused")
            .to_string();
        assert!(
            refused.contains("[shell.wsl].sandbox_backend"),
            "{backend}: {refused}"
        );
    }
    // `jailbroker` and `none` are not values the backend takes at all: the file refuses them at
    // parse, naming the values it does take, which is the same refusal one door earlier.
    for backend in ["jailbroker", "none"] {
        let config = resolve_with_config(&format!(
            "[shell.wsl]\ndistribution = [\"Ubuntu\"]\nsandbox_backend = \"{backend}\"\n"
        ));
        let refused = config
            .require_readable_config()
            .expect_err("a word that is not a backend must be refused")
            .to_string();
        assert!(
            refused.contains("is not a sandbox backend"),
            "{backend}: {refused}"
        );
    }
}

/// `[shell.wsl]` and `[shell.ssh.<name>]` parse on every platform, and both tables refuse a key
/// they do not model rather than dropping it.
#[test]
fn wsl_and_ssh_target_configs_parse_and_refuse_unknown_keys() {
    let config: ConfigFile = toml::from_str(
        r#"
[shell.wsl]
distribution = ["Test Linux"]
runner = "/usr/local/bin/meka-runner"

[shell.ssh.build]
host = "build.example"
user = "dev"
key = "/home/dev/.ssh/id_ed25519"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"

[serve]
command_targets = ["wsl", "ssh:build"]
"#,
    )
    .expect("the target tables parse");
    let shell = config.shell.expect("a shell section");
    assert_eq!(shell.wsl.expect("wsl").distribution, ["Test Linux"]);
    assert_eq!(shell.ssh.expect("ssh").len(), 1);
    assert_eq!(
        config.serve.expect("serve").command_targets,
        Some(vec!["wsl".to_string(), "ssh:build".to_string()])
    );
    for table in ["[shell.wsl]\ndistribution = [\"d\"]\n", "[shell.ssh.a]\n"] {
        let error = toml::from_str::<ConfigFile>(&format!("{table}not_a_key = 1\n"))
            .expect_err("a key no table models must not parse")
            .to_string();
        assert!(error.contains("not_a_key"), "{table:?}: {error}");
    }
}

/// A command target spells one of the two shapes, and prints back the spelling it was read from.
#[test]
fn a_command_target_spells_one_vocabulary() {
    for (entry, expected) in [
        ("wsl", CommandTarget::Wsl),
        ("ssh:build", CommandTarget::Ssh("build".to_string())),
    ] {
        let parsed: CommandTarget = entry.parse().expect("a known target");
        assert_eq!(parsed, expected);
        assert_eq!(parsed.to_string(), entry);
    }
    for entry in ["", "bogus", "ssh:", "WSL", "wsl:extra"] {
        let error: String = entry
            .parse::<CommandTarget>()
            .expect_err("an unknown target");
        assert!(
            error.contains("unknown command target"),
            "{entry:?}: {error}"
        );
    }
}

/// An entry naming no target the installation can build is refused at startup, where the
/// operator reads it, rather than surfacing as a session that silently holds nothing.
#[test]
fn a_command_target_naming_no_configured_target_is_refused_at_startup() {
    let targets = r#"
[shell.ssh.build]
host = "build.example"
user = "dev"
key = "/home/dev/.ssh/id_ed25519"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"
"#;
    for (command_targets, expected) in [
        ("[\"ssh:ghost\"]", "names no configured SSH target"),
        ("[\"bogus\"]", "unknown command target 'bogus'"),
    ] {
        let config = resolve_with_config(&format!(
            "{targets}\n[serve]\ncommand_targets = {command_targets}\n"
        ));
        let error = config
            .validate_command_targets()
            .expect_err("an entry naming no target must not be accepted");
        assert!(error.to_string().contains(expected), "{error}");
    }
    resolve_with_config(&format!(
        "{targets}\n[serve]\ncommand_targets = [\"ssh:build\"]\n"
    ))
    .validate_command_targets()
    .expect("a named target is fine");
}

/// A served session holds only the SSH targets `[serve].command_targets` names; a session the
/// launch describes reaches every configured target whatever the list says.
#[test]
fn a_served_session_holds_only_the_command_targets_it_is_named() {
    let mut config = resolve_with_config(
        r#"
[shell.ssh.build]
host = "build.example"
user = "dev"
key = "/home/dev/.ssh/id_ed25519"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"

[shell.ssh.prod]
host = "prod.example"
user = "dev"
key = "/home/dev/.ssh/id_ed25519"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"

[serve]
command_targets = ["ssh:build"]
"#,
    );
    let keys = |config: &ResolvedConfig| {
        config
            .session_ssh()
            .expect("targets")
            .into_keys()
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(&config), ["build", "prod"]);
    assert_eq!(config.admitted_ssh_targets(), ["build", "prod"]);
    config.request.profile_named_per_session = true;
    assert_eq!(keys(&config), ["build"]);
    assert_eq!(config.admitted_ssh_targets(), ["build"]);
    config.serve = Some(ServeConfig::default());
    assert!(keys(&config).is_empty());
    assert!(config.admitted_ssh_targets().is_empty());
}

/// An SSH target's `permission` is the least level a session needs to reach it, and unset it
/// is `unrestricted`; a level Meka does not have is refused where the file is parsed.
#[test]
fn an_ssh_targets_permission_is_typed_and_defaults_to_unrestricted() {
    let config = resolve_with_config(
        r#"
[shell.ssh.build]
host = "build.example"
user = "dev"
key = "/home/dev/.ssh/id_ed25519"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"
permission = "workspace"

[shell.ssh.prod]
host = "prod.example"
user = "dev"
key = "/home/dev/.ssh/id_ed25519"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"
"#,
    );
    let targets = config.session_ssh().expect("targets");
    assert_eq!(targets["build"].minimum_permission(), Permission::Workspace);
    assert_eq!(
        targets["prod"].minimum_permission(),
        Permission::Unrestricted
    );

    let bad = resolve_with_config(
        r#"
[shell.ssh.build]
host = "build.example"
user = "dev"
key = "/home/dev/.ssh/id_ed25519"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"
permission = "write"
"#,
    );
    assert!(
        bad.config_error.is_some(),
        "a level Meka does not have is refused at parse: {:?}",
        bad.config_error
    );
}
