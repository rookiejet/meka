//! SSH target tests, split out of `subshell.rs` beside the module they read.
use super::*;
use crate::permission::Permission;

/// A credential file that exists for the life of the test process. `ssh_args` opens what it is
/// given, so the fixtures have to be real files.
fn credential(name: &str, contents: &str) -> std::path::PathBuf {
    let path =
        std::env::temp_dir().join(format!("meka-ssh-{name}-{}", uuid::Uuid::new_v4().simple()));
    std::fs::write(&path, contents).unwrap();
    path
}

fn target() -> (SshTarget, std::path::PathBuf) {
    let key = credential("key", "not a real key");
    let target = SshTarget::new(
        "build",
        "build.example",
        2222,
        "deploy",
        &key.display().to_string(),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest".to_string(),
        None,
        None,
    )
    .unwrap();
    (target, key)
}

/// The least permission a target needs is the one its entry states, and `unrestricted` when it
/// states none: silence grants nothing below the top rung, which is what keeps an unconfigured
/// target unreachable from `workspace` exactly as an MCP tool with no override is.
#[test]
fn an_ssh_target_needs_its_stated_permission_and_unrestricted_when_unstated() {
    let (unstated, _key) = target();
    assert_eq!(unstated.minimum_permission(), Permission::Unrestricted);

    let stated = SshTarget::new(
        "build",
        "build.example",
        22,
        "deploy",
        "/k",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest".to_string(),
        None,
        Some(Permission::Workspace),
    )
    .unwrap();
    assert_eq!(stated.minimum_permission(), Permission::Workspace);
    assert!(stated.minimum_permission().is_within(Permission::Workspace));
    assert!(!stated.minimum_permission().is_within(Permission::Read));
}

#[test]
fn ssh_arguments_pin_the_host_key_and_keep_ambient_config_out() {
    let (target, key) = target();
    let (args, known_hosts) = target.ssh_args("printf hello").unwrap();
    let entry = std::fs::read_to_string(known_hosts.path()).unwrap();
    assert_eq!(
        entry,
        "[build.example]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n"
    );
    assert_eq!(args.iter().filter(|arg| *arg == "-F").count(), 1);
    assert!(args.windows(2).any(|pair| pair == ["-F", "none"]));
    assert!(args.windows(2).any(|pair| pair == ["-p", "2222"]));
    assert!(
        args.windows(2)
            .any(|pair| pair[0] == "-o"
                && pair[1] == format!("IdentityFile=\"{}\"", key.display())),
        "the identity travels as an option value, never as `-i`: {args:?}"
    );
    assert!(
        !args.iter().any(|arg| arg == "-i"),
        "a positional `-i` identity is dropped when unreadable and falls back to the user's \
         default identities: {args:?}"
    );
    assert!(
        args.iter()
            .any(|arg| arg.starts_with("UserKnownHostsFile="))
    );
    assert!(
        args.iter()
            .any(|arg| arg.starts_with("GlobalKnownHostsFile="))
    );
    assert!(args.iter().any(|arg| arg == "StrictHostKeyChecking=yes"));
    assert!(
        args.iter()
            .any(|arg| arg == "PreferredAuthentications=publickey")
    );
    for refused in [
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "HostbasedAuthentication=no",
        "PubkeyAuthentication=yes",
        "CertificateFile=none",
    ] {
        assert!(args.iter().any(|arg| arg == refused), "{refused}: {args:?}");
    }
    assert!(
        !args.iter().any(|arg| arg.starts_with("HostKey=")),
        "no option may stand in for the pinned file: {args:?}"
    );
    let separator = args.iter().position(|arg| arg == "--").unwrap();
    assert_eq!(args[separator + 1], "deploy@build.example");
    assert_eq!(args[separator + 2], "printf hello");
    assert_eq!(args.last().unwrap(), "printf hello");
    let path = known_hosts.path().to_path_buf();
    drop(known_hosts);
    assert!(!path.exists(), "the one-call known-hosts file is removed");
}

#[test]
fn ssh_targets_refuse_an_unpinned_or_malformed_identity() {
    let build = |host: &str, user: &str, key: String| {
        SshTarget::new("build", host, 22, user, "/k", key, None, None)
    };
    for (host, user, key) in [
        ("-oProxyCommand=x", "deploy", "ssh-ed25519 AAAA".to_string()),
        ("host name", "deploy", "ssh-ed25519 AAAA".to_string()),
        ("example", "-root", "ssh-ed25519 AAAA".to_string()),
        ("example", "deploy", "host key".to_string()),
        (
            "example",
            "deploy",
            "ssh-ed25519 AAAA\nssh-rsa AAAA".to_string(),
        ),
        ("example", "deploy", "ssh-ed25519 AAAA".to_string()),
    ] {
        assert!(build(host, user, key).is_err(), "{host} {user}");
    }
    let certificate_path = credential("cert", "not a real certificate");
    let certificate = SshTarget::new(
        "build",
        "example",
        22,
        "deploy",
        &credential("key", "not a real key").display().to_string(),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest".to_string(),
        Some(certificate_path.display().to_string()),
        None,
    )
    .unwrap();
    let (args, _known_hosts) = certificate.ssh_args("true").unwrap();
    assert!(
        args.iter()
            .any(|arg| *arg == format!("CertificateFile=\"{}\"", certificate_path.display())),
        "{args:?}"
    );
}

/// A credential the client cannot read is refused before it runs: OpenSSH would otherwise fall
/// back to the user's default identities, which this call deliberately does not provide.
#[test]
fn ssh_arguments_refuse_a_missing_credential() {
    let missing = std::env::temp_dir().join("meka-ssh-does-not-exist");
    let target = SshTarget::new(
        "build",
        "example",
        22,
        "deploy",
        &missing.display().to_string(),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest".to_string(),
        None,
        None,
    )
    .unwrap();
    let error = target.ssh_args("true").err().expect("a missing key");
    assert!(
        error.to_string().contains("cannot read its key")
            && error.to_string().contains("default identities"),
        "{error}"
    );

    let target = SshTarget::new(
        "build",
        "example",
        22,
        "deploy",
        &credential("key", "not a real key").display().to_string(),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest".to_string(),
        Some(missing.display().to_string()),
        None,
    )
    .unwrap();
    let error = target
        .ssh_args("true")
        .err()
        .expect("a missing certificate");
    assert!(
        error.to_string().contains("cannot read its certificate"),
        "{error}"
    );
}

/// A credential path with spaces travels as one option value: OpenSSH's config parser ends an
/// unquoted value at the first space, which would leave it reading a different file.
#[test]
fn ssh_arguments_quote_credential_paths_with_spaces() {
    let directory =
        std::env::temp_dir().join(format!("meka ssh {}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&directory).unwrap();
    let key = directory.join("id with space");
    std::fs::write(&key, "not a real key").unwrap();
    let certificate = directory.join("cert with space.pub");
    std::fs::write(&certificate, "not a real certificate").unwrap();
    let target = SshTarget::new(
        "build",
        "example",
        22,
        "deploy",
        &key.display().to_string(),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest".to_string(),
        Some(certificate.display().to_string()),
        None,
    )
    .unwrap();
    let (args, _known_hosts) = target.ssh_args("true").unwrap();
    assert!(
        args.windows(2)
            .any(|pair| pair[0] == "-o"
                && pair[1] == format!("IdentityFile=\"{}\"", key.display())),
        "the key stays one argument: {args:?}"
    );
    assert!(
        args.iter()
            .any(|arg| arg.starts_with("UserKnownHostsFile=\"")),
        "{args:?}"
    );
    assert!(
        args.iter()
            .any(|arg| *arg == format!("CertificateFile=\"{}\"", certificate.display())),
        "{args:?}"
    );
    std::fs::remove_dir_all(directory).unwrap();
}

/// One path survives both layers of the option value: the config parser keeps it one value,
/// and the client's own token expansion leaves the configured name standing. A path the two
/// layers cannot represent exactly is refused rather than passed along and read as some other
/// file.
#[test]
fn ssh_option_paths_survive_the_client_s_config_and_expansion_layers() {
    let path = std::path::Path::new(r"C:\tmp dir\100%u\$x\id");
    assert_eq!(
        ssh_path_option("IdentityFile", path, PathExpansion::Tokens).unwrap(),
        r#"IdentityFile="C:\tmp dir\100%%u\$x\id""#,
        "token expansion must not see the percent in the path"
    );
    assert_eq!(
        ssh_path_option("UserKnownHostsFile", path, PathExpansion::Tilde).unwrap(),
        r#"UserKnownHostsFile="C:\tmp dir\100%u\$x\id""#,
        "known-hosts paths are not token-expanded and travel as written"
    );
    let braced = std::path::Path::new(r"C:\tmp\${USER}\id");
    assert!(
        ssh_path_option("IdentityFile", braced, PathExpansion::Tokens).is_err(),
        "an environment variable cannot be kept out of a token-expanded path"
    );
    assert_eq!(
        ssh_path_option("GlobalKnownHostsFile", braced, PathExpansion::Tilde).unwrap(),
        r#"GlobalKnownHostsFile="C:\tmp\${USER}\id""#,
        "known-hosts paths see no environment expansion"
    );
    for refused in [
        std::path::Path::new("C:\\tmp\\id\"with\"quote"),
        std::path::Path::new("~/id"),
        std::path::Path::new("~user/id"),
        std::path::Path::new("C:\\tmp\t\\id"),
    ] {
        for expansion in [PathExpansion::Tokens, PathExpansion::Tilde] {
            assert!(
                ssh_path_option("IdentityFile", refused, expansion).is_err(),
                "{refused:?} must be refused"
            );
        }
    }
}

/// A path this process cannot spell in Unicode cannot be passed to the client unchanged, and
/// the lossy conversion a display would show is not the path the client would open.
#[test]
fn ssh_option_paths_refuse_a_non_unicode_path() {
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStringExt;
        std::path::PathBuf::from(std::ffi::OsString::from_vec(vec![0x2f, 0xff, 0x69, 0x64]))
    };
    #[cfg(windows)]
    let path = {
        use std::os::windows::ffi::OsStringExt;
        std::path::PathBuf::from(std::ffi::OsString::from_wide(&[
            0x43, 0x3a, 0x5c, 0xd800, 0x5c, 0x69, 0x64,
        ]))
    };
    for expansion in [PathExpansion::Tokens, PathExpansion::Tilde] {
        assert!(ssh_path_option("IdentityFile", &path, expansion).is_err());
    }
}
