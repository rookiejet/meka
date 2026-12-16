//! Guest runner tests, split out of `wsl_guest.rs` beside the module they read.
use super::*;

fn request_frame() -> String {
    let version = subshell::VERSION;
    let op = subshell::new_op();
    format!(
        "{{\"version\":{version},\"op\":\"{op}\",\"access\":\"workspace\",\"network\":\"none\",\"working_directory\":\"/home/test/work\",\
         \"workspace\":[],\"readable\":[],\"timeout_ms\":50,\"script\":\"echo ready\"}}"
    )
}

#[tokio::test]
async fn accepts_only_one_bounded_versioned_request_line() {
    let frame = format!("{}\nnot a command", request_frame());
    let mut wire = frame.as_bytes();
    let request = read_request(&mut wire).await.unwrap();
    assert!(request.access == Permission::Workspace);
    assert_eq!(request.script, "echo ready");
    assert_eq!(request.timeout(), Duration::from_millis(50));
    // The supervisor, not the request reader, treats these bytes as loss of the lease.
    assert_eq!(wire, b"not a command");

    let padding = " ".repeat(REQUEST_BYTES);
    let too_large = format!("{}{padding}\n", request_frame());
    for (frame, detail) in [
        (request_frame(), "missing or oversized"),
        (too_large, "missing or oversized"),
        (
            format!("{}\n", request_frame().replace(":50,", ":0,")),
            "invalid subshell timeout",
        ),
        (
            format!(
                "{}\n",
                request_frame().replace(":\"workspace\"", ":\"unrestricted\"")
            ),
            "subshell access must be read or workspace",
        ),
        (
            format!(
                "{}\n",
                request_frame().replace("echo ready", "echo \\u0000")
            ),
            "invalid subshell script",
        ),
        (
            format!(
                "{},\"unknown\":false}}\n",
                request_frame().trim_end_matches('}')
            ),
            "unknown field",
        ),
    ] {
        let outcome = read_request(&mut frame.as_bytes()).await;
        let error = outcome
            .err()
            .unwrap_or_else(|| panic!("expected refusal: {detail}"));
        assert!(
            format!("{error:#}").contains(detail),
            "expected {detail:?}: {error:#}"
        );
    }
    // A request of another version than this wire speaks is refused before it is read, and the
    // refusal names the version it found.
    let stale = format!(
        "{}\n",
        request_frame().replace(
            &format!("\"version\":{}", subshell::VERSION),
            &format!("\"version\":{}", subshell::VERSION + 1)
        )
    );
    let outcome = read_request(&mut stale.as_bytes()).await;
    let error = outcome
        .err()
        .unwrap_or_else(|| panic!("a request of another version is refused"));
    let expected = format!("version {}", subshell::VERSION + 1);
    assert!(
        format!("{error:#}").contains(&expected),
        "expected {expected:?}: {error:#}"
    );
}

const MOUNT_TABLE: &str = "\
1 0 0:10 / / rw,nosuid,nodev - tmpfs tmpfs rw
2 1 0:11 / /proc rw,nosuid,nodev,noexec - proc proc rw
3 1 0:12 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw
4 1 8:1 /work /workspace rw,nosuid,nodev - ext4 /dev/sda rw
5 1 8:1 /docs /references/0 ro,nosuid,nodev - ext4 /dev/sda rw
6 1 8:1 /usr /usr ro,nosuid,nodev - ext4 /dev/sda rw
7 6 0:13 / /usr/lib/wsl/lib ro,nosuid,nodev master:20 - 9p drivers ro
8 6 0:14 / /usr/lib/wsl ro,nosuid,nodev - tmpfs tmpfs rw
";

fn verify(text: &str, masks: &[(&str, u64)]) -> Result<()> {
    verify_mount_table(
        text,
        &[WORKING_DIRECTORY.into()],
        &["/references/0".into(), "/usr".into()],
        &[],
        &[],
        masks,
        crate::network::Network::None,
        None,
    )
}

#[test]
fn a_runtime_mask_must_be_the_visible_read_only_tmpfs() {
    let path = "/usr/lib/wsl";
    verify(MOUNT_TABLE, &[(path, 8)]).unwrap();
    for masks in [&[][..], &[(path, 7)][..]] {
        assert!(verify(MOUNT_TABLE, masks).is_err());
    }
    let writable = MOUNT_TABLE.replace("wsl ro,", "wsl rw,");
    assert!(verify(&writable, &[(path, 8)]).is_err());
    let sibling = MOUNT_TABLE.replace("/usr/lib/wsl/lib", "/usr/lib/wsl-other/lib");
    assert!(verify(&sibling, &[(path, 8)]).is_err());
}

const MASKED_TABLE: &str = "\
1 0 0:10 / / rw,nosuid,nodev - tmpfs tmpfs rw
2 1 0:11 / /proc rw,nosuid,nodev,noexec - proc proc rw
3 1 0:12 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw
4 1 8:1 /work /workspace rw,nosuid,nodev - ext4 /dev/sda rw
5 4 8:1 /work/AppData /workspace/AppData rw,nosuid,nodev - ext4 /dev/sda rw
6 5 8:1 /work/AppData/Roaming /workspace/AppData/Roaming rw,nosuid,nodev - ext4 /dev/sda rw
7 6 0:15 / /workspace/AppData/Roaming/meka rw,nosuid,nodev - tmpfs tmpfs rw
8 1 8:1 /docs /references/0 ro,nosuid,nodev - ext4 /dev/sda rw
9 1 8:1 /usr /usr ro,nosuid,nodev - ext4 /dev/sda rw
";

/// The pins and masks the runner installs must be the mount table's exact shape: a mask that
/// is not a tmpfs at its exact path would let the store show through, a pin that is not a
/// mount point would let a command rename the store out from under the mask, and anything
/// else nested under a root is refused whatever it claims to be.
#[test]
fn a_pinned_ancestor_and_a_masked_directory_must_be_installed() {
    let pins = vec![
        (PathBuf::from("/workspace/AppData"), 5),
        (PathBuf::from("/workspace/AppData/Roaming"), 6),
    ];
    let masks = vec![(PathBuf::from("/workspace/AppData/Roaming/meka"), 7)];
    let verify = |text: &str| {
        verify_mount_table(
            text,
            &[WORKING_DIRECTORY.into()],
            &["/references/0".into(), "/usr".into()],
            &pins,
            &masks,
            &[],
            crate::network::Network::None,
            None,
        )
    };
    verify(MASKED_TABLE).expect("pins and masks as the runner installs them");
    for (from, to, reason) in [
        (
            "7 6 0:15 / /workspace/AppData/Roaming/meka rw,nosuid,nodev - tmpfs tmpfs rw",
            "7 6 0:15 / /workspace/AppData/Roaming/meka rw,nosuid,nodev - ext4 /dev/sda rw",
            "a mask that is not a tmpfs",
        ),
        (
            "7 6 0:15 / /workspace/AppData/Roaming/meka rw,nosuid,nodev - tmpfs tmpfs rw",
            "7 6 0:15 / /workspace/AppData/Roaming/meka rw,nosuid,nodev master:20 - tmpfs \
             tmpfs rw",
            "a mask that can receive outside mounts",
        ),
        (
            "5 4 8:1 /work/AppData /workspace/AppData rw,nosuid,nodev - ext4 /dev/sda rw",
            "5 4 8:1 /work/Nowhere /workspace/Nowhere rw,nosuid,nodev - ext4 /dev/sda rw",
            "a pin that is not a mount point at its path",
        ),
        (
            "8 1 8:1 /docs",
            "10 4 0:16 / /workspace/unexpected rw,nosuid,nodev - tmpfs tmpfs rw\n\
             8 1 8:1 /docs",
            "an unexpected mount nested under a root",
        ),
    ] {
        let table = MASKED_TABLE.replace(from, to);
        let error = verify(&table).expect_err(reason);
        assert!(
            format!("{error:#}").contains("sandbox") || format!("{error:#}").contains("nested"),
            "{reason}: {error:#}"
        );
    }
}

/// The resolver configuration and the certificate trust directory are part of the mount
/// table's expected shape only when the request holds the host's network: with the network
/// open a read-only bind must stand at each exact path and nothing else may, and with it shut
/// no mount may stand at either. The filesystem behind the resolver bind is the runner's own
/// private directory's, whatever that is — the content, which the command's own setup reads,
/// is what proves the bind; the trust directory is the distro's own tree, at whichever of
/// [`TRUST_STORE_DIRECTORIES`] the distro keeps it, and the table must hold that one alone.
#[test]
fn the_resolver_mount_follows_the_network_setting() {
    let open = crate::network::Network::Host;
    let shut = crate::network::Network::None;
    let verify_with = |text: &str, network, trust: Option<&str>| {
        verify_mount_table(
            text,
            &[WORKING_DIRECTORY.into()],
            &["/references/0".into(), "/usr".into()],
            &[],
            &[],
            &[("/usr/lib/wsl", 8)],
            network,
            trust.map(Path::new),
        )
    };
    let verify_network =
        |text: &str, network| verify_with(text, network, Some(TRUST_STORE_DIRECTORIES[0]));
    let with_row = |row: &str| format!("{MOUNT_TABLE}9 1 0:21 / {RESOLVER_FILE} {row}\n");
    let installed = with_row("ro,nosuid,nodev - tmpfs tmpfs rw");
    let with_both =
        |row: &str, trust: &str| format!("{}10 1 0:22 / {trust} {row}\n", with_row(row));
    let both = with_both(
        "ro,nosuid,nodev - ext4 /dev/sda rw",
        TRUST_STORE_DIRECTORIES[0],
    );
    // Open: the table without either bind is refused, and with both passes. The binds come
    // from the runner's private directory and the distro's own tree, whose filesystems are not
    // the sandbox's tmpfs: a row on another filesystem is the same bind.
    assert!(verify_network(MOUNT_TABLE, open).is_err());
    assert!(verify_network(&installed, open).is_err());
    verify_network(&both, open).expect("the resolver and trust binds as the runner installs them");
    // The second candidate (Fedora's) is the same bind at its own path, and passes there.
    let fedora = with_both(
        "ro,nosuid,nodev - ext4 /dev/sda rw",
        TRUST_STORE_DIRECTORIES[1],
    );
    verify_with(&fedora, open, Some(TRUST_STORE_DIRECTORIES[1]))
        .expect("the trust bind at the Fedora path");
    assert!(verify_with(&fedora, open, Some(TRUST_STORE_DIRECTORIES[0])).is_err());
    // A second candidate bound beside the installed one is refused: the table holds one store.
    let doubled = format!(
        "{both}11 1 0:23 / {} ro,nosuid,nodev - ext4 /dev/sda rw\n",
        TRUST_STORE_DIRECTORIES[1]
    );
    assert!(verify_network(&doubled, open).is_err());
    // Shut: the same table is refused, and the table without the binds passes.
    assert!(verify_network(&both, shut).is_err());
    verify_network(MOUNT_TABLE, shut).expect("no binds without the network");
    // Open but mounted writable, without nodev, or propagating: refused either way.
    assert!(
        verify_network(
            &with_both(
                "rw,nosuid,nodev - tmpfs tmpfs rw",
                TRUST_STORE_DIRECTORIES[0]
            ),
            open
        )
        .is_err()
    );
    assert!(
        verify_network(
            &with_both("ro,nosuid - tmpfs tmpfs rw", TRUST_STORE_DIRECTORIES[0]),
            open
        )
        .is_err()
    );
    assert!(
        verify_network(
            &with_both(
                "ro,nosuid,nodev master:9 - tmpfs tmpfs rw",
                TRUST_STORE_DIRECTORIES[0]
            ),
            open
        )
        .is_err()
    );
    // Two binds at the one path are refused: the table may hold the runner's bind alone.
    let twice = format!(
        "{both}11 1 0:23 / {} ro,nosuid,nodev - ext4 /dev/sda rw\n",
        TRUST_STORE_DIRECTORIES[0]
    );
    assert!(verify_network(&twice, open).is_err());
}

#[test]
fn workspace_mounts_are_checked_before_the_shell_runs() {
    for (from, to, reason) in [
        ("/references/0 ro,", "/references/0 rw,", "lacks ro"),
        (
            "/workspace rw,nosuid,nodev",
            "/workspace rw,nosuid",
            "lacks nodev",
        ),
        (
            "/workspace rw,nosuid,nodev",
            "/workspace rw,nosuid,nodev master:1",
            "receive outside mounts",
        ),
        (
            "/workspace rw,nosuid,nodev",
            "/not-workspace rw,nosuid,nodev",
            "missing sandbox mount",
        ),
    ] {
        let error = verify(&MOUNT_TABLE.replace(from, to), &[("/usr/lib/wsl", 8)]).unwrap_err();
        assert!(error.to_string().contains(reason), "{error:#}");
    }
    for (point, reason) in [
        ("/workspace", "multiple sandbox mounts"),
        ("/workspace/sub", "nested mounts"),
    ] {
        let table = format!("{MOUNT_TABLE}9 4 0:20 / {point} rw,nosuid,nodev - tmpfs tmpfs rw\n");
        let error = verify(&table, &[("/usr/lib/wsl", 8)]).unwrap_err();
        assert!(error.to_string().contains(reason), "{error:#}");
    }
}

fn scratch_request(scratch: &str) -> String {
    let version = subshell::VERSION;
    let op = subshell::new_op();
    format!(
        "{{\"version\":{version},\"op\":\"{op}\",\"access\":\"workspace\",\
         \"network\":\"none\",\"working_directory\":\"{SCRATCH_ROOT}/0123456789abcdef\",\"workspace\":[],\
         \"readable\":[],\"timeout_ms\":50,\"script\":\"exit 0\",\"scratch\":{scratch}}}"
    )
}

#[tokio::test]
async fn a_scratch_request_pins_its_own_workspace_and_no_other() {
    let good = scratch_request(&format!(
        "{{\"path\":\"{SCRATCH_ROOT}/0123456789abcdef\",\"quota_bytes\":1048576}}"
    ));
    let frame = format!("{good}\n");
    let request = read_request(&mut frame.as_bytes()).await.unwrap();
    let scratch = request.scratch.as_ref().unwrap();
    assert!(!scratch.create);
    assert_eq!(scratch.quota_bytes, 1048576);
    let created = format!("{good}\n").replace(
        "\"quota_bytes\":1048576}",
        "\"quota_bytes\":1048576,\"create\":true}",
    );
    let request = read_request(&mut created.as_bytes()).await.unwrap();
    assert!(request.scratch.as_ref().unwrap().create);
    for (from, to, detail) in [
        (
            "\"access\":\"workspace\"",
            "\"access\":\"read\"",
            "workspace access",
        ),
        (
            "\"workspace\":[]",
            "\"workspace\":[\"/home/test/other\"]",
            "no additional workspace mounts",
        ),
        (
            &format!("\"working_directory\":\"{SCRATCH_ROOT}/0123456789abcdef\""),
            "\"working_directory\":\"/home/test/work\"",
            "mounts its own workspace",
        ),
        (
            &format!("\"path\":\"{SCRATCH_ROOT}/0123456789abcdef\""),
            "\"path\":\"/home/test/work\"",
            "invalid scratch workspace path",
        ),
        (
            &format!("\"path\":\"{SCRATCH_ROOT}/0123456789abcdef\""),
            &format!("\"path\":\"{SCRATCH_ROOT}/aa/bb\""),
            "invalid scratch workspace path",
        ),
        (
            &format!("\"path\":\"{SCRATCH_ROOT}/0123456789abcdef\""),
            &format!("\"path\":\"{SCRATCH_ROOT}0123456789abcdef\""),
            "invalid scratch workspace path",
        ),
        (
            "\"quota_bytes\":1048576",
            "\"quota_bytes\":0",
            "invalid scratch quota",
        ),
        (
            "\"quota_bytes\":1048576",
            &format!("\"quota_bytes\":{}", subshell::MAX_SCRATCH_BYTES + 1),
            "invalid scratch quota",
        ),
    ] {
        let frame = format!("{}\n", good.replace(from, to));
        let outcome = read_request(&mut frame.as_bytes()).await;
        let error = outcome
            .err()
            .unwrap_or_else(|| panic!("expected refusal: {detail}"));
        assert!(
            format!("{error:#}").contains(detail),
            "expected {detail:?}: {error:#}"
        );
    }
}

fn scratch_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "{:016x}",
        0x6d65_6b61_0000_0000u64.wrapping_add(NEXT.fetch_add(1, Ordering::SeqCst))
    )
}

#[test]
fn a_scratch_workspace_is_private_reaped_and_quota_bound() {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

    let root = std::env::temp_dir().join(format!(
        "meka-scratch-test-{}-{:016x}",
        std::process::id(),
        0x6d65_6b61_0000_0000u64
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    // SAFETY: the test process has no other thread reading this variable before it is set, and
    // only this test redirects the scratch root.
    unsafe {
        std::env::set_var("MEKA_TEST_SCRATCH_ROOT", &root);
    }
    let root = root.to_string_lossy().into_owned();
    let spec = |path: &str, quota_bytes: u64, create: bool| Scratch {
        path: path.into(),
        quota_bytes,
        create,
    };
    let own = format!("{root}/{}", scratch_id());
    // The one call allowed to create makes the workspace private to this user.
    prepare_scratch_workspace(&spec(&own, 1024 * 1024, true), ScratchUse::Execution).unwrap();
    let metadata = std::fs::metadata(&own).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    // A workspace id is never handed out twice.
    assert!(
        prepare_scratch_workspace(&spec(&own, 1024 * 1024, true), ScratchUse::Execution).is_err()
    );
    // An expired workspace is gone, not quietly recreated empty.
    let missing = format!("{root}/{}", scratch_id());
    let error =
        match prepare_scratch_workspace(&spec(&missing, 1024 * 1024, false), ScratchUse::Execution)
        {
            Err(error) => error,
            Ok(_) => panic!("an absent workspace is refused, not quietly recreated"),
        };
    assert!(format!("{error:#}").contains("expired"), "{error:#}");
    // A workspace name that is a symlink is refused instead of followed.
    let linked = format!("{root}/{}", scratch_id());
    std::os::unix::fs::symlink(&own, &linked).unwrap();
    assert!(
        prepare_scratch_workspace(&spec(&linked, 1024 * 1024, false), ScratchUse::Execution)
            .is_err()
    );
    std::fs::remove_file(&linked).unwrap();
    // A sibling past its lease is reaped by the next use; a live one is left alone.
    let stale = format!("{root}/{}", scratch_id());
    prepare_scratch_workspace(&spec(&stale, 1024 * 1024, true), ScratchUse::Execution).unwrap();
    let past = std::time::SystemTime::now() - SCRATCH_LEASE - Duration::from_secs(60);
    std::fs::File::open(&stale)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(past))
        .unwrap();
    prepare_scratch_workspace(&spec(&own, 1024 * 1024, false), ScratchUse::Execution).unwrap();
    assert!(!Path::new(&stale).exists(), "the stale workspace was kept");
    assert!(Path::new(&own).exists(), "the live workspace was reaped");
    // The quota is held on every execution use, not only while staging.
    std::fs::write(Path::new(&own).join("blob"), vec![0u8; 128 * 1024]).unwrap();
    let error = match prepare_scratch_workspace(&spec(&own, 1024, false), ScratchUse::Execution) {
        Err(error) => error,
        Ok(_) => panic!("an over-quota execution use is refused at admission"),
    };
    assert!(format!("{error:#}").contains("quota"), "{error:#}");
    // And the bounded recovery paths still reach an over-quota tree, so one does not strand
    // the other.
    prepare_scratch_workspace(&spec(&own, 1024, false), ScratchUse::Recovery).unwrap();
    std::fs::remove_dir_all(&own).expect("the workspace is cleaned up");
    std::fs::remove_dir_all(&root).expect("the test root is cleaned up");
}

#[test]
fn remove_directory_tree_removes_directories_and_files() {
    let root = std::env::temp_dir().join(format!(
        "meka-scratch-remove-{}-{:016x}",
        std::process::id(),
        0x6d65_6b61_0000_0001u64
    ));
    std::fs::create_dir_all(root.join("nested").join("deeper")).unwrap();
    std::fs::write(root.join("top"), b"top").unwrap();
    std::fs::write(root.join("nested").join("file"), b"file").unwrap();
    std::fs::write(root.join("nested").join("deeper").join("leaf"), b"leaf").unwrap();
    let opened = std::fs::File::open(&root).unwrap();
    remove_directory_tree(&opened).unwrap();
    let left = std::fs::read_dir(&root).unwrap().count();
    assert_eq!(left, 0, "the opened tree is empty");
    std::fs::remove_dir_all(&root).expect("the test root is cleaned up");
}

const DRIVE_MOUNTS: &str = "\
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n\
/dev/sdc /mnt/c 9p rw,noatime,aname=drvfs;path=C:\\;uid=1000;gid=1000;metadata 0 0\n\
/dev/sdd /mnt/wsl/PHYSICALDRIVE0p1 9p rw,noatime,aname=drvfs;path=D:\\data;uid=1000 0 0\n\
/dev/sde /mnt/e 9p rw,noatime,aname=drvfs;path=E:\\dev\\040projects;uid=1000 0 0\n";

#[test]
fn parse_mounts_finds_only_drvfs_drive_mounts() {
    let drives = parse_mounts(DRIVE_MOUNTS);
    assert_eq!(drives.len(), 3);
    assert_eq!(drives[0].windows_root, "C:\\");
    assert_eq!(drives[0].point, "/mnt/c");
    assert_eq!(drives[1].windows_root, "D:\\data");
    assert_eq!(drives[1].point, "/mnt/wsl/PHYSICALDRIVE0p1");
    assert_eq!(drives[2].point, "/mnt/e");
}

#[test]
fn unescape_octal_decodes_the_kernel_mount_escapes() {
    assert_eq!(unescape_octal("/mnt/dev\\040projects"), "/mnt/dev projects");
    assert_eq!(unescape_octal("/plain/path"), "/plain/path");
}

#[test]
fn resolve_windows_guest_path_picks_the_longest_match() {
    let (root, point, path) =
        resolve_windows_guest_path(DRIVE_MOUNTS, "D:\\data\\src\\main.rs").unwrap();
    assert_eq!(root, "D:\\data");
    assert_eq!(point, "/mnt/wsl/PHYSICALDRIVE0p1");
    assert_eq!(path, Path::new("/mnt/wsl/PHYSICALDRIVE0p1/src/main.rs"));
    // The drive root maps to the mount point itself.
    let (root, point, path) = resolve_windows_guest_path(DRIVE_MOUNTS, "C:\\").unwrap();
    assert_eq!(root, "C:\\");
    assert_eq!(point, "/mnt/c");
    assert_eq!(path, Path::new("/mnt/c"));
}

#[test]
fn resolve_windows_guest_path_is_case_insensitive_on_components() {
    let (_, _, path) = resolve_windows_guest_path(DRIVE_MOUNTS, "c:\\Users\\Test").unwrap();
    assert_eq!(path, Path::new("/mnt/c/Users/Test"));
}

#[test]
fn resolve_windows_guest_path_refuses_an_unmounted_path() {
    assert!(resolve_windows_guest_path(DRIVE_MOUNTS, "Z:\\nowhere").is_err());
}

/// The appended Windows directories are rendered through this guest's mounts: a drive root,
/// a nested drive's longest-prefix mount, an unmounted drive dropped, an unexpanded variable
/// dropped (the host expands before the value travels), and a repeat searched only once.
#[test]
fn an_appended_windows_path_renders_through_the_mount_table_and_dedupes() {
    let appended = appended_windows_path_in(
        DRIVE_MOUNTS,
        r"C:\Windows\system32;C:\Windows;D:\data\bin;%SystemRoot%\System32;Z:\nowhere;C:\WINDOWS\SYSTEM32;",
    );
    assert_eq!(
        appended, "/mnt/c/Windows/system32:/mnt/c/Windows:/mnt/wsl/PHYSICALDRIVE0p1/bin",
        "each covered entry once, in order, through the mount that serves it"
    );
    assert_eq!(
        appended_windows_path_in(DRIVE_MOUNTS, ""),
        "",
        "no entries append nothing"
    );
}

/// The socket families a confined command may open: vsock is the interop channel, and the
/// filter that refuses it in a confined command never runs for the unconfined one, which
/// opens it by design.
#[test]
fn vsock_is_refused_to_every_confined_command() {
    for family in [
        libc::AF_UNIX as u32,
        libc::AF_INET as u32,
        libc::AF_INET6 as u32,
        libc::AF_NETLINK as u32,
    ] {
        assert!(
            socket_family_allowed(family),
            "family {family} serves a confined command"
        );
    }
    assert!(
        !socket_family_allowed(libc::AF_VSOCK as u32),
        "vsock reaches no confined command"
    );
    assert!(
        !socket_family_allowed(libc::AF_PACKET as u32),
        "packet reaches no confined command"
    );
}

/// The unconfined predicate is the one switch for everything the native shell at
/// `unrestricted` skips: interop and its appended `PATH` ride it, and so does the absence of
/// `no_new_privs` and the seccomp filter — no other level reaches either.
#[test]
fn interop_alone_marks_the_unconfined_native_command() {
    assert!(interop(Permission::Unrestricted));
    assert!(!interop(Permission::Workspace));
    assert!(!interop(Permission::Read));
}

/// The host's start gate answers the lease and the deadline before a shell can exist: a
/// readiness notice is not permission to run, and neither a lost lease nor an expired budget
/// is overridden by one.
#[tokio::test]
async fn a_setup_ready_notice_does_not_start_a_command_after_the_lease_or_deadline() {
    use tokio::io::AsyncWriteExt as _;

    async fn gate(lease: tokio::io::DuplexStream, deadline: tokio::time::Instant) -> Setup {
        let (_writer, reader) = tokio::net::unix::pipe::pipe().expect("a pipe");
        let reader = reader.into_nonblocking_fd().expect("nonblocking");
        // SAFETY: `reader` is the read end this test owns for the guard's lifetime.
        let prepared = unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(reader, tokio::io::Interest::READABLE)
        }
        .expect("registered");
        await_marker(&prepared, &mut BufReader::new(lease), deadline, SETUP_READY)
            .await
            .expect("the gate")
    }

    let (mut lease_writer, lease_reader) = tokio::io::duplex(8);
    lease_writer
        .write_all(b"x")
        .await
        .expect("a lease with a pending byte");
    drop(lease_writer);
    assert!(matches!(
        gate(
            lease_reader,
            tokio::time::Instant::now() + Duration::from_secs(1)
        )
        .await,
        Setup::Canceled
    ));

    let (_lease_writer, lease_reader) = tokio::io::duplex(8);
    assert!(matches!(
        gate(lease_reader, tokio::time::Instant::now()).await,
        Setup::TimedOut
    ));
}

/// A readiness byte on the pipe is what the gate reports ready for; the byte is checked, not
/// just its arrival.
#[tokio::test]
async fn a_setup_marker_is_read_as_ready() {
    let (marker, prepared) = tokio::net::unix::pipe::pipe().expect("a pipe");
    let mut marker = File::from(marker.into_blocking_fd().expect("blocking"));
    marker
        .write_all(&[SETUP_READY])
        .expect("write the readiness marker");
    drop(marker);
    let prepared = prepared.into_nonblocking_fd().expect("nonblocking");
    // SAFETY: `prepared` is the read end this test owns for the guard's lifetime.
    let prepared = unsafe {
        tokio::io::unix::AsyncFd::register_with_interest(prepared, tokio::io::Interest::READABLE)
    }
    .expect("registered");
    let (_lease_writer, lease_reader) = tokio::io::duplex(8);
    let setup = await_marker(
        &prepared,
        &mut BufReader::new(lease_reader),
        tokio::time::Instant::now() + Duration::from_secs(1),
        SETUP_READY,
    )
    .await
    .expect("the gate");
    assert!(matches!(setup, Setup::Ready));
}

/// The stage walk copies a regular tree into an opened workspace and refuses a link before it
/// can carry a source outside the tree the runner opened.
#[test]
fn a_stage_walk_copies_a_tree_and_refuses_a_link() {
    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    let source = base.path().join("source");
    let destination = base.path().join("destination");
    std::fs::create_dir(&source).expect("source");
    std::fs::create_dir(source.join("sub")).expect("subdirectory");
    std::fs::create_dir(&destination).expect("destination");
    std::fs::write(source.join("a.txt"), b"alpha").expect("a file");
    std::fs::write(source.join("sub/b.txt"), b"beta").expect("a nested file");
    // The source file the stage must carry as an executable: the staged copy keeps the owner's
    // execute bit, narrowed to owner-only by the workspace's rule.
    {
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::set_permissions(source.join("a.txt"), std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
    }
    let opened_destination = std::fs::File::open(&destination).expect("the destination directory");
    let scratch = Scratch {
        path: PathBuf::from(format!("{SCRATCH_ROOT}/0123456789abcdef")),
        quota_bytes: 1024 * 1024,
        create: true,
    };
    let guard = TransferGuard::without_lease(
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    );
    let entries = stage_into(
        &MountRoot::Guest(source.clone()),
        &scratch,
        &opened_destination,
        &guard,
    )
    .expect("the tree is staged");
    assert_eq!(
        entries
            .iter()
            .filter(|entry| !entry.directory)
            .map(|entry| entry.path.as_str())
            .collect::<Vec<_>>(),
        vec!["a.txt", "sub/b.txt"]
    );
    assert_eq!(
        std::fs::read(destination.join("a.txt")).expect("copied file"),
        b"alpha"
    );
    assert_eq!(
        std::fs::read(destination.join("sub/b.txt")).expect("copied nested file"),
        b"beta"
    );
    {
        use std::os::unix::fs::PermissionsExt as _;

        let mode = std::fs::metadata(destination.join("a.txt"))
            .expect("the staged file")
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(
            mode, 0o700,
            "the staged executable keeps its execute bit, owner-only"
        );
        let announced = entries
            .iter()
            .find(|entry| entry.path == "a.txt")
            .expect("the staged entry");
        assert_eq!(
            announced.mode, 0o755,
            "the manifest announces the source's mode"
        );
    }

    std::os::unix::fs::symlink(source.join("a.txt"), source.join("link")).expect("symlink");
    let second = base.path().join("second");
    std::fs::create_dir(&second).expect("second destination");
    let opened_second = std::fs::File::open(&second).expect("the second destination");
    let error = stage_into(&MountRoot::Guest(source), &scratch, &opened_second, &guard)
        .expect_err("a link is refused");
    assert!(
        format!("{error:#}").contains("not a regular file"),
        "{error:#}"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// One upload manifest entry as a test announces it, at the mode the source held.
fn upload_entry(path: &str, bytes: &[u8], directory: bool) -> subshell::TransferEntry {
    upload_entry_mode(
        path,
        bytes,
        directory,
        if directory { 0o755 } else { 0o644 },
    )
}

/// One upload manifest entry as a test announces it, at an explicit mode.
fn upload_entry_mode(
    path: &str,
    bytes: &[u8],
    directory: bool,
    mode: u32,
) -> subshell::TransferEntry {
    use sha2::Digest as _;

    subshell::TransferEntry {
        root: 0,
        path: path.to_owned(),
        len: if directory { 0 } else { bytes.len() as u64 },
        modified_secs: 0,
        modified_nanos: 0,
        digest: subshell::digest_hex(&sha2::Sha256::digest(bytes).into()),
        directory,
        mode,
    }
}

/// An upload installs the snapshot its manifest announced: a directory entry creates its
/// path, and a file entry lands with exactly the bytes its length counted, in the order the
/// manifest carried them.
#[tokio::test]
async fn an_upload_installs_the_snapshot_its_manifest_announced() {
    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    let destination = base.path().join("workspace");
    std::fs::create_dir(&destination).expect("workspace");
    let opened = std::fs::File::open(&destination).expect("the workspace directory");
    let entries = vec![
        upload_entry("a.txt", b"alpha", false),
        upload_entry("sub", b"", true),
        upload_entry("sub/b.txt", b"beta", false),
    ];
    let mut payload = Vec::new();
    payload.extend_from_slice(b"alpha");
    payload.extend_from_slice(b"beta");
    let mut lease = payload.as_slice();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    receive_upload(&mut lease, &entries, &opened, 1024 * 1024, deadline)
        .await
        .expect("the snapshot is installed");
    assert_eq!(
        std::fs::read(destination.join("a.txt")).expect("copied file"),
        b"alpha"
    );
    assert_eq!(
        std::fs::read(destination.join("sub/b.txt")).expect("copied nested file"),
        b"beta"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// An upload lands a file at its announced mode narrowed to owner-only: the owner's execute
/// bit survives the transfer into the private workspace, while group and other gain nothing
/// the source allowed them — the workspace's own rule, stated on the file itself.
#[tokio::test]
async fn an_upload_lands_a_file_at_its_announced_mode_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;

    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    let destination = base.path().join("workspace");
    std::fs::create_dir(&destination).expect("workspace");
    let opened = std::fs::File::open(&destination).expect("the workspace directory");
    // Announced as the source held it: an executable anyone could read and run.
    let entries = vec![upload_entry_mode("run.sh", b"#!/bin/sh\n", false, 0o755)];
    let mut lease = &b"#!/bin/sh\n"[..];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    receive_upload(&mut lease, &entries, &opened, 1024 * 1024, deadline)
        .await
        .expect("the snapshot is installed");
    let mode = std::fs::metadata(destination.join("run.sh"))
        .expect("the landed file")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(
        mode, 0o700,
        "the owner's bits survive, group and other do not"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// An upload refuses bytes another digest announced: what lands in the workspace is what the
/// manifest named, and a file whose hash disagrees refuses the snapshot instead of keeping a
/// copy under an entry that says otherwise.
#[tokio::test]
async fn an_upload_refuses_bytes_another_digest_announced() {
    use sha2::Digest as _;

    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    let destination = base.path().join("workspace");
    std::fs::create_dir(&destination).expect("workspace");
    let opened = std::fs::File::open(&destination).expect("the workspace directory");
    let mut entry = upload_entry("a.txt", b"alpha", false);
    entry.digest = subshell::digest_hex(&sha2::Sha256::digest(b"other").into());
    let mut lease = &b"alpha"[..];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let error = receive_upload(&mut lease, &[entry], &opened, 1024 * 1024, deadline)
        .await
        .expect_err("another digest is refused");
    assert!(
        format!("{error:#}").contains("other bytes than the digest"),
        "{error:#}"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// An upload refuses a payload that ends before its manifest did: the pipe is the host's
/// lease, so an early end is the host going away and never a short file to keep.
#[tokio::test]
async fn an_upload_refuses_a_payload_that_ends_early() {
    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    let destination = base.path().join("workspace");
    std::fs::create_dir(&destination).expect("workspace");
    let opened = std::fs::File::open(&destination).expect("the workspace directory");
    let entries = vec![upload_entry("a.txt", b"alpha", false)];
    let mut lease = &b"alp"[..];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let error = receive_upload(&mut lease, &entries, &opened, 1024 * 1024, deadline)
        .await
        .expect_err("an early end is refused");
    assert!(
        error.downcast_ref::<LeaseEnded>().is_some(),
        "an early end is the lease ending: {error:#}"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// An upload refuses a manifest that names one path twice, so no second write can reach what
/// the first entry made.
#[tokio::test]
async fn an_upload_refuses_a_path_its_manifest_named_twice() {
    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    let destination = base.path().join("workspace");
    std::fs::create_dir(&destination).expect("workspace");
    let opened = std::fs::File::open(&destination).expect("the workspace directory");
    let entries = vec![
        upload_entry("a.txt", b"alpha", false),
        upload_entry("a.txt", b"alpha", false),
    ];
    let mut payload = Vec::new();
    payload.extend_from_slice(b"alpha");
    payload.extend_from_slice(b"alpha");
    let mut lease = payload.as_slice();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let error = receive_upload(&mut lease, &entries, &opened, 1024 * 1024, deadline)
        .await
        .expect_err("a repeated path is refused");
    assert!(format!("{error:#}").contains("twice"), "{error:#}");
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// An upload is judged by its announced totals before a byte of it is read: a snapshot larger
/// than the workspace quota is refused with nothing written.
#[tokio::test]
async fn an_upload_larger_than_the_quota_is_refused_before_its_bytes() {
    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    let destination = base.path().join("workspace");
    std::fs::create_dir(&destination).expect("workspace");
    let opened = std::fs::File::open(&destination).expect("the workspace directory");
    let entries = vec![upload_entry("a.txt", b"alpha", false)];
    let mut lease = &b"alpha"[..];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let error = receive_upload(&mut lease, &entries, &opened, 4, deadline)
        .await
        .expect_err("an over-quota upload is refused");
    assert!(format!("{error:#}").contains("scratch quota"), "{error:#}");
    assert!(
        std::fs::read_dir(&destination)
            .expect("the workspace")
            .next()
            .is_none(),
        "a refused upload writes nothing"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// One copy request over one opened root, as the tests judge it.
fn copy_request(root: &std::path::Path) -> Request {
    Request {
        version: subshell::VERSION,
        op: subshell::new_op(),
        access: Permission::Workspace,
        network: crate::network::Network::None,
        working_directory: MountRoot::Guest(root.to_path_buf()),
        workspace: Vec::new(),
        readable: Vec::new(),
        timeout_ms: 5_000,
        script: String::new(),
        scratch: None,
        transfer: None,
        admit: false,
        native: None,
        windows_path: None,
    }
}

/// One typed path beneath the request's mounted root at `index`.
fn typed(root: usize, relative: &[&str]) -> subshell::ExportSource {
    subshell::ExportSource {
        root: subshell::ExportRoot::Mounted(root),
        relative: relative.iter().map(|part| (*part).to_owned()).collect(),
    }
}

/// A copy writes exactly the source's bytes under its destination name, and reports the digest
/// and size of the bytes it actually wrote.
#[test]
fn a_copy_writes_the_bytes_it_reports() {
    use sha2::Digest as _;

    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    std::fs::create_dir(base.path().join("src")).expect("source directory");
    std::fs::create_dir(base.path().join("out")).expect("destination directory");
    std::fs::write(base.path().join("src/a.txt"), b"alpha").expect("source file");
    let guard = TransferGuard::without_lease(
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    );
    let entry = copy_entry(
        &copy_request(base.path()),
        &typed(0, &["src", "a.txt"]),
        &typed(0, &["out", "a.txt"]),
        None,
        &guard,
    )
    .expect("the copy");
    assert_eq!(entry.path, "a.txt");
    assert_eq!(entry.len, 5);
    assert!(!entry.directory);
    assert_eq!(
        entry.digest,
        subshell::digest_hex(&sha2::Sha256::digest(b"alpha").into()),
        "the report holds the digest of the bytes actually written"
    );
    assert_eq!(
        std::fs::read(base.path().join("out/a.txt")).expect("the copy"),
        b"alpha"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// A copy refuses a destination name that is already taken and writes nothing: the entry that
/// was there keeps its bytes, and the refusal names the way out the host-side planner names.
#[test]
fn a_copy_refuses_a_destination_name_already_taken() {
    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    std::fs::create_dir(base.path().join("src")).expect("source directory");
    std::fs::create_dir(base.path().join("out")).expect("destination directory");
    std::fs::write(base.path().join("src/a.txt"), b"alpha").expect("source file");
    std::fs::write(base.path().join("out/a.txt"), b"original").expect("the taken name");
    let guard = TransferGuard::without_lease(
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    );
    let error = copy_entry(
        &copy_request(base.path()),
        &typed(0, &["src", "a.txt"]),
        &typed(0, &["out", "a.txt"]),
        None,
        &guard,
    )
    .expect_err("a taken name is refused");
    let message = format!("{error:#}");
    assert!(message.contains("already exists"), "{message}");
    assert!(message.contains("new name"), "{message}");
    assert_eq!(
        std::fs::read(base.path().join("out/a.txt")).expect("the taken name"),
        b"original",
        "the entry that was already there keeps its bytes"
    );
    assert_eq!(
        std::fs::read_dir(base.path().join("out"))
            .expect("the destination")
            .count(),
        1,
        "the refusal writes nothing beside the name it found"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// A copy refuses a symlink at any component of either path: no link is followed on the way to
/// the name it creates, and nothing is read through one on the way to the bytes it copies.
#[test]
fn a_copy_refuses_a_symlink_component() {
    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    std::fs::create_dir(base.path().join("src")).expect("source directory");
    std::fs::create_dir(base.path().join("out")).expect("destination directory");
    std::fs::create_dir(base.path().join("elsewhere")).expect("the link's target");
    std::fs::write(base.path().join("src/a.txt"), b"alpha").expect("source file");
    std::os::unix::fs::symlink(base.path().join("elsewhere"), base.path().join("out/link"))
        .expect("symlink");
    std::os::unix::fs::symlink(base.path().join("src"), base.path().join("srclink"))
        .expect("symlink");
    let guard = TransferGuard::without_lease(
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    );
    let error = copy_entry(
        &copy_request(base.path()),
        &typed(0, &["src", "a.txt"]),
        &typed(0, &["out", "link", "a.txt"]),
        None,
        &guard,
    )
    .expect_err("a symlink on the way to the destination is refused");
    assert!(
        format!("{error:#}").contains("not a regular file"),
        "{error:#}"
    );
    assert!(
        std::fs::read_dir(base.path().join("elsewhere"))
            .expect("the link's target")
            .next()
            .is_none(),
        "nothing is written through the link"
    );
    let error = copy_entry(
        &copy_request(base.path()),
        &typed(0, &["srclink", "a.txt"]),
        &typed(0, &["out", "a.txt"]),
        None,
        &guard,
    )
    .expect_err("a symlink on the way to the source is refused");
    assert!(
        format!("{error:#}").contains("not a regular file"),
        "{error:#}"
    );
    assert!(
        !base.path().join("out/a.txt").exists(),
        "nothing is written from a source behind a link"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// A copy whose source is missing leaves no destination behind: the name it would have taken
/// stays absent.
#[test]
fn a_missing_copy_source_leaves_no_destination() {
    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    std::fs::create_dir(base.path().join("src")).expect("source directory");
    std::fs::create_dir(base.path().join("out")).expect("destination directory");
    let guard = TransferGuard::without_lease(
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    );
    copy_entry(
        &copy_request(base.path()),
        &typed(0, &["src", "gone.txt"]),
        &typed(0, &["out", "gone.txt"]),
        None,
        &guard,
    )
    .expect_err("a missing source is refused");
    assert!(
        std::fs::read_dir(base.path().join("out"))
            .expect("the destination")
            .next()
            .is_none(),
        "a missing source leaves no destination"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// A copy that cannot finish removes the partial destination again: a source that ends before
/// the length it held, one that grew, and one that changed under the copy each fail it, and
/// the name is left exactly as the copy found it.
#[test]
fn a_failed_copy_removes_the_partial_destination() {
    use std::io::Seek as _;

    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    std::fs::create_dir(base.path().join("out")).expect("destination directory");
    let source_path = base.path().join("source.bin");
    std::fs::write(&source_path, b"alpha").expect("source file");
    let mut source = std::fs::File::open(&source_path).expect("the source file");
    let destination = std::fs::File::open(base.path().join("out")).expect("the destination");
    let name = CString::new("copy.bin").expect("a destination name");
    let before = source.metadata().expect("the source's metadata");
    let guard = TransferGuard::without_lease(
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    );
    source
        .seek(std::io::SeekFrom::Start(0))
        .expect("the source rewinds");
    let short = copy_published_file(
        &source,
        &destination,
        &name,
        before.len() + 1,
        &before,
        &guard,
    )
    .expect_err("a short source fails the copy");
    assert!(format!("{short:#}").contains("ended early"), "{short:#}");
    assert!(
        !base.path().join("out/copy.bin").exists(),
        "the partial destination is removed"
    );
    source
        .seek(std::io::SeekFrom::Start(0))
        .expect("the source rewinds");
    let grew = copy_published_file(
        &source,
        &destination,
        &name,
        before.len() - 1,
        &before,
        &guard,
    )
    .expect_err("a grown source fails the copy");
    assert!(format!("{grew:#}").contains("grew"), "{grew:#}");
    assert!(
        !base.path().join("out/copy.bin").exists(),
        "the partial destination is removed"
    );
    std::fs::write(&source_path, b"beta!").expect("a rewritten source");
    source
        .seek(std::io::SeekFrom::Start(0))
        .expect("the source rewinds");
    let changed = copy_published_file(&source, &destination, &name, before.len(), &before, &guard)
        .expect_err("a changed source fails the copy");
    assert!(format!("{changed:#}").contains("changed"), "{changed:#}");
    assert!(
        !base.path().join("out/copy.bin").exists(),
        "the partial destination is removed"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}
/// One publish stream as the host sends it: the manifest line naming the destination, then the
/// announced bytes.
async fn publish_stream(
    request: &Request,
    entry: &subshell::TransferEntry,
    bytes: &[u8],
) -> Vec<u8> {
    let mut stream = subshell::Frame::Manifest {
        op: request.op.clone(),
        roots: Vec::new(),
        entries: vec![entry.clone()],
    }
    .encode()
    .expect("the manifest encodes");
    stream.extend_from_slice(bytes);
    stream
}

/// A publish overwrites the destination with the streamed bytes at the destination's own mode:
/// an executable stays executable and a `0600` secret stays owner-only, the two failures a
/// host-side rename over UNC would commit.
#[tokio::test]
async fn a_publish_carries_the_destination_mode_across_the_rename() {
    use std::os::unix::fs::PermissionsExt as _;

    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    let request = copy_request(base.path());
    let script = base.path().join("run.sh");
    std::fs::write(&script, b"#!/bin/sh\necho old\n").expect("the script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let entry = upload_entry("run.sh", b"#!/bin/sh\necho new\n", false);
    let mut stream = publish_stream(&request, &entry, b"#!/bin/sh\necho new\n").await;
    let mut lease = stream.as_slice();
    publish_transfer(
        &mut lease,
        &request,
        &typed(0, &["run.sh"]),
        None,
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    )
    .await
    .expect("the publish");
    assert_eq!(
        std::fs::read(&script).expect("the rewritten script"),
        b"#!/bin/sh\necho new\n"
    );
    assert_eq!(
        std::fs::metadata(&script)
            .expect("the script's metadata")
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "an executable script stays executable"
    );

    let secret = base.path().join("credentials");
    std::fs::write(&secret, b"token = old\n").expect("the secret");
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let entry = upload_entry("credentials", b"token = new\n", false);
    stream = publish_stream(&request, &entry, b"token = new\n").await;
    let mut lease = stream.as_slice();
    publish_transfer(
        &mut lease,
        &request,
        &typed(0, &["credentials"]),
        None,
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    )
    .await
    .expect("the publish");
    assert_eq!(
        std::fs::metadata(&secret)
            .expect("the secret's metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "a 0600 secret must not come back world-readable"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// A publish that creates its destination lands at the umasked creation default, and no temp
/// sibling is left beside either file.
#[tokio::test]
async fn a_publish_creating_a_file_leaves_no_temp_behind() {
    use std::os::unix::fs::PermissionsExt as _;

    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    let request = copy_request(base.path());
    let fresh = base.path().join("fresh.txt");
    let entry = upload_entry("fresh.txt", b"brand new", false);
    let stream = publish_stream(&request, &entry, b"brand new").await;
    let mut lease = stream.as_slice();
    publish_transfer(
        &mut lease,
        &request,
        &typed(0, &["fresh.txt"]),
        None,
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    )
    .await
    .expect("the publish");
    assert_eq!(
        std::fs::read(&fresh).expect("the created file"),
        b"brand new"
    );
    // The runner's umask is whatever this process carries; the created file takes
    // `0666 & ~umask`, never a carried mode — there was no destination to carry one from.
    let umask = unsafe { libc::umask(0) };
    unsafe { libc::umask(umask) };
    assert_eq!(
        std::fs::metadata(&fresh)
            .expect("the created file's metadata")
            .permissions()
            .mode()
            & 0o777,
        0o666 & !(umask & 0o777),
        "a created file takes the runner's umasked default"
    );
    let leftovers: Vec<_> = std::fs::read_dir(base.path())
        .expect("the directory")
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().contains("meka-tmp"))
        .collect();
    assert!(leftovers.is_empty(), "no publish temp is left behind");
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// A publish the runner refuses — bytes another digest announced, a manifest naming another
/// destination, a directory at the destination — leaves the destination's old bytes exactly as
/// they were, and no temp beside it.
#[tokio::test]
async fn a_refused_publish_keeps_the_destination_bytes() {
    use sha2::Digest as _;

    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    let request = copy_request(base.path());
    let target = base.path().join("keep.txt");
    std::fs::write(&target, b"original").expect("the destination");

    // Bytes another digest announced: refused before the rename, old bytes intact.
    let mut entry = upload_entry("keep.txt", b"replacement", false);
    entry.digest = subshell::digest_hex(&sha2::Sha256::digest(b"other").into());
    let stream = publish_stream(&request, &entry, b"replacement").await;
    let mut lease = stream.as_slice();
    let error = publish_transfer(
        &mut lease,
        &request,
        &typed(0, &["keep.txt"]),
        None,
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    )
    .await
    .expect_err("another digest is refused");
    assert!(
        format!("{error:#}").contains("other bytes than the digest"),
        "{error:#}"
    );
    assert_eq!(
        std::fs::read(&target).expect("the destination"),
        b"original",
        "the refused publish keeps the old bytes"
    );

    // A manifest naming another destination than the request did.
    let entry = upload_entry("elsewhere.txt", b"replacement", false);
    let stream = publish_stream(&request, &entry, b"replacement").await;
    let mut lease = stream.as_slice();
    let error = publish_transfer(
        &mut lease,
        &request,
        &typed(0, &["keep.txt"]),
        None,
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    )
    .await
    .expect_err("a manifest naming another destination is refused");
    assert!(
        format!("{error:#}").contains("not the destination"),
        "{error:#}"
    );
    assert_eq!(
        std::fs::read(&target).expect("the destination"),
        b"original"
    );

    // A directory at the destination.
    std::fs::create_dir(base.path().join("adir")).expect("the directory");
    let entry = upload_entry("adir", b"replacement", false);
    let stream = publish_stream(&request, &entry, b"replacement").await;
    let mut lease = stream.as_slice();
    let error = publish_transfer(
        &mut lease,
        &request,
        &typed(0, &["adir"]),
        None,
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    )
    .await
    .expect_err("a directory destination is refused");
    assert!(
        format!("{error:#}").contains("a directory, not a file"),
        "{error:#}"
    );
    assert!(
        base.path().join("adir").is_dir(),
        "the directory is untouched"
    );
    let leftovers: Vec<_> = std::fs::read_dir(base.path())
        .expect("the directory")
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().contains("meka-tmp"))
        .collect();
    assert!(leftovers.is_empty(), "no publish temp is left behind");
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// A copy keeps the source's mode at its destination: a script exported into the guest is
/// still a script there, where the exclusive `0600` creation once took its execute bit.
#[test]
fn a_copy_keeps_the_source_mode_at_its_destination() {
    use std::os::unix::fs::PermissionsExt as _;

    let base = tempfile::tempdir_in("/var/tmp").expect("a test directory on the guest root");
    std::fs::create_dir(base.path().join("src")).expect("source directory");
    std::fs::create_dir(base.path().join("out")).expect("destination directory");
    let source = base.path().join("src/run.sh");
    std::fs::write(&source, b"#!/bin/sh\necho hi\n").expect("the source script");
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let guard = TransferGuard::without_lease(
        tokio::time::Instant::now() + std::time::Duration::from_secs(10),
    );
    copy_entry(
        &copy_request(base.path()),
        &typed(0, &["src", "run.sh"]),
        &typed(0, &["out", "run.sh"]),
        None,
        &guard,
    )
    .expect("the copy");
    assert_eq!(
        std::fs::metadata(base.path().join("out/run.sh"))
            .expect("the destination's metadata")
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "the copied script stays executable"
    );
    std::fs::remove_dir_all(base.path()).expect("cleanup");
}

/// A process that only waits, as the stand-ins below do: the victim an operator's terminal
/// shell stands for, and the background process a command leaves behind.
fn wait_forever() -> ! {
    loop {
        // SAFETY: pause takes no arguments and answers only to a caught signal.
        let _paused = unsafe { libc::pause() };
    }
}

/// Ending a command ends its process group and nothing beyond it: a same-uid process in its
/// own session, as an operator's terminal shell is, survives the teardown a guest runner
/// runs where there is no private PID namespace to sweep instead. The command leader reports
/// the background process it leaves in its group over a pipe, formatted by hand so neither
/// child allocates between fork and wait.
#[test]
fn ending_a_command_spares_processes_outside_its_group() {
    let mut descriptors = [0; 2];
    // SAFETY: descriptors is a two-element array the call fills on success.
    assert_eq!(
        unsafe { libc::pipe(descriptors.as_mut_ptr()) },
        0,
        "the report pipe"
    );
    let (report_read, report_write) = (descriptors[0], descriptors[1]);
    // SAFETY: fork has no preconditions; only async-signal-safe calls follow in the child.
    let unrelated = unsafe { libc::fork() };
    assert!(
        unrelated >= 0,
        "fork the unrelated process: {}",
        io::Error::last_os_error()
    );
    if unrelated == 0 {
        // SAFETY: setsid has no precondition here beyond this child not leading a group
        // already, which a freshly forked child never does.
        unsafe {
            libc::setsid();
        }
        wait_forever();
    }
    // SAFETY: fork has no preconditions; only async-signal-safe calls follow in the child.
    let leader = unsafe { libc::fork() };
    assert!(
        leader >= 0,
        "fork the command leader: {}",
        io::Error::last_os_error()
    );
    if leader == 0 {
        // SAFETY: setpgid, fork, write and pause are async-signal-safe; the digits are
        // formatted into a stack buffer because nothing may allocate after this fork.
        unsafe {
            libc::setpgid(0, 0);
            let background = libc::fork();
            if background == 0 {
                wait_forever();
            }
            let mut digits = [0u8; 16];
            let mut value = background;
            let mut count = 0;
            while value > 0 {
                digits[count] = b'0' + (value % 10) as u8;
                count += 1;
                value /= 10;
            }
            digits[..count].reverse();
            libc::write(report_write, digits.as_ptr().cast(), count);
            wait_forever();
        }
    }
    // SAFETY: report_write is this process's own descriptor; both children hold theirs
    // still, so one read returns the reported digits.
    unsafe {
        libc::close(report_write);
    }
    let mut report = [0u8; 16];
    // SAFETY: the buffer is initialized and the descriptor is the pipe's read end.
    let read = unsafe { libc::read(report_read, report.as_mut_ptr().cast(), report.len()) };
    assert!(read > 0, "the leader reports its background process");
    let background = report[..read as usize]
        .iter()
        .fold(0, |pid: i32, digit| pid * 10 + i32::from(digit - b'0'));
    // The command's own teardown, as the runner runs it at a command's end.
    end_command_processes(leader);
    // The background process dies with its group; poll its absence within a bounded wait.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        // SAFETY: signal 0 asks after a process this uid owns; ESRCH says it is gone.
        let answered = unsafe { libc::kill(background, 0) };
        if answered == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the background process outlived its command's teardown"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // The unrelated process survives or not: a killed child still answers signal 0 while it
    // waits unreaped, so ask with waitpid, which reports an exit whether or not it is reaped.
    let mut status = 0;
    // SAFETY: the status buffer is initialized and unrelated is this test's own child.
    let waited = unsafe { libc::waitpid(unrelated, &mut status, libc::WNOHANG) };
    assert_eq!(
        waited, 0,
        "a process outside the command's group survives its teardown"
    );
    // Cleanup: kill the survivor, then reap both children this test forked.
    // SAFETY: unrelated is this test's own forked child, still waiting.
    unsafe {
        libc::kill(unrelated, libc::SIGKILL);
    }
    for child in [unrelated, leader] {
        // SAFETY: the status buffer is initialized and each child is this test's own.
        let mut status = 0;
        loop {
            let waited = unsafe { libc::waitpid(child, &mut status, 0) };
            if waited == child {
                break;
            }
            if waited == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }
    // SAFETY: the read descriptor is this test's own and is closed exactly once here.
    unsafe {
        libc::close(report_read);
    }
}

/// The environment a guest command starts from names this uid and carries a PATH: the login
/// variables are derived from the passwd entry for the runner's uid, because the bootstrap's
/// empty environment contributes nothing a command could be trusted to keep.
#[test]
fn the_guest_login_environment_names_this_uid_and_a_path() {
    let environment = guest_login_environment();
    let get = |name: &str| {
        environment
            .iter()
            .find(|(variable, _)| variable == name)
            .map(|(_, value)| value.as_str())
    };
    assert!(
        get("PATH").is_some_and(|path| path.starts_with('/')),
        "a usable PATH: {environment:?}"
    );
    if let Some(home) = get("HOME") {
        assert!(
            home.starts_with('/'),
            "a home directory is absolute: {home}"
        );
    }
    assert_eq!(
        get("USER"),
        get("LOGNAME"),
        "both name the account: {environment:?}"
    );
    if let Some(shell) = get("SHELL") {
        assert!(shell.starts_with('/'), "a login shell is a path: {shell}");
    }
}
