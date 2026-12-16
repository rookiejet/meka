//! Subshell handle and target tests, split out of `subshell.rs` beside the module they read.
use std::path::Path;

use super::*;

fn root(path: &str) -> WslDirectory {
    WslDirectory::from_run_directory(Path::new(path))
        .unwrap()
        .unwrap()
}

fn from_grants(
    distribution: &str,
    runner: &str,
    workspace: &[WslDirectory],
    readable: &[WslDirectory],
    windows_workspace: &[String],
) -> Result<Target> {
    let directories = crate::paths::Directories::new(None, None);
    Target::from_grants(
        distribution,
        runner,
        workspace,
        readable,
        windows_workspace,
        &directories,
    )
}

fn target(workspace: &[WslDirectory], readable: &[WslDirectory]) -> Result<Target> {
    from_grants("Test Linux", DEFAULT_RUNNER, workspace, readable, &[])
}

#[test]
fn guest_selections_cannot_widen_or_reclassify_cli_grants() {
    let target = target(&[root(r"\\wsl.localhost\Test Linux\home\Project")], &[
        root(r"\\wsl$\Test Linux\home\Reference"),
    ])
    .unwrap();
    let selection = |cwd: &str| Selection {
        working_directory: cwd.into(),
        workspace: Vec::new(),
        readable: Vec::new(),
        read_only: false,
        timeout_ms: 1000,
        command: "pwd".into(),
        network: crate::config::Network::None,
        scratch: None,
        transfer: None,
    };
    for path in ["/home/project", "/home", "/home/Project/subdir"] {
        assert!(
            target
                .request(selection(path), Permission::Unrestricted)
                .is_err(),
            "{path}"
        );
    }
    assert!(
        target
            .request(
                Selection {
                    workspace: vec!["/home/Reference".into()],
                    ..selection("/home/Project")
                },
                Permission::Workspace
            )
            .is_err()
    );
    assert!(
        target
            .request(
                Selection {
                    readable: vec!["/home/Outside".into()],
                    ..selection("/home/Project")
                },
                Permission::Workspace
            )
            .is_err()
    );
    assert!(
        target
            .request(selection("/home/Project"), Permission::None)
            .is_err()
    );
    for (cwd, permission, read_only, expected) in [
        ("/home/Project", Permission::Read, false, Permission::Read),
        (
            "/home/Project",
            Permission::Unrestricted,
            false,
            Permission::Workspace,
        ),
        (
            "/home/Project",
            Permission::Workspace,
            true,
            Permission::Read,
        ),
        (
            "/home/Reference",
            Permission::Workspace,
            false,
            Permission::Read,
        ),
    ] {
        let (request, _proofs) = target
            .request(
                Selection {
                    read_only,
                    ..selection(cwd)
                },
                permission,
            )
            .unwrap();
        assert_eq!(request.access, expected);
        assert!(request.workspace.is_empty() && request.readable.is_empty());
    }
}

/// A scratch selection is the request's own workspace: the wire carries the staged path and
/// its quota, no additional mounts ride along, and the call is pinned to workspace access.
#[test]
fn a_scratch_selection_becomes_the_requests_own_workspace() {
    let target = target(&[root(r"\\wsl.localhost\Test Linux\home\Project")], &[]).unwrap();
    let scratch_path = format!("{SCRATCH_ROOT}/0123456789abcdef");
    let selection = |scratch: Option<ScratchSelection>| Selection {
        working_directory: scratch_path.clone(),
        workspace: Vec::new(),
        readable: Vec::new(),
        read_only: false,
        timeout_ms: 1000,
        command: "pwd".into(),
        network: crate::config::Network::None,
        scratch,
        transfer: None,
    };
    let staged = ScratchSelection {
        path: scratch_path.clone(),
        quota_bytes: 1024 * 1024,
        create: true,
    };
    let (request, _proofs) = target
        .request(selection(Some(staged)), Permission::Unrestricted)
        .unwrap();
    assert_eq!(request.access, Permission::Workspace);
    let scratch = request.scratch.as_ref().unwrap();
    assert_eq!(
        scratch.path,
        std::path::Path::new(&scratch_path),
        "the wire carries the staged path"
    );
    assert_eq!(scratch.quota_bytes, 1024 * 1024);
    assert!(scratch.create);

    let error = target
        .request(
            Selection {
                workspace: vec!["/home/Project".into()],
                ..selection(Some(ScratchSelection {
                    path: scratch_path.clone(),
                    quota_bytes: 1024 * 1024,
                    create: false,
                }))
            },
            Permission::Workspace,
        )
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("no additional workspace mounts"),
        "{error:#}"
    );

    let error = target
        .request(
            selection(Some(ScratchSelection {
                path: scratch_path.clone(),
                quota_bytes: 1024 * 1024,
                create: false,
            })),
            Permission::Read,
        )
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("a scratch workspace requires workspace access"),
        "{error:#}"
    );
}

#[test]
fn guest_grants_cannot_mix_distros_contain_the_runner_or_overlap() {
    for (path, expected) in [
        (
            r"\\wsl$\Wrong distro\home\Project",
            "not in the configured distribution",
        ),
        (
            r"\\wsl$\Test Linux\usr\local",
            "contains the trusted runner",
        ),
        (
            r"\\wsl$\Test Linux\home\Project\Child",
            "overlapping WSL directory grant",
        ),
    ] {
        let error = target(&[root(r"\\wsl.localhost\Test Linux\home\Project")], &[
            root(path),
        ])
        .expect_err("invalid scope");
        assert!(error.to_string().contains(expected), "{error}");
    }
}

fn pinned_target() -> Arc<Target> {
    Arc::new(target(&[root(r"\\wsl.localhost\Test Linux\home\Project")], &[]).unwrap())
}

fn handle(target: &Arc<Target>) -> Handle {
    Handle::new(
        Arc::clone(target),
        None,
        "/home/Project".into(),
        Vec::new(),
        Vec::new(),
        false,
        crate::config::Network::Host,
    )
}

/// A call runs at the session's level now, in both directions: a rise widens the mounts of an
/// open handle and a drop narrows them at once, so the scope's "Access: the session's level"
/// is what a call meets. Only `read_only` holds the mounts below the session.
#[test]
fn a_handle_mounts_at_the_session_level_now() {
    let target = pinned_target();
    let opened = handle(&target);
    let (request, _proofs) = opened
        .request(
            "pwd".into(),
            1000,
            Permission::Workspace,
            crate::config::Network::Host,
        )
        .unwrap();
    assert_eq!(
        request.access,
        Permission::Workspace,
        "a rise after the open mounts writable"
    );
    let (request, _proofs) = opened
        .request(
            "pwd".into(),
            1000,
            Permission::Read,
            crate::config::Network::Host,
        )
        .unwrap();
    assert_eq!(
        request.access,
        Permission::Read,
        "a drop narrows an open handle at once"
    );
    let read_only = Handle::new(
        Arc::clone(&target),
        None,
        "/home/Project".into(),
        Vec::new(),
        Vec::new(),
        true,
        crate::config::Network::Host,
    );
    let (request, _proofs) = read_only
        .request(
            "pwd".into(),
            1000,
            Permission::Unrestricted,
            crate::config::Network::Host,
        )
        .unwrap();
    assert_eq!(
        request.access,
        Permission::Read,
        "`read_only` holds the mounts below the session"
    );
}

/// The guest holds the session's network setting narrowed the way Bubblewrap holds it: `host`
/// stays open, `remote` and `none` both run cut off. A handle runs at the narrower of the
/// setting it was opened under and the session's current one, so neither side can widen it.
#[test]
fn a_handle_runs_at_the_narrower_network_setting() {
    use crate::config::Network;

    assert_eq!(Target::guest_network(Network::Host), Network::Host);
    assert_eq!(Target::guest_network(Network::Remote), Network::None);
    assert_eq!(Target::guest_network(Network::None), Network::None);

    let target = pinned_target();
    let open = handle(&target);
    let (request, _proofs) = open
        .request("pwd".into(), 1000, Permission::Workspace, Network::Host)
        .unwrap();
    assert_eq!(request.network, Network::Host, "opened and held open");
    let (request, _proofs) = open
        .request(
            "pwd".into(),
            1000,
            Permission::Workspace,
            Target::guest_network(Network::Remote),
        )
        .unwrap();
    assert_eq!(
        request.network,
        Network::None,
        "a session narrowed since the open narrows the handle with it"
    );

    let shut = Handle::new(
        Arc::clone(&target),
        None,
        "/home/Project".into(),
        Vec::new(),
        Vec::new(),
        false,
        Network::None,
    );
    let (request, _proofs) = shut
        .request("pwd".into(), 1000, Permission::Workspace, Network::Host)
        .unwrap();
    assert_eq!(
        request.network,
        Network::None,
        "a handle opened cut off never gains the network"
    );
}

/// Authority is re-admitted when it is used: a scope the grants never admitted must be refused
/// by the request path even if something bypassed the check at open.
#[test]
fn a_handle_re_admits_its_scope_at_every_use() {
    let target = pinned_target();
    let smuggled = Handle::new(
        Arc::clone(&target),
        None,
        "/home/Outside".into(),
        Vec::new(),
        Vec::new(),
        false,
        crate::config::Network::Host,
    );
    assert!(
        smuggled
            .request(
                "pwd".into(),
                1000,
                Permission::Workspace,
                crate::config::Network::Host,
            )
            .is_err(),
        "a pinned scope outside the CLI grants must not run"
    );
}

/// Handles are addressed by name within the session that opened them, stop their work on
/// close, and release their name.
#[test]
fn handles_are_addressed_by_name_within_the_session_that_opened_them() {
    let target = pinned_target();
    let handles = Handles::default();
    let one = uuid::Uuid::from_u128(1);
    let two = uuid::Uuid::from_u128(2);
    let open = |session: Option<uuid::Uuid>, name: &str| {
        handles.open(
            session,
            name,
            Handle::new(
                Arc::clone(&target),
                session,
                "/home/Project".into(),
                Vec::new(),
                Vec::new(),
                false,
                crate::config::Network::Host,
            ),
        )
    };
    let work = open(Some(one), "work").unwrap();
    for bad in ["", "-work", "work space", "w/ork", &"x".repeat(65)] {
        assert!(open(Some(one), bad).is_err(), "{bad:?} must be refused");
    }
    assert!(
        open(Some(one), "work").is_err(),
        "a name already open in the session must not be taken twice"
    );
    assert!(
        handles.get(Some(two), "work").is_err(),
        "another session must not reach the handle"
    );
    assert!(handles.close(Some(two), "work").is_err());
    assert!(work.admits_path("/home/Project/build/out.bin"));
    assert!(!work.admits_path("/home/Projector/secret"));
    {
        let _outstanding = work.begin().expect("an open handle admits work");
        assert_eq!(work.outstanding(), 1);
    }
    assert_eq!(work.outstanding(), 0);
    let closed = handles.close(Some(one), "work").unwrap();
    assert!(closed.cancelled().is_cancelled());
    assert!(
        closed.begin().is_err(),
        "a handle taken out of the registry admits no new work"
    );
    assert!(handles.get(Some(one), "work").is_err());
    assert!(
        open(Some(one), "work").is_ok(),
        "a closed name must be reusable"
    );
}

/// A Windows-backed grant is refused when it overlaps another, compared with Windows
/// semantics so `C:\src` and `c:\SRC` name the same directory.
#[test]
fn windows_grants_cannot_overlap_case_insensitively() {
    let error = from_grants("Test Linux", DEFAULT_RUNNER, &[], &[], &[
        r"C:\src".into(),
        r"c:\SRC\child".into(),
    ])
    .expect_err("overlapping Windows grants");
    assert!(
        error
            .to_string()
            .contains("overlapping WSL directory grant"),
        "{error}"
    );
}

/// A Windows-backed grant must be a normalized drive-absolute path.
#[test]
fn windows_grants_must_be_normalized_drive_absolute() {
    for bad in [
        r"C:relative",
        r"\\server\share",
        r"C:\has\..\dot",
        r"C:\trailing\",
    ] {
        let error = from_grants("Test Linux", DEFAULT_RUNNER, &[], &[], &[bad.into()])
            .expect_err("invalid Windows grant");
        assert!(
            error
                .to_string()
                .contains("must be a normalized drive-absolute path"),
            "{bad:?}: {error}"
        );
    }
}

/// A Windows-backed grant at or under Meka's own directory is refused; one that merely
/// contains it is admitted with the contained directory masked, the same rule the native
/// sandboxes apply to a root at `$HOME`. A drive root is refused before any proof could
/// claim it.
#[test]
fn windows_grants_at_or_under_private_directories_are_refused() {
    let temp = std::env::temp_dir().join(format!("meka-private-{}", uuid::Uuid::new_v4().simple()));
    let private = temp.join("private");
    std::fs::create_dir_all(private.join("child")).unwrap();
    let sibling = temp.join("sibling");
    std::fs::create_dir_all(&sibling).unwrap();
    let canonical =
        |path: &std::path::Path| crate::fs::strip_verbatim(std::fs::canonicalize(path).unwrap());
    let (private, root, sibling) = (canonical(&private), canonical(&temp), canonical(&sibling));
    let private_text = private.to_string_lossy().to_string();
    let root_text = root.to_string_lossy().to_string();

    for grant in [private_text.clone(), format!("{private_text}\\child")] {
        let error = admit_windows_grant(&grant, std::slice::from_ref(&private))
            .expect_err("a grant inside a private directory");
        assert!(
            error
                .to_string()
                .contains("is inside Meka's private directory"),
            "{grant}: {error}"
        );
    }
    let error = admit_windows_grant(r"C:\", &[]).expect_err("a drive root");
    assert!(
        error.to_string().contains("cannot be a drive root"),
        "{error}"
    );
    let (admitted, masks) = admit_windows_grant(&root_text, std::slice::from_ref(&private))
        .expect("a grant containing a private directory is admitted");
    assert_eq!(admitted, root, "the canonical grant is returned");
    assert_eq!(
        masks,
        vec![vec!["private".to_string()]],
        "the contained private directory becomes a mask"
    );
    assert_eq!(
        admit_windows_grant(&sibling.to_string_lossy(), &[private]).unwrap(),
        (sibling, Vec::new()),
        "a grant beside the private directory is fine and unmasked"
    );
    std::fs::remove_dir_all(&temp).unwrap();
}

/// A request carrying a Windows-backed mount pins the directory's file identity without
/// writing anything into it; the guard holds the pin and releases it when the call is done.
#[test]
fn a_windows_mount_pins_the_identity_without_writing() {
    use std::os::windows::fs::OpenOptionsExt as _;

    let temp =
        std::env::temp_dir().join(format!("meka-proof-test-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&temp).unwrap();
    let grant = temp.to_string_lossy().to_string();
    let target = from_grants(
        "Test Linux",
        DEFAULT_RUNNER,
        &[],
        &[],
        std::slice::from_ref(&grant),
    )
    .unwrap();
    let (request, identities) = target
        .request(
            Selection {
                working_directory: grant.clone(),
                workspace: Vec::new(),
                readable: Vec::new(),
                read_only: false,
                timeout_ms: 1000,
                command: "pwd".into(),
                network: crate::config::Network::None,
                scratch: None,
                transfer: None,
            },
            Permission::Workspace,
        )
        .unwrap();
    let (file_index, roots) = match &request.working_directory {
        MountRoot::Windows(win) => {
            assert!(
                !win.roots.is_empty()
                    && win
                        .roots
                        .iter()
                        .all(|r| r.file_index != 0 || r.file_index_high != 0),
                "the mount travels its whole identity chain: {:?}",
                win.roots
            );
            (win.file_index, win.roots.clone())
        }
        _ => panic!("expected a Windows mount"),
    };
    let pinned = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS)
        .open(&temp)
        .expect("open the granted directory");
    let (_, expected) = crate::fs::file_identity(&pinned).expect("the directory's identity");
    assert_eq!(file_index, expected, "the wire carries the pinned identity");
    let root_pinned = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS)
        .open(&roots[0].windows)
        .expect("open the chain's shallowest root");
    let (_, root_expected) = crate::fs::file_identity(&root_pinned).expect("the root's identity");
    assert_eq!(
        roots[0].file_index, root_expected,
        "the chain carries the drive root's identity"
    );
    let names = std::fs::read_dir(&temp)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert!(
        names.is_empty(),
        "proving the mount must not write into the grant: {names:?}"
    );
    drop(identities);
    assert!(temp.exists(), "the guard releases the pin, not the grant");
    std::fs::remove_dir_all(&temp).unwrap();
}

/// The guard pins every ancestor of the grant, not the grant alone: while the call stands,
/// no rename can move an ancestor out from under the identity chain and no deletion can take
/// the chain apart. Once the guard is released, both go through.
#[test]
fn a_windows_mount_pins_the_whole_chain_while_the_call_stands() {
    let temp =
        std::env::temp_dir().join(format!("meka-chain-test-{}", uuid::Uuid::new_v4().simple()));
    let work = temp.join("work");
    let grant = work.join("grant");
    std::fs::create_dir_all(&grant).unwrap();
    let spelled = grant.to_string_lossy().to_string();
    let target = from_grants(
        "Test Linux",
        DEFAULT_RUNNER,
        &[],
        &[],
        std::slice::from_ref(&spelled),
    )
    .unwrap();
    let (_request, identities) = target
        .request(
            Selection {
                working_directory: spelled,
                workspace: Vec::new(),
                readable: Vec::new(),
                read_only: false,
                timeout_ms: 1000,
                command: "pwd".into(),
                network: crate::config::Network::None,
                scratch: None,
                transfer: None,
            },
            Permission::Workspace,
        )
        .unwrap();
    let moved = temp.join("work2");
    assert!(
        std::fs::rename(&work, &moved).is_err(),
        "a pinned ancestor cannot be renamed while the call stands"
    );
    assert!(
        std::fs::remove_dir_all(&work).is_err(),
        "a pinned chain cannot be deleted out from under the call"
    );
    assert!(
        grant.exists(),
        "the refused deletions leave the grant in place"
    );
    drop(identities);
    std::fs::rename(&work, &moved).expect("the guard releases the ancestors");
    std::fs::remove_dir_all(&temp).unwrap();
}

/// A Windows-backed mount is admitted at `read` too, pinned the same way; its mounts are
/// read-only there, which the runner's mount flags enforce rather than this request.
#[test]
fn a_windows_mount_is_admitted_at_read_level() {
    let temp =
        std::env::temp_dir().join(format!("meka-proof-read-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&temp).unwrap();
    let grant = temp.to_string_lossy().to_string();
    let target = from_grants(
        "Test Linux",
        DEFAULT_RUNNER,
        &[],
        &[],
        std::slice::from_ref(&grant),
    )
    .unwrap();
    let (request, identities) = target
        .request(
            Selection {
                working_directory: grant.clone(),
                workspace: Vec::new(),
                readable: Vec::new(),
                read_only: false,
                timeout_ms: 1000,
                command: "pwd".into(),
                network: crate::config::Network::None,
                scratch: None,
                transfer: None,
            },
            Permission::Read,
        )
        .expect("read-level Windows mount");
    assert!(
        matches!(
            &request.working_directory,
            MountRoot::Windows(win)
                if (win.file_index != 0 || win.file_index_high != 0) && !win.roots.is_empty()
        ),
        "the mount travels with its pinned identity chain"
    );
    drop(identities);
    std::fs::remove_dir_all(&temp).unwrap();
}

/// The wire shape check refuses a missing identity, a root chain that is not the target's
/// ancestors, or a bad Windows path before the request travels.
#[test]
fn validate_shape_refuses_a_bad_identity_or_windows_path() {
    let chain = vec![WindowsIdentity {
        windows: r"C:\".into(),
        file_index: 2,
        file_index_high: 0,
    }];
    let bad_identity = MountRoot::Windows(WindowsRoot {
        windows: r"C:\src".into(),
        file_index: 0,
        file_index_high: 0,
        roots: chain.clone(),
        masks: Vec::new(),
    });
    assert!(bad_identity.validate_shape().is_err());
    // A ReFS identity whose low half is zero is not the "no identity" placeholder: only the
    // pair `(0, 0)` is.
    let zero_low = MountRoot::Windows(WindowsRoot {
        windows: r"C:\src".into(),
        file_index: 0,
        file_index_high: 9,
        roots: chain.clone(),
        masks: Vec::new(),
    });
    assert!(zero_low.validate_shape().is_ok());
    let bad_root = MountRoot::Windows(WindowsRoot {
        windows: r"C:\src".into(),
        file_index: 1,
        file_index_high: 0,
        roots: vec![WindowsIdentity {
            windows: r"C:\src".into(),
            file_index: 2,
            file_index_high: 0,
        }],
        masks: Vec::new(),
    });
    assert!(
        bad_root.validate_shape().is_err(),
        "a root identity naming the target itself is no ancestor"
    );
    let bad_path = MountRoot::Windows(WindowsRoot {
        windows: r"C:\has\..\dot".into(),
        file_index: 1,
        file_index_high: 0,
        roots: chain.clone(),
        masks: Vec::new(),
    });
    assert!(bad_path.validate_shape().is_err());
    let bad_mask = MountRoot::Windows(WindowsRoot {
        windows: r"C:\src".into(),
        file_index: 1,
        file_index_high: 0,
        roots: chain.clone(),
        masks: vec![vec!["ok".into(), "..".into()]],
    });
    assert!(bad_mask.validate_shape().is_err());
    let good = MountRoot::Windows(WindowsRoot {
        windows: r"C:\src".into(),
        file_index: 1,
        file_index_high: 0,
        roots: chain,
        masks: vec![vec!["AppData".into(), "Roaming".into(), "meka".into()]],
    });
    assert!(good.validate_shape().is_ok());
}

/// A native confinement root is judged as guest text, so a POSIX root validates on a Windows
/// host, where the host's own absolute-path rule would refuse it for carrying no drive prefix.
/// A relative root, a `..` climb, a `.` step, an empty component and a Windows spelling all
/// refuse, on every host.
#[test]
fn a_native_confinement_root_is_judged_as_guest_text() {
    let command = |writable: &[&str]| NativeCommand {
        backend: None,
        writable: writable.iter().map(PathBuf::from).collect(),
        readable: None,
    };
    assert!(
        command(&["/home/dev/project"]).validate().is_ok(),
        "a normalized guest path is a root on every host"
    );
    assert!(
        command(&["/"]).validate().is_err(),
        "the guest root itself has no normalized spelling: its split yields an empty component"
    );
    assert!(
        command(&["/home/dev/project"]).validate().is_ok_and(|()| {
            NativeCommand {
                backend: None,
                writable: Vec::new(),
                readable: Some(vec![PathBuf::from("/home/dev/project")]),
            }
            .validate()
            .is_ok()
        }),
        "a readable root is judged the same way"
    );
    for root in [
        "home/dev",
        "/home/../etc",
        "/home/./dev",
        "/home//dev",
        r"C:\work",
    ] {
        assert!(
            command(&[root]).validate().is_err(),
            "{root:?} is no guest root"
        );
    }
}

/// The host's Windows `Path` travels only on the native request at `unrestricted`: that is
/// the level whose command may reach Windows executables at all, so it is the one that may
/// carry the directories they resolve through. A confined native request and every managed
/// request refuse it, and the value itself is bounded before it travels.
#[test]
fn a_windows_path_rides_only_on_an_unrestricted_native_request() {
    let native = |access| Request {
        version: VERSION,
        op: new_op(),
        access,
        network: crate::network::Network::Host,
        working_directory: MountRoot::Guest("/home/dev/project".into()),
        workspace: Vec::new(),
        readable: Vec::new(),
        timeout_ms: 1000,
        script: "pwd".into(),
        scratch: None,
        transfer: None,
        admit: false,
        native: Some(NativeCommand {
            backend: None,
            writable: Vec::new(),
            readable: None,
        }),
        windows_path: Some(r"C:\Windows\system32;C:\Windows".into()),
    };
    assert!(
        native(Permission::Unrestricted).validate().is_ok(),
        "the unconfined native command carries the appended directories"
    );
    assert!(
        native(Permission::Workspace).validate().is_err(),
        "a confined native command never resolves Windows executables"
    );
    assert!(
        native(Permission::Read).validate().is_err(),
        "nor does a read-only one"
    );
    let mut managed = native(Permission::Unrestricted);
    managed.native = None;
    managed.access = Permission::Workspace;
    assert!(
        managed.validate().is_err(),
        "a managed request never carries it, at any level it may run at"
    );
    let mut oversized = native(Permission::Unrestricted);
    oversized.windows_path = Some("C:\\x".repeat(MAX_WINDOWS_PATH_BYTES));
    assert!(
        oversized.validate().is_err(),
        "a Path past the wire bound is refused, not truncated"
    );
    let mut crowded = native(Permission::Unrestricted);
    crowded.windows_path = Some(
        (0..=MAX_WINDOWS_PATH_ENTRIES)
            .map(|index| format!(r"C:\dir{index}"))
            .collect::<Vec<_>>()
            .join(";"),
    );
    assert!(
        crowded.validate().is_err(),
        "entries past the wire bound refuse the path as a whole"
    );
}

/// A mask covers its own path and everything beneath it, matched the way Windows names a
/// tree, and nothing beside, above or merely adjacent to it.
#[test]
fn a_mask_covers_only_itself_and_what_is_beneath_it() {
    let at = |parts: &[&str]| parts.iter().map(|part| (*part).to_string()).collect();
    let mask = vec![at(&["AppData", "Roaming", "meka"])];
    assert!(mask_covers(&mask, &at(&["AppData", "Roaming", "meka"])));
    assert!(mask_covers(
        &mask,
        &at(&["appdata", "ROAMING", "meka", "meka.db"])
    ));
    assert!(!mask_covers(&mask, &at(&["AppData", "Roaming"])));
    assert!(!mask_covers(&mask, &at(&["AppData", "Roaming", "mekax"])));
    assert!(!mask_covers(&mask, &at(&["other", "Roaming", "meka"])));
}

/// The typed directory-admission request is its own shape: one candidate guest directory, and
/// nothing else riding it: no script, no mounts, no transfer, no scratch.
#[cfg(windows)]
#[test]
fn a_directory_admission_request_carries_only_its_candidate() {
    let target =
        target(&[root(r"\\wsl.localhost\Test Linux\home\dev\project")], &[]).expect("target");
    let request = target
        .admission_request("/home/dev/project", Duration::from_secs(20))
        .expect("request");
    assert!(request.admit);
    assert!(matches!(
        &request.working_directory,
        MountRoot::Guest(path) if path == std::path::Path::new("/home/dev/project")
    ));
    assert!(request.script.is_empty());
    assert!(request.workspace.is_empty() && request.readable.is_empty());
    assert!(request.transfer.is_none() && request.scratch.is_none());
    request.validate().expect("valid shape");
    // The candidate must be one of the target's workspace grants: a preflight proves nothing
    // about a directory outside the scope the session would run under.
    assert!(
        target
            .admission_request("/home/other", Duration::from_secs(20))
            .is_err()
    );
}

/// What a directory-admission request refuses to carry, stated on the wire both sides judge.
#[cfg(windows)]
#[test]
fn a_directory_admission_request_refuses_a_rider() {
    let target =
        target(&[root(r"\\wsl.localhost\Test Linux\home\dev\project")], &[]).expect("target");
    let mut request = target
        .admission_request("/home/dev/project", Duration::from_secs(20))
        .expect("request");
    request.transfer = Some(Transfer::Upload);
    assert!(
        request.validate().is_err(),
        "no transfer rides an admission"
    );
    let mut request = target
        .admission_request("/home/dev/project", Duration::from_secs(20))
        .expect("request");
    request.script = ":".to_string();
    assert!(request.validate().is_err(), "an admission runs no script");
}

/// One request around a transfer, so each shape is judged the way the wire judges it.
fn transfer_request(transfer: Transfer, scratch: Option<Scratch>, script: &str) -> Request {
    let working_directory = match &scratch {
        Some(scratch) => MountRoot::Guest(scratch.path.clone()),
        None => MountRoot::Guest("/home/project".into()),
    };
    Request {
        version: VERSION,
        op: new_op(),
        access: Permission::Workspace,
        network: crate::config::Network::None,
        working_directory,
        workspace: Vec::new(),
        readable: Vec::new(),
        timeout_ms: 1000,
        script: script.to_owned(),
        scratch,
        transfer: Some(transfer),
        admit: false,
        native: None,
        windows_path: None,
    }
}

fn stage_scratch() -> Scratch {
    Scratch {
        path: format!("{SCRATCH_ROOT}/0123456789abcdef").into(),
        quota_bytes: 1024 * 1024,
        create: true,
    }
}

/// A transfer is its own request shape: no script, workspace access, and the scratch workspace
/// each kind needs. The command rules still hold for a request with no transfer.
#[test]
fn transfer_requests_carry_their_own_shape() {
    let stage = transfer_request(
        Transfer::Stage {
            source: MountRoot::Guest("/home/project".into()),
        },
        Some(stage_scratch()),
        "",
    );
    assert!(stage.validate().is_ok(), "{:?}", stage.validate());
    // The execute rules still refuse an empty script when no transfer is asked for.
    let mut command = transfer_request(
        Transfer::Stage {
            source: MountRoot::Guest("/home/project".into()),
        },
        Some(stage_scratch()),
        "",
    );
    command.transfer = None;
    assert!(command.validate().is_err());
    // A transfer carries no script at all.
    let mut with_script = stage;
    with_script.script = "echo hi".into();
    assert!(with_script.validate().is_err());

    // A stage must create its workspace and must name one.
    let mut existing = transfer_request(
        Transfer::Stage {
            source: MountRoot::Guest("/home/project".into()),
        },
        Some(Scratch {
            create: false,
            ..stage_scratch()
        }),
        "",
    );
    assert!(existing.validate().is_err());
    existing.scratch = None;
    assert!(existing.validate().is_err());

    // A removal names an existing workspace and needs no workspace access.
    let removal = transfer_request(
        Transfer::RemoveScratch,
        Some(Scratch {
            create: false,
            ..stage_scratch()
        }),
        "",
    );
    assert!(removal.validate().is_ok());
    let mut read_level = removal;
    read_level.access = Permission::Read;
    assert!(
        read_level.validate().is_ok(),
        "a removal may run at read level"
    );
    let mut creating = read_level;
    creating.scratch = Some(stage_scratch());
    assert!(creating.validate().is_err());
    let mut no_scratch = transfer_request(Transfer::RemoveScratch, None, "");
    assert!(no_scratch.validate().is_err());
    let scratch = Scratch {
        create: false,
        ..stage_scratch()
    };
    no_scratch.working_directory = MountRoot::Guest(scratch.path.clone());
    no_scratch.scratch = Some(scratch);
    assert!(no_scratch.validate().is_ok());
}

/// An upload is a transfer kind of its own: the shape it travels with is its kind alone, and
/// the workspace it installs into is the one its request creates.
#[test]
fn an_upload_names_the_workspace_and_travels_with_nothing_else() {
    let upload: Transfer = serde_json::from_str(r#"{"kind":"upload"}"#).expect("the shape");
    assert!(matches!(upload, Transfer::Upload));
    assert_eq!(
        serde_json::to_value(&Transfer::Upload).expect("encoded"),
        serde_json::json!({"kind": "upload"})
    );
    // A field the receiving side does not understand is never silently dropped.
    assert!(serde_json::from_str::<Transfer>(r#"{"kind":"upload","source":"/home"}"#).is_err());
    let creating = transfer_request(Transfer::Upload, Some(stage_scratch()), "");
    assert!(creating.validate().is_ok(), "{:?}", creating.validate());
    let mut existing = transfer_request(
        Transfer::Upload,
        Some(Scratch {
            create: false,
            ..stage_scratch()
        }),
        "",
    );
    assert!(existing.validate().is_err());
    existing.scratch = None;
    assert!(existing.validate().is_err());
}

/// An export names typed roots of its own request and validated components beneath them, so no
/// free-standing absolute path ever travels and every resolution happens beneath a root the
/// runner opened itself.
#[test]
fn export_sources_are_typed_roots_with_validated_components() {
    let export = |sources: Vec<ExportSource>| {
        transfer_request(Transfer::Export { sources }, None, "").validate()
    };
    let source = |root: ExportRoot, relative: &[&str]| ExportSource {
        root,
        relative: relative.iter().map(|part| (*part).to_owned()).collect(),
    };
    // An empty relative names the root itself; longer sources stay single components.
    assert!(export(vec![source(ExportRoot::Mounted(0), &[])]).is_ok());
    assert!(
        export(vec![source(ExportRoot::Mounted(0), &["src", "main.rs"])]).is_ok(),
        "a relative source beneath a mounted root must be accepted"
    );
    // The wire refuses only what no open could resolve: empty, dot, dot-dot, a separator or a
    // NUL inside one component. Windows-name rules are the publisher's door, not the wire's.
    for bad in ["..", ".", "", "a/b", "a\0b"] {
        assert!(
            export(vec![source(ExportRoot::Mounted(0), &[bad])]).is_err(),
            "{bad:?} was accepted"
        );
    }
    // Depth and joined length are bounded before anything is opened.
    let deep = vec!["a".to_owned(); MAX_TRANSFER_DEPTH + 1];
    assert!(
        export(vec![ExportSource {
            root: ExportRoot::Mounted(0),
            relative: deep,
        }])
        .is_err()
    );
    let long = "a".repeat(MAX_TRANSFER_PATH_BYTES + 1);
    assert!(export(vec![source(ExportRoot::Mounted(0), &[&long])]).is_err());
    // A mounted root must be one of the request's own mounts.
    assert!(export(vec![source(ExportRoot::Mounted(MAX_ROOTS), &[])]).is_err());
    // A scratch source names the request's own scratch workspace.
    assert!(export(vec![source(ExportRoot::Scratch, &["out.txt"])]).is_err());
    let scratch = Scratch {
        create: false,
        ..stage_scratch()
    };
    let mut with_scratch = transfer_request(
        Transfer::Export {
            sources: vec![source(ExportRoot::Scratch, &["out.txt"])],
        },
        Some(scratch),
        "",
    );
    with_scratch.working_directory = MountRoot::Guest(
        with_scratch
            .scratch
            .as_ref()
            .map(|scratch| scratch.path.clone())
            .unwrap_or_default(),
    );
    assert!(with_scratch.validate().is_ok());

    assert!(export(Vec::new()).is_err());
    let too_many = vec![source(ExportRoot::Mounted(0), &[]); MAX_ROOTS + 1];
    assert!(export(too_many).is_err());
    // A transfer has no fields beyond the ones its kind names.
    assert!(serde_json::from_str::<Transfer>(r#"{"kind":"remove_scratch","extra":1}"#).is_err());
    assert!(serde_json::from_str::<Transfer>(r#"{"kind":"unknown"}"#).is_err());
    // A source is its typed root and components: no absolute path may stand in for them.
    assert!(
        serde_json::from_str::<ExportSource>(
            r#"{"root":{"mounted":0},"relative":["src"],"path":"/etc"}"#
        )
        .is_err()
    );
}

/// A copy names one typed source and one typed destination, each a root of this request with
/// validated components beneath it. The destination's final component is the name the runner
/// creates, so it is never empty; the scratch rules are the export's own.
#[test]
fn a_copy_names_one_typed_source_and_one_typed_destination() {
    let source = ExportSource {
        root: ExportRoot::Mounted(0),
        relative: vec!["src".to_owned(), "main.rs".to_owned()],
    };
    let destination = ExportSource {
        root: ExportRoot::Mounted(0),
        relative: vec!["out".to_owned(), "main.rs".to_owned()],
    };
    let copy = Transfer::Copy {
        source: source.clone(),
        destination: destination.clone(),
    };
    // The wire shape round-trips: what one side encodes, the other reads back unchanged.
    let encoded = serde_json::to_value(&copy).expect("encoded");
    assert_eq!(
        encoded,
        serde_json::json!({
            "kind": "copy",
            "source": {"root": {"mounted": 0}, "relative": ["src", "main.rs"]},
            "destination": {"root": {"mounted": 0}, "relative": ["out", "main.rs"]},
        })
    );
    let decoded: Transfer = serde_json::from_value(encoded).expect("decoded");
    assert!(
        matches!(&decoded, Transfer::Copy { source: read, destination: written }
            if *read == source && *written == destination),
        "{decoded:?}"
    );
    let request = transfer_request(decoded, None, "");
    assert!(request.validate().is_ok(), "{:?}", request.validate());
    // A field the receiving side does not understand is never silently dropped.
    assert!(
        serde_json::from_str::<Transfer>(
            r#"{"kind":"copy","source":{"root":{"mounted":0},"relative":["a"]},"destination":{"root":{"mounted":0},"relative":["b"]},"extra":1}"#
        )
        .is_err()
    );

    // The destination names one file beneath its root, never the root itself.
    let root_only = Transfer::Copy {
        source: source.clone(),
        destination: ExportSource {
            root: ExportRoot::Mounted(0),
            relative: Vec::new(),
        },
    };
    assert!(transfer_request(root_only, None, "").validate().is_err());

    // The exclusivity its siblings carry: a transfer is scriptless and runs at workspace
    // access, and a scratch root needs the request's own scratch workspace.
    let mut with_script = transfer_request(
        Transfer::Copy {
            source: source.clone(),
            destination: destination.clone(),
        },
        None,
        "",
    );
    with_script.script = "echo hi".into();
    assert!(with_script.validate().is_err());
    let mut read_level = transfer_request(
        Transfer::Copy {
            source: source.clone(),
            destination: destination.clone(),
        },
        None,
        "",
    );
    read_level.access = Permission::Read;
    assert!(read_level.validate().is_err());
    let scratch_source = Transfer::Copy {
        source: ExportSource {
            root: ExportRoot::Scratch,
            relative: vec!["a".to_owned()],
        },
        destination: destination.clone(),
    };
    assert!(
        transfer_request(scratch_source, None, "")
            .validate()
            .is_err()
    );

    // A copy moves files inside the guest; it never creates the workspace it may name.
    let mut creating = transfer_request(
        Transfer::Copy {
            source: source.clone(),
            destination: ExportSource {
                root: ExportRoot::Scratch,
                relative: vec!["b".to_owned()],
            },
        },
        Some(stage_scratch()),
        "",
    );
    assert!(creating.validate().is_err());
    creating.scratch = Some(Scratch {
        create: false,
        ..stage_scratch()
    });
    creating.working_directory = MountRoot::Guest(
        creating
            .scratch
            .as_ref()
            .map(|scratch| scratch.path.clone())
            .unwrap_or_default(),
    );
    assert!(creating.validate().is_ok(), "{:?}", creating.validate());
}

/// A publish names one typed destination beneath a mounted guest root of its request, and
/// nothing else rides the request: no script, no scratch workspace of its own, workspace access.
/// The streamed manifest is judged by the runner against this destination, so the wire carries
/// only the destination itself.
#[test]
fn a_publish_names_one_typed_destination() {
    let destination = ExportSource {
        root: ExportRoot::Mounted(0),
        relative: vec!["bin".to_owned(), "run.sh".to_owned()],
    };
    let publish = Transfer::Publish {
        destination: destination.clone(),
    };
    // The wire shape round-trips: what one side encodes, the other reads back unchanged.
    let encoded = serde_json::to_value(&publish).expect("encoded");
    assert_eq!(
        encoded,
        serde_json::json!({
            "kind": "publish",
            "destination": {"root": {"mounted": 0}, "relative": ["bin", "run.sh"]},
        })
    );
    let decoded: Transfer = serde_json::from_value(encoded).expect("decoded");
    assert!(
        matches!(&decoded, Transfer::Publish { destination: written }
            if *written == destination),
        "{decoded:?}"
    );
    let request = transfer_request(decoded, None, "");
    assert!(request.validate().is_ok(), "{:?}", request.validate());
    // A field the receiving side does not understand is never silently dropped, and a field it
    // does not name is refused beside the one it expects.
    assert!(
        serde_json::from_str::<Transfer>(
            r#"{"kind":"publish","destination":{"root":{"mounted":0},"relative":["a"]},"extra":1}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<Transfer>(
            r#"{"kind":"publish","source":{"root":{"mounted":0},"relative":["a"]}}"#
        )
        .is_err()
    );

    // The destination names one file beneath its root, never the root itself.
    let root_only = Transfer::Publish {
        destination: ExportSource {
            root: ExportRoot::Mounted(0),
            relative: Vec::new(),
        },
    };
    assert!(transfer_request(root_only, None, "").validate().is_err());

    // The exclusivity its siblings carry: a transfer is scriptless and runs at workspace
    // access, and a scratch root needs the request's own scratch workspace.
    let mut with_script = transfer_request(
        Transfer::Publish {
            destination: destination.clone(),
        },
        None,
        "",
    );
    with_script.script = "echo hi".into();
    assert!(with_script.validate().is_err());
    let mut read_level = transfer_request(
        Transfer::Publish {
            destination: destination.clone(),
        },
        None,
        "",
    );
    read_level.access = Permission::Read;
    assert!(read_level.validate().is_err());
    let scratch_destination = Transfer::Publish {
        destination: ExportSource {
            root: ExportRoot::Scratch,
            relative: vec!["a".to_owned()],
        },
    };
    assert!(
        transfer_request(scratch_destination, None, "")
            .validate()
            .is_err()
    );
    // A publish into the scratch workspace uses it; it never creates one.
    let mut creating = transfer_request(
        Transfer::Publish {
            destination: ExportSource {
                root: ExportRoot::Scratch,
                relative: vec!["a".to_owned()],
            },
        },
        Some(stage_scratch()),
        "",
    );
    assert!(creating.validate().is_err());
    creating.scratch = Some(Scratch {
        create: false,
        ..stage_scratch()
    });
    creating.working_directory = MountRoot::Guest(
        creating
            .scratch
            .as_ref()
            .map(|scratch| scratch.path.clone())
            .unwrap_or_default(),
    );
    assert!(creating.validate().is_ok(), "{:?}", creating.validate());
}

/// A copy's answer reports the digest and size of the bytes it wrote in the manifest shape an
/// export answers with, and carries no file bytes: a report-only reader takes the manifest and
/// the done, refuses the file frames a streaming response would follow its manifest with, and
/// a streaming reader refuses the report.
#[tokio::test]
async fn a_copy_response_reports_its_copy_without_file_bytes() {
    use sha2::Digest as _;

    let op = new_op();
    let payload = b"hello";
    let digest: [u8; 32] = sha2::Sha256::digest(payload).into();
    let entry = TransferEntry {
        root: 0,
        path: "main.rs".into(),
        len: payload.len() as u64,
        modified_secs: 1_700_000_000,
        modified_nanos: 123_456_700,
        digest: digest_hex(&digest),
        directory: false,
        mode: 0o644,
    };
    let manifest = Frame::Manifest {
        op: op.clone(),
        roots: vec![TransferRoot {
            source: ExportSource {
                root: ExportRoot::Mounted(0),
                relative: vec!["src".to_owned(), "main.rs".to_owned()],
            },
            name: "main.rs".into(),
            directory: false,
        }],
        entries: vec![entry.clone()],
    };
    let report = || {
        let mut response = manifest.encode().expect("manifest");
        response.extend(Frame::Done { op: op.clone() }.encode().expect("done"));
        response
    };
    let mut reader = TransferReader::report(&op);
    let mut visitor = ManifestOnly::default();
    reader
        .push(&report(), &mut visitor)
        .await
        .expect("a report-only response");
    reader.finish().expect("finished");
    assert_eq!(visitor.entries, vec![entry.clone()]);

    // A file frame in a report-only response is refused: a copy carries no bytes.
    let mut streamed = manifest.encode().expect("manifest");
    streamed.extend(entry.frame().encode().expect("file"));
    streamed.extend_from_slice(payload);
    streamed.extend(Frame::Done { op: op.clone() }.encode().expect("done"));
    let mut reader = TransferReader::report(&op);
    assert!(
        reader
            .push(&streamed, &mut ManifestOnly::default())
            .await
            .is_err()
    );

    // And a streaming reader refuses the report: a response that names a file delivers it.
    let mut reader = TransferReader::new(&op);
    assert!(
        reader
            .push(&report(), &mut ManifestOnly::default())
            .await
            .is_err()
    );
}

/// Frames round-trip through the wire, and each rejects the shapes that could not have come
/// from a runner: a relative or escaping path, a malformed digest, or trailing data. Every
/// control frame carries its operation identifier.
#[test]
fn transfer_frames_round_trip_and_refuse_malformed_metadata() {
    let op = new_op();
    let entry = TransferEntry {
        root: 1,
        path: "src/main.rs".into(),
        len: 42,
        modified_secs: 1_700_000_000,
        modified_nanos: 123_456_700,
        digest: digest_hex(&[0xab; 32]),
        directory: false,
        mode: 0o644,
    };
    let manifest = Frame::Manifest {
        op: op.clone(),
        roots: vec![TransferRoot {
            source: ExportSource {
                root: ExportRoot::Mounted(0),
                relative: Vec::new(),
            },
            name: "project".into(),
            directory: true,
        }],
        entries: vec![entry.clone()],
    };
    for frame in [
        manifest,
        entry.frame(),
        Frame::Done { op: op.clone() },
        Frame::Ready { op: op.clone() },
        Frame::Started { op: op.clone() },
        Frame::Stopped {
            op: op.clone(),
            code: 3,
        },
    ] {
        let bytes = frame.encode().expect("encoded");
        assert_eq!(bytes.last(), Some(&b'\n'));
        let line = bytes.get(..bytes.len() - 1).expect("line");
        let decoded = Frame::decode(line).expect("decoded");
        assert_eq!(
            serde_json::to_vec(&decoded).expect("reserialized"),
            serde_json::to_vec(&frame).expect("serialized")
        );
    }
    assert_eq!(entry.parsed_digest(), Some([0xab; 32]));
    assert_eq!(
        system_time_parts(entry.modified()),
        (1_700_000_000, 123_456_700)
    );
    assert_eq!(
        system_time_parts(system_time(-1, 250_000_000)),
        (-1, 250_000_000)
    );
    assert_eq!(system_time_parts(system_time(-2, 0)), (-2, 0));

    // A control frame with an empty or malformed operation identifier is refused at decode.
    for bad_op in ["", "NOT-A-UUID", &new_op().to_uppercase()] {
        let frame = Frame::Done {
            op: (*bad_op).to_owned(),
        };
        assert!(Frame::decode(&frame.encode().expect("line")[..]).is_err());
    }

    let bad_path = Frame::File {
        root: 0,
        path: "../escape".into(),
        len: 0,
        modified_secs: 0,
        modified_nanos: 0,
        digest: digest_hex(&[0; 32]),
        mode: 0o644,
    };
    assert!(Frame::decode(&bad_path.encode().expect("line")[..]).is_err());
    let bad_digest = Frame::File {
        root: 0,
        path: "file".into(),
        len: 0,
        modified_secs: 0,
        modified_nanos: 0,
        digest: "AB".repeat(32),
        mode: 0o644,
    };
    assert!(Frame::decode(&bad_digest.encode().expect("line")[..]).is_err());
    // A mode past the twelve permission bits it carries is refused at decode, in a file header
    // and in a manifest entry alike: the field says exactly what it is a mode of.
    let bad_mode = Frame::File {
        root: 0,
        path: "file".into(),
        len: 0,
        modified_secs: 0,
        modified_nanos: 0,
        digest: digest_hex(&[0; 32]),
        mode: 0o10000,
    };
    assert!(Frame::decode(&bad_mode.encode().expect("line")[..]).is_err());
    // The status quo: an unknown frame is refused, not ignored.
    assert!(Frame::decode(br#"{"frame":"delete","path":"/"}"#).is_err());
    // A manifest past the entry bound is refused before it is walked.
    let entries = vec![
        TransferEntry {
            root: 0,
            path: "file".into(),
            len: 0,
            modified_secs: 0,
            modified_nanos: 0,
            digest: digest_hex(&[0; 32]),
            directory: false,
            mode: 0o644,
        };
        MAX_TRANSFER_ENTRIES + 1
    ];
    let oversized = serde_json::to_vec(&Frame::Manifest {
        op: new_op(),
        roots: Vec::new(),
        entries,
    })
    .expect("serialized");
    assert!(Frame::decode(&oversized).is_err());
}

/// The start permit is one line: the remaining budget in milliseconds. Anything else on the
/// launcher's stdin is a protocol failure, never a start.
#[test]
fn a_start_permit_is_one_line_of_remaining_budget() {
    assert_eq!(permit_line(Duration::from_millis(1500)), "1500\n");
    assert_eq!(
        parse_permit(b"1500\n"),
        Some(Duration::from_millis(1500)),
        "the permit's budget is the rest of the call's deadline"
    );
    for bad in [
        &b""[..],
        b"\n",
        b"0\n",
        b"-1\n",
        b"words\n",
        b"1500 1500\n",
        &b"1500".repeat(PERMIT_BYTES),
    ] {
        assert!(parse_permit(bad).is_none(), "{bad:?} was accepted");
    }
}

/// A control frame is bound to the operation the reader was opened for: a response that names
/// another operation is refused, wherever it appears.
#[tokio::test]
async fn a_transfer_response_may_only_name_its_own_operation() {
    let own = new_op();
    let other = new_op();
    let manifest = |op: &str| {
        Frame::Manifest {
            op: op.to_owned(),
            roots: vec![TransferRoot {
                source: ExportSource {
                    root: ExportRoot::Mounted(0),
                    relative: Vec::new(),
                },
                name: "project".into(),
                directory: true,
            }],
            entries: Vec::new(),
        }
        .encode()
        .expect("manifest")
    };
    // A manifest naming another operation is refused before any entry.
    let mut reader = TransferReader::new(&own);
    assert!(
        reader
            .push(&manifest(&other), &mut ManifestOnly::default())
            .await
            .is_err()
    );
    // And so is a done frame naming another operation.
    let mut reader = TransferReader::new(&own);
    reader
        .push(&manifest(&own), &mut ManifestOnly::default())
        .await
        .expect("the manifest of its own operation");
    let wrong_done = Frame::Done { op: other.clone() }.encode().expect("done");
    assert!(
        reader
            .push(&wrong_done, &mut ManifestOnly::default())
            .await
            .is_err()
    );
    // The same response with its own operation reads clean.
    let mut reader = TransferReader::new(&own);
    let mut response = manifest(&own);
    response.extend(Frame::Done { op: own.clone() }.encode().expect("done"));
    reader
        .push(&response, &mut ManifestOnly::default())
        .await
        .expect("its own operation");
    reader.finish().expect("finished");
}

#[tokio::test]
async fn a_transfer_reader_accepts_only_the_manifest_it_announced() {
    use sha2::Digest as _;

    let op = new_op();
    let payload = b"hello";
    let digest: [u8; 32] = sha2::Sha256::digest(payload).into();
    let entry = TransferEntry {
        root: 0,
        path: "src/main.rs".into(),
        len: payload.len() as u64,
        modified_secs: 1_700_000_000,
        modified_nanos: 123_456_700,
        digest: digest_hex(&digest),
        directory: false,
        mode: 0o644,
    };
    let manifest = Frame::Manifest {
        op: op.clone(),
        roots: vec![TransferRoot {
            source: ExportSource {
                root: ExportRoot::Mounted(0),
                relative: Vec::new(),
            },
            name: "project".into(),
            directory: true,
        }],
        entries: vec![entry.clone()],
    };
    let mut response = manifest.encode().expect("manifest");
    response.extend(entry.frame().encode().expect("file"));
    response.extend_from_slice(payload);
    response.extend(Frame::Done { op: op.clone() }.encode().expect("done"));

    let mut reader = TransferReader::new(&op);
    let mut visitor = ManifestOnly::default();
    reader
        .push(&response, &mut visitor)
        .await
        .expect("a complete response");
    reader.finish().expect("finished");
    assert_eq!(visitor.entries, vec![entry.clone()]);

    // A file header the manifest never named is refused before a visitor sees it.
    let unplanned = TransferEntry {
        path: "src/other.rs".into(),
        ..entry.clone()
    };
    let mut response = manifest.encode().expect("manifest");
    response.extend(unplanned.frame().encode().expect("file"));
    response.extend_from_slice(payload);
    response.extend(Frame::Done { op: op.clone() }.encode().expect("done"));
    let mut reader = TransferReader::new(&op);
    assert!(
        reader
            .push(&response, &mut ManifestOnly::default())
            .await
            .is_err()
    );

    // A header that repeats a manifest path with different metadata is refused.
    let mut changed = entry.clone();
    changed.modified_nanos = changed.modified_nanos.saturating_add(1);
    let mut response = manifest.encode().expect("manifest");
    response.extend(changed.frame().encode().expect("file"));
    response.extend_from_slice(payload);
    response.extend(Frame::Done { op: op.clone() }.encode().expect("done"));
    let mut reader = TransferReader::new(&op);
    assert!(
        reader
            .push(&response, &mut ManifestOnly::default())
            .await
            .is_err()
    );

    // A manifest whose files never arrive cannot end as a complete transfer.
    let mut reader = TransferReader::new(&op);
    assert!(
        reader
            .push(
                &manifest.encode().expect("manifest"),
                &mut ManifestOnly::default()
            )
            .await
            .is_ok()
    );
    assert!(
        reader
            .push(
                &Frame::Done { op: op.clone() }.encode().expect("done"),
                &mut ManifestOnly::default()
            )
            .await
            .is_err()
    );
}

/// Every documented transfer size is refused where the bytes would be: an announced file over
/// the per-file budget and an announced total over the aggregate budget are refused at the
/// manifest, before a byte of payload is allocated or copied.
#[tokio::test]
async fn a_transfer_refuses_an_announced_size_past_its_budgets() {
    use sha2::Digest as _;

    let op = new_op();
    let entry = |path: String, len: u64| TransferEntry {
        root: 0,
        path,
        len,
        modified_secs: 1_700_000_000,
        modified_nanos: 0,
        digest: digest_hex(&sha2::Sha256::digest(b"x").into()),
        directory: false,
        mode: 0o644,
    };
    let manifest_of = |entries: Vec<TransferEntry>| {
        Frame::Manifest {
            op: op.clone(),
            roots: vec![TransferRoot {
                source: ExportSource {
                    root: ExportRoot::Mounted(0),
                    relative: Vec::new(),
                },
                name: "project".into(),
                directory: true,
            }],
            entries,
        }
        .encode()
        .expect("manifest")
    };

    let oversize = manifest_of(vec![entry(
        "big.bin".to_owned(),
        MAX_TRANSFER_FILE_BYTES + 1,
    )]);
    let mut reader = TransferReader::new(&op);
    assert!(
        reader
            .push(&oversize, &mut ManifestOnly::default())
            .await
            .is_err(),
        "an announced file over the per-file budget is refused"
    );

    let per_file = MAX_TRANSFER_FILE_BYTES;
    let too_much = (0..=MAX_TRANSFER_BYTES / per_file)
        .map(|index| entry(format!("f{index}.bin"), per_file))
        .collect();
    let mut reader = TransferReader::new(&op);
    assert!(
        reader
            .push(&manifest_of(too_much), &mut ManifestOnly::default())
            .await
            .is_err(),
        "an announced total over the aggregate budget is refused"
    );
}

/// Payload is read to the length its header announced and not one byte more: a response that
/// carries past it ends in refusal rather than the extra bytes being taken for a frame.
#[tokio::test]
async fn a_transfer_refuses_payload_past_the_announced_length() {
    use sha2::Digest as _;

    let op = new_op();
    let payload = b"hello";
    let digest: [u8; 32] = sha2::Sha256::digest(payload).into();
    let entry = TransferEntry {
        root: 0,
        path: "src/main.rs".into(),
        len: payload.len() as u64,
        modified_secs: 1_700_000_000,
        modified_nanos: 123_456_700,
        digest: digest_hex(&digest),
        directory: false,
        mode: 0o644,
    };
    let manifest = Frame::Manifest {
        op: op.clone(),
        roots: vec![TransferRoot {
            source: ExportSource {
                root: ExportRoot::Mounted(0),
                relative: Vec::new(),
            },
            name: "project".into(),
            directory: true,
        }],
        entries: vec![entry.clone()],
    };
    let mut response = manifest.encode().expect("manifest");
    response.extend(entry.frame().encode().expect("file"));
    response.extend_from_slice(payload);
    response.extend_from_slice(b"more than announced");
    let mut reader = TransferReader::new(&op);
    reader
        .push(&response, &mut ManifestOnly::default())
        .await
        .expect("the announced length is taken whole");
    assert!(
        reader.finish().is_err(),
        "bytes past the announced length can never complete the transfer"
    );
}

/// A closed name's old generation cannot reach the new one: the close that freed the name
/// stays bound to the handle it closed, and the reopened handle admits work.
#[test]
fn an_old_close_does_not_reach_a_reopened_handle_generation() {
    let target = pinned_target();
    let handles = Handles::default();
    let session = uuid::Uuid::from_u128(7);
    let open = |name: &str| {
        handles.open(
            Some(session),
            name,
            Handle::new(
                Arc::clone(&target),
                Some(session),
                "/home/Project".into(),
                Vec::new(),
                Vec::new(),
                false,
                crate::config::Network::Host,
            ),
        )
    };
    let first = open("work").unwrap();
    let closed = handles.close(Some(session), "work").unwrap();
    let second = open("work").unwrap();
    assert!(
        closed.cancelled().is_cancelled(),
        "the old close binds the generation it closed"
    );
    assert!(
        !second.cancelled().is_cancelled(),
        "the reopened generation is untouched by the old close"
    );
    {
        let _outstanding = second.begin().expect("the reopened handle admits work");
        assert_eq!(second.outstanding(), 1);
    }
    drop(first);
}
