//! Linux guest-runner protocol and loader tests.

use super::*;

/// The one version the managed runner and controller speak.
const RUNNER_VERSION: u32 = 1;

#[tokio::test]
#[ignore = "requires Bubblewrap with fd binds, Landlock, Python 3 and an ext4 TMPDIR on the distro root mount"]
async fn guest_subshell_command_is_confined_to_its_lease() {
    use std::{
        os::unix::{fs::symlink, net::UnixListener},
        process::Stdio,
        time::Duration,
    };

    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

    let install = Install::new();
    let workspace = install.work_dir();
    let reference = install.root().join("reference");
    std::fs::create_dir(&reference).unwrap();
    std::fs::write(reference.join("allowed"), "reference\n").unwrap();
    std::fs::write(install.root().join("private"), "private\n").unwrap();
    symlink(install.root().join("private"), workspace.join("outside")).unwrap();
    let socket = UnixListener::bind(workspace.join("socket")).unwrap();
    for (access, script, status) in [
        (
            "read",
            "set -eu; if touch wrote || touch /references/0/wrote; then exit 99; fi; \
             test ! -e outside; test \"$(cat /references/0/allowed)\" = reference; \
             test ! -e /init; test ! -e /mnt/c; test -z \"${MEKA_TEST_MARKER:-}\"; \
             touch /tmp/probe; exit 37",
            Some(37),
        ),
        (
            "workspace",
            concat!(
                "set -eu; touch wrote; if touch /references/0/wrote; then exit 99; fi\n",
                "python3 - <<'PYTHON'\n",
                "import ctypes, errno, socket\n",
                "for open_socket in (socket.socketpair, lambda: socket.socket(socket.AF_UNIX)):\n",
                "    try:\n",
                "        open_socket()\n",
                "    except PermissionError as error:\n",
                "        assert error.errno == errno.EPERM\n",
                "    else:\n",
                "        raise AssertionError('guest socket reachable')\n",
                "libc = ctypes.CDLL(None, use_errno=True)\n",
                "assert libc.prctl(1, 0, 0, 0, 0) == -1 and ctypes.get_errno() == errno.EPERM\n",
                "PYTHON\n",
                "setsid /bin/sh -c 'touch ready; sleep 2; touch survived' &\n",
                "while [ ! -e ready ]; do sleep .01; done; echo ready; while :; do sleep 1; done",
            ),
            None,
        ),
        (
            "workspace",
            "setsid /bin/sh -c 'touch timed; sleep 2; touch survived' & \
             while :; do sleep 1; done",
            Some(124),
        ),
    ] {
        let mut command = tokio::process::Command::from(install.meka(&["subshell-runner"]));
        let mut child = command
            .env("MEKA_TEST_MARKER", "not for the command")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lease = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut hello = String::new();
        tokio::time::timeout(Duration::from_secs(3), stdout.read_line(&mut hello))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hello, format!("MEKA-RUNNER {RUNNER_VERSION}\n"));
        let timeout_ms = if status == Some(124) { 900 } else { 5_000 };
        let request = serde_json::json!({
            "version": RUNNER_VERSION, "op": format!("{:032x}", timeout_ms),
            "access": access, "network": "none", "working_directory": workspace,
            "workspace": [], "readable": [reference], "timeout_ms": timeout_ms, "script": script,
        });
        lease
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        lease.flush().await.unwrap();
        let mut ready = String::new();
        loop {
            let mut line = String::new();
            let read =
                tokio::time::timeout(Duration::from_secs(3), stdout.read_line(&mut line)).await;
            let frame: serde_json::Value =
                serde_json::from_str(line.trim()).unwrap_or(serde_json::Value::Null);
            match frame["frame"].as_str() {
                Some("ready") => {
                    lease
                        .write_all(format!("{timeout_ms}\n").as_bytes())
                        .await
                        .unwrap();
                    lease.flush().await.unwrap();
                }
                Some("started") => continue,
                Some("output") if frame["stream"] == "stdout" => {
                    let len = frame["len"].as_u64().unwrap_or(0) as usize;
                    let mut bytes = vec![0u8; len];
                    stdout.read_exact(&mut bytes).await.unwrap();
                    ready.push_str(&String::from_utf8_lossy(&bytes));
                    if status.is_none() && ready.contains("ready\n") {
                        break;
                    }
                }
                Some("output") => {
                    let len = frame["len"].as_u64().unwrap_or(0) as usize;
                    let mut bytes = vec![0u8; len];
                    stdout.read_exact(&mut bytes).await.unwrap();
                }
                Some("stopped") => {}
                Some("done") => break,
                _ => {
                    drop(lease);
                    let output = child.wait_with_output().await.unwrap();
                    panic!(
                        "expected protocol frames, got {read:?} {line:?}: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
        }
        if status.is_none() {
            assert!(ready.contains("ready\n"), "{ready:?}");
            drop(lease);
        }
        let output = tokio::time::timeout(Duration::from_secs(7), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(status.unwrap_or(125)),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(workspace.join("wrote").exists(), access == "workspace");
        assert!(!reference.join("wrote").exists());
    }
    // A request of another version is refused at the first exchange and names the version it
    // found: the runner never interprets a shape it does not speak.
    let mut command = tokio::process::Command::from(install.meka(&["subshell-runner"]));
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lease = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut hello = String::new();
    tokio::time::timeout(Duration::from_secs(3), stdout.read_line(&mut hello))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hello, format!("MEKA-RUNNER {RUNNER_VERSION}\n"));
    let stale = serde_json::json!({
        "version": 2, "op": "0123456789abcdef0123456789abcdef",
        "access": "workspace", "network": "none", "working_directory": workspace,
        "workspace": [], "readable": [], "timeout_ms": 5_000, "script": "echo stale",
    });
    lease
        .write_all(format!("{stale}\n").as_bytes())
        .await
        .unwrap();
    lease.flush().await.unwrap();
    drop(lease);
    let output = tokio::time::timeout(Duration::from_secs(7), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output.status.code(), Some(126), "{:?}", output.stderr);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unsupported subshell protocol version 2"),
        "{stderr}"
    );
    drop(socket);
    assert!(
        workspace.join("timed").exists(),
        "the timed command never started"
    );
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(!workspace.join("survived").exists());
    assert!(!install.database().exists());
}

#[tokio::test]
#[ignore = "requires a Linux kernel with executable, sealable memory files"]
async fn guest_deployment_verifies_the_sealed_runner_before_exec() {
    use std::{process::Stdio, time::Duration};

    use sha2::{Digest as _, Sha256};
    use tokio::io::AsyncWriteExt as _;

    let executable = std::fs::read("/usr/bin/printf").expect("system printf");
    let digest = Sha256::digest(&executable);
    for (length, payload, digest, expected) in [
        (executable.len() as u64, executable.as_slice(), digest, None),
        (
            executable.len() as u64,
            executable.as_slice(),
            Default::default(),
            Some("failed SHA-256 verification"),
        ),
        (
            executable.len() as u64,
            &[],
            digest,
            Some("host disconnected"),
        ),
        (
            129 * 1024 * 1024,
            &[],
            digest,
            Some("invalid runner payload length"),
        ),
    ] {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_meka-wsl-loader"))
            .current_dir(directory.path())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(&length.to_le_bytes()).await.unwrap();
        input.write_all(&digest).await.unwrap();
        input.write_all(payload).await.unwrap();
        drop(input);
        let result = tokio::time::timeout(Duration::from_secs(3), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        if let Some(reason) = expected {
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert_eq!(result.status.code(), Some(126), "{stderr}");
            assert!(stderr.contains(reason), "{stderr}");
            assert!(result.stdout.is_empty());
        } else {
            assert!(result.status.success(), "{:?}", result.stderr);
            assert_eq!(result.stdout, b"subshell-runner");
        }
    }
}
