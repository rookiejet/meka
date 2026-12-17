//! Windows WSL and SSH command-route integration tests.

use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::Stdio,
};

use super::*;

/// The one version the managed runner and controller speak.
const RUNNER_VERSION: u32 = 1;

const TEST_WSL_TARGET: &str = r#"
[shell.wsl]
distribution = ["meka-test-unknown-distro"]
"#;

const TEST_WSL_PROJECT: &str = r"\\wsl.localhost\meka-test-unknown-distro\home\Project";

/// Run a scripted one-shot with the harness environment and extra variables of the test's own.
fn run_scripted_from_with_env(
    install: &Install,
    working_directory: &Path,
    script_json: &str,
    args: &[&str],
    variables: &[(&str, &str)],
) -> std::process::Output {
    install.write_script(script_json);
    let mut command = meka();
    command.args(args).current_dir(working_directory);
    install.env(&mut command);
    for (name, value) in variables {
        command.env(name, value);
    }
    command
        .output()
        .unwrap_or_else(|error| panic!("failed to spawn meka {args:?}: {error}"))
}

/// The tool results one scripted session recorded, in the order the rounds produced them.
fn tool_results(install: &Install) -> Vec<String> {
    let connection = store(install);
    let mut statement = connection
        .prepare("SELECT content FROM messages WHERE kind = 'tool_results' ORDER BY rowid")
        .expect("tool results statement");
    statement
        .query_map([], |row| row.get::<_, String>(0))
        .expect("tool results")
        .collect::<Result<Vec<_>, _>>()
        .expect("tool results readable")
}

/// A scratch directory in the test distro, removed when the test ends.
struct GuestDirectory {
    distro: String,
    path: String,
}

impl GuestDirectory {
    fn command(&self, args: &[&str]) -> std::process::Output {
        let output = Command::new("wsl.exe")
            .args([
                "--distribution",
                self.distro.as_str(),
                "--cd",
                "/",
                "--exec",
            ])
            .args(args)
            .output()
            .expect("run a guest command");
        assert!(output.status.success(), "{:?}", output.stderr);
        output
    }
}

impl Drop for GuestDirectory {
    fn drop(&mut self) {
        if !self.path.is_empty()
            && let Err(error) = Command::new("wsl.exe")
                .args([
                    "--distribution",
                    self.distro.as_str(),
                    "--cd",
                    "/",
                    "--exec",
                    "/usr/bin/rm",
                    "-rf",
                    "--",
                    self.path.as_str(),
                ])
                .status()
        {
            eprintln!("cannot remove guest test directory: {error}");
        }
    }
}

/// A WSL share path belongs to the guest namespace even when its distro is not installed, and is
/// refused before any native UNC lookup or store is opened.
#[test]
fn wsl_directory_flags_are_refused_without_a_managed_target() {
    let install = Install::new();
    for (flag, path) in [
        (
            "--additional-workspace-directory",
            r"\\wsl.localhost\meka-test-unknown-distro\home\project",
        ),
        (
            "--additional-readable-directory",
            r"\\wsl$\meka-test-unknown-distro\home\references",
        ),
    ] {
        let output = resolve_config(&install, "", &[flag, path]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(stderr.contains("managed WSL execution target"), "{stderr}");
        assert!(!stderr.contains("does not resolve"), "{stderr}");
        assert!(
            !install.database().exists(),
            "refuse before opening the store"
        );
    }
}

/// A managed WSL target is published through the same tool policy as the rest of the catalog, and
/// the working directory alone derives the target for a plain run.
#[test]
fn a_managed_wsl_catalog_follows_the_shell_tool_policy() {
    let install = Install::new();
    for (policy, required, enabled) in [
        ("", "read", true),
        (
            "[tools.tool_permissions]\nshell_execute = 'none'\nsubshell_execute = 'none'",
            "read",
            true,
        ),
        (
            "[tools.tool_permissions]\nshell_execute = 'unrestricted'",
            "unrestricted",
            true,
        ),
        ("[tools]\ndisabled_tools = ['shell_execute']", "read", false),
        (
            "[tools]\nallowed_tools = ['subshell_execute']",
            "read",
            false,
        ),
    ] {
        install.write_config(&format!("{TEST_WSL_TARGET}{policy}\n"));
        let listed = json_stdout(run_isolated(&install, &[
            "--additional-workspace-directory",
            TEST_WSL_PROJECT,
            "tool",
            "list",
            "--format",
            "json",
        ]));
        for name in [
            "subshell_close",
            "subshell_execute",
            "subshell_export",
            "subshell_open",
        ] {
            let guest = listed["tools"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap_or_else(|| panic!("{name} must be listed under {policy}"));
            assert_eq!(guest["required_permission"], required, "{policy}: {guest}");
            assert_eq!(guest["enabled"], enabled, "{policy}: {guest}");
        }
    }
    install.write_config(TEST_WSL_TARGET);
    let listed = json_stdout(run_isolated(&install, &[
        "tool", "list", "--format", "json",
    ]));
    for name in [
        "subshell_close",
        "subshell_execute",
        "subshell_export",
        "subshell_open",
    ] {
        assert!(
            listed["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|tool| tool["name"] == name),
            "{name} must be listed from the working directory alone"
        );
    }
    install.write_config("");
    let listed = json_stdout(run_isolated(&install, &[
        "tool", "list", "--format", "json",
    ]));
    assert!(listed["tools"].as_array().unwrap().iter().all(|tool| {
        !tool["name"]
            .as_str()
            .is_some_and(|name| name.starts_with("subshell_"))
    }));
}

/// A managed handle admits only its exact granted directory, before any runner is launched.
#[test]
fn a_windows_turn_refuses_an_ungranted_wsl_directory_before_launch() {
    let install = Install::new();
    install.write_config(&format!("{CAPABLE_CONFIG}\n{TEST_WSL_TARGET}"));
    let script = r#"[
      [{"type":"tool_use_start","id":"guest","name":"subshell_open"},
       {"type":"tool_use_end","input":{"handle":"work","working_directory":"/home/project"}},
       {"type":"message_end","stop_reason":"tool_use"}],
      [{"type":"text","text":"done"},{"type":"message_end","stop_reason":"end_turn"}]
    ]"#;
    let output = run_scripted_from_with_env(
        &install,
        install.root(),
        script,
        &[
            "--additional-workspace-directory",
            TEST_WSL_PROJECT,
            "--permission",
            "read",
            "--oneshot",
            "-p",
            "Run the command",
        ],
        &[],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    let result: String = store(&install)
        .query_row(
            "SELECT content FROM messages WHERE kind = 'tool_results'",
            [],
            |row| row.get(0),
        )
        .expect("recorded tool result");
    assert!(result.contains("an exact WSL directory grant"), "{result}");
}

#[test]
#[ignore = "requires an embedded Linux payload and a compatible WSL 2 distro"]
fn windows_wsl_uses_the_bundle_only_when_the_installed_runner_is_absent() {
    let mut guest = GuestDirectory {
        distro: std::env::var("MEKA_TEST_WSL_DISTRO").expect("set a test distro"),
        path: String::new(),
    };
    let root = std::env::var("MEKA_TEST_WSL_TMPDIR")
        .expect("set a guest temp directory on the root ext filesystem");
    let output = guest.command(&[
        "/usr/bin/mktemp",
        "-d",
        "--",
        &format!("{root}/meka-test.XXXXXXXX"),
    ]);
    guest.path = String::from_utf8(output.stdout).unwrap().trim().to_string();
    assert!(guest.path.starts_with(&format!("{root}/meka-test.")));
    let work = format!("{}/work", guest.path);
    let other = format!("{}/untrusted", guest.path);
    guest.command(&["/usr/bin/mkdir", "--", &work, &other]);
    guest.command(&[
        "/usr/bin/cp",
        "/usr/bin/printf",
        &format!("{other}/meka-runner"),
    ]);
    let grant = format!(
        r"\\wsl.localhost\{}{}",
        guest.distro,
        work.replace('/', "\\")
    );

    let run = |installed: &str| {
        let install = Install::new();
        install.write_config(&format!(
            "{CAPABLE_CONFIG}\n[shell.wsl]\ndistribution = [{:?}]\nrunner = {installed:?}\n",
            guest.distro
        ));
        let script = serde_json::json!([
            [
                {"type":"tool_use_start", "id":"open", "name":"subshell_open"},
                {"type":"tool_use_end", "input":{"handle":"work","working_directory":work}},
                {"type":"message_end", "stop_reason":"tool_use"}
            ],
            [
                {"type":"tool_use_start", "id":"guest", "name":"subshell_execute"},
                {"type":"tool_use_end", "input":{"handle":"work","command":"set -eu; test ! -e /mnt/c; test ! -e /init; test ! -e /tmp/probe; touch /tmp/probe; touch ran; printf 'ran in %s\\n' \"$PWD\"; exit 37"}},
                {"type":"message_end", "stop_reason":"tool_use"}
            ],
            [{"type":"text", "text":"done"}, {"type":"message_end", "stop_reason":"end_turn"}]
        ]);
        let output = run_scripted_from_with_env(
            &install,
            install.root(),
            &script.to_string(),
            &[
                "--additional-workspace-directory",
                &grant,
                "--permission",
                "workspace",
                "--oneshot",
                "-p",
                "Run the command",
            ],
            &[
                ("MEKA_TEST_WSL_DISTRO", guest.distro.as_str()),
                ("MEKA_TEST_WSL_TMPDIR", root.as_str()),
            ],
        );
        assert!(output.status.success(), "{:?}", output.stderr);
        let connection = store(&install);
        let mut statement = connection
            .prepare("SELECT content FROM messages WHERE kind = 'tool_results' ORDER BY rowid")
            .unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .join("\n")
    };
    let unrelated = run("/usr/bin/printf");
    assert!(
        unrelated.contains("incompatible meka-runner protocol")
            && unrelated.contains("subshell-runner"),
        "{unrelated}"
    );
    let untrusted = run(&format!("{other}/meka-runner"));
    assert!(
        untrusted.contains("must be a root-owned executable"),
        "{untrusted}"
    );
    let ran = format!("{work}/ran");
    guest.command(&["/usr/bin/test", "!", "-e", &ran]);
    let result = run(&format!(
        "/usr/local/bin/{}",
        guest.path.rsplit('/').next().unwrap()
    ));
    assert!(
        result.contains("ran in /workspace") && result.contains("\"exit_code\":37"),
        "{result}"
    );
    guest.command(&["/usr/bin/test", "-f", &ran]);
}

#[test]
#[ignore = "requires a compatible WSL 2 distro"]
fn windows_wsl_exports_from_the_admitted_scope_into_the_write_boundary() {
    let mut guest = GuestDirectory {
        distro: std::env::var("MEKA_TEST_WSL_DISTRO").expect("set a test distro"),
        path: String::new(),
    };
    let root = std::env::var("MEKA_TEST_WSL_TMPDIR")
        .expect("set a guest temp directory on the root ext filesystem");
    let output = guest.command(&[
        "/usr/bin/mktemp",
        "-d",
        "--",
        &format!("{root}/meka-test.XXXXXXXX"),
    ]);
    guest.path = String::from_utf8(output.stdout).unwrap().trim().to_string();
    let work = format!("{}/work", guest.path);
    guest.command(&["/usr/bin/mkdir", "--", &work, &format!("{work}/tree")]);
    guest.command(&[
        "/bin/sh",
        "-c",
        &format!(
            "printf 'payload\\n' > {work}/artifact.bin; printf 'leaf\\n' > {work}/tree/leaf.txt; ln -s /etc/passwd {work}/link"
        ),
    ]);
    let grant = format!(
        r"\\wsl.localhost\{}{}",
        guest.distro,
        work.replace('/', "\\")
    );

    let install = Install::new();
    install.write_config(&format!(
        "{CAPABLE_CONFIG}\n[shell.wsl]\ndistribution = [{:?}]\n",
        guest.distro
    ));
    let exported = install.root().join("exported");
    std::fs::create_dir_all(&exported).expect("create the export destination");
    let fresh = install.root().join("fresh");
    std::fs::create_dir_all(&fresh).expect("create the fresh export destination");
    let script = serde_json::json!([
        [
            {"type":"tool_use_start", "id":"open", "name":"subshell_open"},
            {"type":"tool_use_end", "input":{"handle":"work","working_directory":work}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"artifact", "name":"subshell_export"},
            {"type":"tool_use_end", "input":{"handle":"work","paths":[format!("{work}/artifact.bin")],"destination":exported.to_string_lossy()}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"tree", "name":"subshell_export"},
            {"type":"tool_use_end", "input":{"handle":"work","paths":[format!("{work}/tree")],"destination":exported.to_string_lossy()}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"link", "name":"subshell_export"},
            {"type":"tool_use_end", "input":{"handle":"work","paths":[format!("{work}/link")],"destination":exported.to_string_lossy()}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"missing", "name":"subshell_export"},
            {"type":"tool_use_end", "input":{"handle":"work","paths":[format!("{work}/missing.bin")],"destination":exported.to_string_lossy()}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"overwrite", "name":"subshell_export"},
            {"type":"tool_use_end", "input":{"handle":"work","paths":[format!("{work}/artifact.bin")],"destination":exported.to_string_lossy()}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"fresh", "name":"subshell_export"},
            {"type":"tool_use_end", "input":{"handle":"work","paths":[format!("{work}/artifact.bin")],"destination":fresh.to_string_lossy()}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"close", "name":"subshell_close"},
            {"type":"tool_use_end", "input":{"handle":"work"}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [{"type":"text", "text":"done"}, {"type":"message_end", "stop_reason":"end_turn"}]
    ]);
    let output = run_scripted_from_with_env(
        &install,
        install.root(),
        &script.to_string(),
        &[
            "--additional-workspace-directory",
            &grant,
            "--permission",
            "workspace",
            "--oneshot",
            "-p",
            "Export the artifacts",
        ],
        &[
            ("MEKA_TEST_WSL_DISTRO", guest.distro.as_str()),
            ("MEKA_TEST_WSL_TMPDIR", root.as_str()),
        ],
    );
    assert!(output.status.success(), "{:?}", output.stderr);
    let results = tool_results(&install);
    assert!(
        results[0].contains("opened subshell handle \"work\""),
        "{}",
        results[0]
    );
    assert!(results[1].contains("exported "), "{}", results[1]);
    assert!(results[2].contains("exported "), "{}", results[2]);
    assert!(
        results[3].contains("not a regular file or a real directory"),
        "{}",
        results[3]
    );
    assert!(results[4].contains("cannot inspect"), "{}", results[4]);
    assert!(
        results[5].contains("already exists at the destination"),
        "{}",
        results[5]
    );
    assert!(results[6].contains("exported "), "{}", results[6]);
    assert!(
        results[7].contains("closed subshell handle \"work\"")
            && results[7].contains("stopped 0 running command(s)"),
        "{}",
        results[7]
    );
    assert_eq!(
        std::fs::read_to_string(exported.join("artifact.bin")).expect("copied artifact"),
        "payload\n"
    );
    assert_eq!(
        std::fs::read_to_string(fresh.join("artifact.bin")).expect("fresh artifact"),
        "payload\n"
    );
    assert_eq!(
        std::fs::read_to_string(exported.join("tree").join("leaf.txt")).expect("copied tree"),
        "leaf\n"
    );
}

#[test]
#[ignore = "requires a compatible WSL 2 distro and an embedded Linux runner payload"]
fn windows_wsl_stages_a_scratch_workspace_and_deletes_it_on_close() {
    let guest = GuestDirectory {
        distro: std::env::var("MEKA_TEST_WSL_DISTRO").expect("set a test distro"),
        path: String::new(),
    };
    let source = tempfile::tempdir().expect("source");
    std::fs::write(source.path().join("source.txt"), "original\n").expect("source.txt");
    std::fs::create_dir(source.path().join("nested")).expect("nested");
    std::fs::write(source.path().join("nested").join("inner.txt"), "inner\n").expect("inner.txt");

    let install = Install::new();
    install.write_config(&format!(
        "{CAPABLE_CONFIG}\n[shell.wsl]\ndistribution = [{:?}]\n",
        guest.distro
    ));
    let source_path = source.path().to_string_lossy().to_string();
    let edited = source
        .path()
        .join("nested")
        .join("inner.txt")
        .to_string_lossy()
        .to_string();
    let fresh = install.root().join("fresh");
    std::fs::create_dir_all(&fresh).expect("create the fresh export destination");
    let script = serde_json::json!([
        [
            {"type":"tool_use_start", "id":"open", "name":"subshell_open"},
            {"type":"tool_use_end", "input":{"handle":"work","scratch":{"source":source_path}}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"run", "name":"subshell_execute"},
            {"type":"tool_use_end", "input":{"handle":"work","command":"set -eu; printf 'built\\n' > /workspace/out.bin; printf 'changed in the guest\\n' > /workspace/source.txt; printf 'ran in %s\\n' \"$PWD\"; printf 'guest stderr\\n' >&2"}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"artifact", "name":"subshell_export"},
            {"type":"tool_use_end", "input":{"handle":"work","paths":["/workspace/out.bin"],"destination":source_path}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"existing", "name":"subshell_export"},
            {"type":"tool_use_end", "input":{"handle":"work","paths":["/workspace/source.txt"],"destination":source_path}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"fresh", "name":"subshell_export"},
            {"type":"tool_use_end", "input":{"handle":"work","paths":["/workspace/source.txt"],"destination":fresh.to_string_lossy()}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"edit", "name":"file_write"},
            {"type":"tool_use_end", "input":{"path":edited,"content":"touched\n","force":true}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"conflict", "name":"subshell_export"},
            {"type":"tool_use_end", "input":{"handle":"work","paths":["/workspace/nested"],"destination":source_path}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"close", "name":"subshell_close"},
            {"type":"tool_use_end", "input":{"handle":"work"}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [{"type":"text", "text":"done"}, {"type":"message_end", "stop_reason":"end_turn"}]
    ]);
    let output = run_scripted_from_with_env(
        &install,
        install.root(),
        &script.to_string(),
        &[
            "--additional-workspace-directory",
            &source_path,
            "--permission",
            "workspace",
            "--oneshot",
            "-p",
            "Build in the scratch workspace",
        ],
        &[("MEKA_TEST_WSL_DISTRO", guest.distro.as_str())],
    );
    assert!(output.status.success(), "{:?}", output.stderr);
    let results = tool_results(&install);
    assert!(
        results[0].contains("opened subshell handle \"work\"")
            && results[0].contains("access: workspace")
            && results[0].contains("staged 2 file(s)"),
        "{}",
        results[0]
    );
    assert!(results[1].contains("ran in /workspace"), "{}", results[1]);
    assert!(
        results[1].contains("--- stderr ---\nguest stderr"),
        "{}",
        results[1]
    );
    assert!(results[2].contains("exported "), "{}", results[2]);
    assert!(
        results[3].contains("already exists at the destination"),
        "{}",
        results[3]
    );
    assert!(results[4].contains("exported "), "{}", results[4]);
    assert!(results[5].contains("Successfully wrote"), "{}", results[5]);
    assert!(
        results[6].contains("already exists at the destination"),
        "{}",
        results[6]
    );
    assert!(
        results[7].contains("closed subshell handle \"work\""),
        "{}",
        results[7]
    );
    assert_eq!(
        std::fs::read_to_string(source.path().join("out.bin")).expect("exported artifact"),
        "built\n"
    );
    assert_eq!(
        std::fs::read_to_string(source.path().join("source.txt")).expect("source"),
        "original\n",
        "an existing destination must not be replaced"
    );
    assert_eq!(
        std::fs::read_to_string(fresh.join("source.txt")).expect("fresh copy"),
        "changed in the guest\n"
    );
    assert_eq!(
        std::fs::read_to_string(source.path().join("nested").join("inner.txt"))
            .expect("edited source"),
        "touched\n",
        "the refused export must leave the edited source alone"
    );
    let staged = results[0]
        .split("meka-scratch/")
        .nth(1)
        .and_then(|rest| rest.get(..16))
        .expect("the report names the staged workspace");
    assert!(
        staged
            .chars()
            .all(|character| character.is_ascii_hexdigit()),
        "{}",
        results[0]
    );
    let staged_path = format!("/var/tmp/meka-scratch/{staged}");
    guest.command(&["/usr/bin/test", "!", "-d", &staged_path]);
}

#[test]
#[ignore = "requires a compatible WSL 2 distro"]
fn windows_wsl_a_call_after_close_is_refused_and_never_runs() {
    let mut guest = GuestDirectory {
        distro: std::env::var("MEKA_TEST_WSL_DISTRO").expect("set a test distro"),
        path: String::new(),
    };
    let root = std::env::var("MEKA_TEST_WSL_TMPDIR")
        .expect("set a guest temp directory on the root ext filesystem");
    let output = guest.command(&[
        "/usr/bin/mktemp",
        "-d",
        "--",
        &format!("{root}/meka-test.XXXXXXXX"),
    ]);
    guest.path = String::from_utf8(output.stdout).unwrap().trim().to_string();
    let work = format!("{}/work", guest.path);
    guest.command(&["/usr/bin/mkdir", "--", &work]);
    let grant = format!(
        r"\\wsl.localhost\{}{}",
        guest.distro,
        work.replace('/', "\\")
    );
    let install = Install::new();
    install.write_config(&format!(
        "{CAPABLE_CONFIG}\n[shell.wsl]\ndistribution = [{:?}]\n",
        guest.distro
    ));
    let script = serde_json::json!([
        [
            {"type":"tool_use_start", "id":"open", "name":"subshell_open"},
            {"type":"tool_use_end", "input":{"handle":"work","working_directory":work}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"close", "name":"subshell_close"},
            {"type":"tool_use_end", "input":{"handle":"work"}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [
            {"type":"tool_use_start", "id":"run", "name":"subshell_execute"},
            {"type":"tool_use_end", "input":{"handle":"work","command":"touch after-close"}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [{"type":"text", "text":"done"}, {"type":"message_end", "stop_reason":"end_turn"}]
    ]);
    let output = run_scripted_from_with_env(
        &install,
        install.root(),
        &script.to_string(),
        &[
            "--additional-workspace-directory",
            &grant,
            "--permission",
            "workspace",
            "--oneshot",
            "-p",
            "Use the handle",
        ],
        &[
            ("MEKA_TEST_WSL_DISTRO", guest.distro.as_str()),
            ("MEKA_TEST_WSL_TMPDIR", root.as_str()),
        ],
    );
    assert!(output.status.success(), "{:?}", output.stderr);
    let results = tool_results(&install);
    assert!(
        results[2].contains("no subshell handle named \"work\""),
        "{}",
        results[2]
    );
    let after_close = format!("{work}/after-close");
    guest.command(&["/usr/bin/test", "!", "-e", &after_close]);
}

/// The runner greets with its one protocol version and refuses a request of another version at
/// the first exchange, before it interprets the request's grants or command.
#[test]
#[ignore = "requires a compatible WSL 2 distro and its Linux runner binary"]
fn windows_wsl_runner_protocol_version_is_exact() {
    let install = Install::new();
    let distro = std::env::var("MEKA_TEST_WSL_DISTRO").expect("set a test distro");
    let runner = std::env::var("MEKA_TEST_WSL_RUNNER").expect("set the Linux runner path");
    let mut command = Command::new("wsl.exe");
    command
        .args([
            "--distribution",
            distro.as_str(),
            "--cd",
            "/",
            "--exec",
            runner.as_str(),
            "subshell-runner",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    install.env(&mut command);
    let mut child = command.spawn().expect("start the Linux runner");
    let mut stdout = BufReader::new(child.stdout.take().expect("runner stdout"));
    let mut hello = String::new();
    stdout.read_line(&mut hello).expect("runner greeting");
    assert_eq!(hello, format!("MEKA-RUNNER {RUNNER_VERSION}\n"));
    drop(stdout);

    let stale = serde_json::json!({
        "version": 2,
        "op": "0123456789abcdef0123456789abcdef",
        "access": "workspace",
        "network": "none",
        "working_directory": "/workspace",
        "workspace": [],
        "readable": [],
        "timeout_ms": 5_000,
        "script": "echo stale",
    });
    let mut lease = child.stdin.take().expect("runner stdin");
    lease
        .write_all(format!("{stale}\n").as_bytes())
        .expect("write the stale request");
    lease.flush().expect("flush the stale request");
    drop(lease);
    let output = child.wait_with_output().expect("runner exit");
    assert_eq!(output.status.code(), Some(126), "{:?}", output.stderr);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unsupported subshell protocol version 2"),
        "{stderr}"
    );
}

/// One SSH test target, read from the environment; the host key is a required pin.
struct SshProbe {
    host: String,
    port: u16,
    user: String,
    key: String,
    host_key: String,
}

impl SshProbe {
    fn from_env() -> Self {
        Self {
            host: std::env::var("MEKA_TEST_SSH_HOST").expect("set MEKA_TEST_SSH_HOST"),
            port: std::env::var("MEKA_TEST_SSH_PORT")
                .ok()
                .and_then(|port| port.parse().ok())
                .unwrap_or(22),
            user: std::env::var("MEKA_TEST_SSH_USER").expect("set MEKA_TEST_SSH_USER"),
            key: std::env::var("MEKA_TEST_SSH_KEY").expect("set MEKA_TEST_SSH_KEY"),
            host_key: std::env::var("MEKA_TEST_SSH_HOST_KEY").expect("set MEKA_TEST_SSH_HOST_KEY"),
        }
    }

    fn table(&self, name: &str) -> String {
        self.table_with(name, &self.key, &self.host_key)
    }

    fn table_with(&self, name: &str, key: &str, host_key: &str) -> String {
        format!(
            "[shell.ssh.{name}]\nhost = {:?}\nport = {}\nuser = {:?}\nkey = {:?}\nhost_key = \
             {:?}\n",
            self.host, self.port, self.user, key, host_key
        )
    }
}

fn ssh_capable_config(network: &str) -> String {
    format!(
        "default_profile = \"mock\"\n\n[accounts.mock]\nbackend = \"anthropic-messages\"\n\n\
         [profiles.mock]\naccount = \"mock\"\nmodel = \"claude-sonnet-4-5\"\n\n[permissions]\n\
         default = \"unrestricted\"\nenabled = [\"read\", \"workspace\", \"unrestricted\"]\n\
         network = {network:?}\n"
    )
}

#[test]
#[ignore = "requires MEKA_TEST_SSH_* set (no connection is made)"]
fn ssh_route_refuses_a_target_whose_key_cannot_be_read() {
    let probe = SshProbe::from_env();
    let missing = Path::new(&probe.key)
        .with_file_name("missing-probe-key")
        .to_string_lossy()
        .into_owned();
    let install = Install::new();
    install.write_config(&format!(
        "{}{}",
        ssh_capable_config("host"),
        probe.table_with("probe", &missing, &probe.host_key)
    ));
    let script = serde_json::json!([
        [
            {"type":"tool_use_start", "id":"run", "name":"shell_execute"},
            {"type":"tool_use_end", "input":{
                "command":"printf SHOULD-NOT-RUN",
                "ssh":{"target":"probe"}}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [{"type":"text", "text":"done"}, {"type":"message_end", "stop_reason":"end_turn"}]
    ]);
    let output = run_scripted_from_with_env(
        &install,
        install.root(),
        &script.to_string(),
        &[
            "--permission",
            "unrestricted",
            "--oneshot",
            "-p",
            "Run the command",
        ],
        &[],
    );
    assert!(output.status.success(), "{:?}", output.stderr);
    let results = tool_results(&install);
    assert!(
        results[0].contains("cannot read its key")
            && results[0].contains("refused rather than left to OpenSSH"),
        "{}",
        results[0]
    );
    assert!(!results[0].contains("SHOULD-NOT-RUN"), "{}", results[0]);
}

#[test]
#[ignore = "requires a reachable SSH test target and MEKA_TEST_SSH_* set"]
fn ssh_route_refuses_a_host_key_that_does_not_match_the_pin() {
    let probe = SshProbe::from_env();
    let public =
        std::fs::read_to_string(format!("{}.pub", probe.key)).expect("the probe key's public half");
    let wrong_pin = public
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let install = Install::new();
    install.write_config(&format!(
        "{}{}",
        ssh_capable_config("host"),
        probe.table_with("probe", &probe.key, &wrong_pin)
    ));
    let script = serde_json::json!([
        [
            {"type":"tool_use_start", "id":"run", "name":"shell_execute"},
            {"type":"tool_use_end", "input":{
                "command":"printf SHOULD-NOT-RUN",
                "ssh":{"target":"probe"}}},
            {"type":"message_end", "stop_reason":"tool_use"}
        ],
        [{"type":"text", "text":"done"}, {"type":"message_end", "stop_reason":"end_turn"}]
    ]);
    let output = run_scripted_from_with_env(
        &install,
        install.root(),
        &script.to_string(),
        &[
            "--permission",
            "unrestricted",
            "--oneshot",
            "-p",
            "Run the command",
        ],
        &[],
    );
    assert!(output.status.success(), "{:?}", output.stderr);
    let results = tool_results(&install);
    assert!(
        results[0].contains("Host key verification failed")
            && results[0].contains("The SSH client exited 255"),
        "{}",
        results[0]
    );
    assert!(!results[0].contains("SHOULD-NOT-RUN"), "{}", results[0]);
}

#[test]
#[ignore = "requires MEKA_TEST_SSH_* set (no connection is made)"]
fn ssh_route_refuses_the_prerequisites_it_never_had() {
    let probe = SshProbe::from_env();
    let run = |config: &str, input: serde_json::Value, level: &str| -> Vec<String> {
        let install = Install::new();
        install.write_config(config);
        let script = serde_json::json!([
            [
                {"type":"tool_use_start", "id":"run", "name":"shell_execute"},
                {"type":"tool_use_end", "input":input},
                {"type":"message_end", "stop_reason":"tool_use"}
            ],
            [{"type":"text", "text":"done"}, {"type":"message_end", "stop_reason":"end_turn"}]
        ]);
        let output = run_scripted_from_with_env(
            &install,
            install.root(),
            &script.to_string(),
            &["--permission", level, "--oneshot", "-p", "Run the command"],
            &[],
        );
        assert!(output.status.success(), "{:?}", output.stderr);
        tool_results(&install)
    };
    let admitted = format!("{}{}", ssh_capable_config("host"), probe.table("probe"));
    let unknown = run(
        &admitted,
        serde_json::json!({"command":"printf hi","ssh":{"target":"nope"}}),
        "unrestricted",
    );
    assert!(
        unknown[0].contains("unknown SSH target \"nope\""),
        "{}",
        unknown[0]
    );
    let low = run(
        &admitted,
        serde_json::json!({"command":"printf hi","ssh":{"target":"probe"}}),
        "workspace",
    );
    assert!(
        low[0].contains("requires `unrestricted` permission; the session is at `workspace`"),
        "{}",
        low[0]
    );
    let narrow = run(
        &format!("{}{}", ssh_capable_config("remote"), probe.table("probe")),
        serde_json::json!({"command":"printf hi","ssh":{"target":"probe"}}),
        "unrestricted",
    );
    assert!(
        narrow[0].contains("needs `[permissions].network = \"host\"`")
            && narrow[0].contains("`remote` cannot be enforced"),
        "{}",
        narrow[0]
    );
    let relative = run(
        &admitted,
        serde_json::json!({"command":"printf hi","ssh":{"target":"probe","working_directory":"relative/path"}}),
        "unrestricted",
    );
    assert!(
        relative[0].contains("an SSH working directory must be an absolute remote path"),
        "{}",
        relative[0]
    );
}
