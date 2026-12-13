#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, Write};

use super::*;

/// A stand-in for the daemon: a socket that answers with whatever a test scripted.
///
/// Nothing here is root-owned, so it is the wire and the pump these tests exercise, never the
/// trust check: [`trust`] refuses every socket a test can create, which is the point of it.
struct Fake {
    directory: tempfile::TempDir,
}

impl Fake {
    /// Accept one connection and drive it with `script`.
    fn start(script: impl FnOnce(&mut Peer) + Send + 'static) -> Self {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("jailbroker.sock");
        let listener =
            std::os::unix::net::UnixListener::bind(&path).expect("binds a socket in a temp dir");
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accepts the connection");
            let mut peer = Peer::new(stream);
            script(&mut peer);
        });
        Self { directory }
    }

    fn socket(&self) -> PathBuf {
        self.directory.path().join("jailbroker.sock")
    }
}

/// The client end of one connection, as the daemon's side of it sees it.
struct Peer {
    reader: std::io::BufReader<std::os::unix::net::UnixStream>,
    writer: std::os::unix::net::UnixStream,
}

impl Peer {
    fn new(stream: std::os::unix::net::UnixStream) -> Self {
        let writer = stream.try_clone().expect("clones the socket");
        Self {
            reader: std::io::BufReader::new(stream),
            writer,
        }
    }

    /// The next request, decoded.
    fn request(&mut self) -> serde_json::Value {
        let mut line = String::new();
        self.reader.read_line(&mut line).expect("reads a request");
        serde_json::from_str(&line).expect("the request is JSON")
    }

    /// One event line.
    fn send(&mut self, event: serde_json::Value) {
        let mut line = serde_json::to_string(&event).expect("event JSON");
        line.push('\n');
        self.writer.write_all(line.as_bytes()).expect("writes");
        self.writer.flush().expect("flushes");
    }
}

/// The events a fake sends to accept a plan, so a test's script can get to the part it is
/// about.
fn started(peer: &mut Peer) -> serde_json::Value {
    let request = peer.request();
    peer.send(serde_json::json!({
        "event": "started",
        "id": request["id"],
        "jail": "jb-0001-0",
        "mounts": 20,
        "clipped": [],
        "dry_run": false,
    }));
    request
}

fn a_plan(confinement: &Confinement) -> Plan {
    plan_for(
        confinement,
        Path::new("/usr/home/example/src/project"),
        &[PathBuf::from("/usr/home/example/.config/meka")],
        &[
            (OsString::from("PATH"), OsString::from("/bin:/usr/bin")),
            (OsString::from("TOKEN"), OsString::from("secret")),
        ],
        "ls -la",
    )
}

/// The request the daemon parses is a fixed shape: it refuses a field it does not know, so a
/// renamed field is a refusal at runtime rather than a compile error here.
#[test]
fn the_request_carries_exactly_the_fields_the_daemon_knows() {
    let plan = a_plan(&Confinement::Workspace {
        writable: vec![PathBuf::from("/usr/home/example/src")],
        readable: None,
        network: crate::config::Network::Host,
    });
    let encoded = plan.request("rjct4m").expect("a request line");
    assert!(encoded.ends_with('\n'), "one request is one line");

    let value: serde_json::Value = serde_json::from_str(&encoded).expect("JSON");
    let object = value.as_object().expect("an object");
    let mut keys: Vec<&String> = object.keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "argv", "base", "cwd", "env", "hidden", "id", "level", "masks", "op", "v", "writable"
        ],
        "the daemon refuses a field it does not know"
    );
    assert_eq!(value["v"], 1);
    assert_eq!(value["op"], "run");
    assert_eq!(value["id"], "rjct4m");
    assert_eq!(value["level"], "workspace");
    assert_eq!(value["base"], "/");
    assert_eq!(value["cwd"], "/usr/home/example/src/project");
    assert_eq!(
        value["writable"],
        serde_json::json!(["/usr/home/example/src"])
    );
    assert_eq!(value["argv"], serde_json::json!(["sh", "-c", "ls -la"]));
    assert_eq!(
        value["masks"],
        serde_json::json!([
            { "path": "/tmp", "mode": "1777", "owner": "root" },
            { "path": "/var/tmp", "mode": "1777", "owner": "root" }
        ])
    );
    assert_eq!(
        value["hidden"],
        serde_json::json!([
            { "path": "/usr/home/example/.config/meka", "mode": "0700", "owner": "root" }
        ])
    );
    assert_eq!(value["env"]["PATH"], "/bin:/usr/bin");
}

/// `read` names nothing writable, which is the whole of what the level means.
#[test]
fn a_read_plan_mounts_nothing_read_write() {
    let plan = a_plan(&Confinement::ReadOnly {
        readable: None,
        network: crate::config::Network::Host,
    });
    assert_eq!(plan.level, Level::Read);
    assert!(plan.writable.is_empty());
}

/// `workspace` carries the roots the write fence resolved, and nothing else.
#[test]
fn a_workspace_plan_carries_the_roots_meka_resolved() {
    let roots = vec![
        PathBuf::from("/usr/home/example/src"),
        PathBuf::from("/usr/home/example/notes"),
    ];
    let plan = a_plan(&Confinement::Workspace {
        writable: roots.clone(),
        readable: None,
        network: crate::config::Network::Host,
    });
    assert_eq!(plan.level, Level::Workspace);
    assert_eq!(plan.writable, roots);
}

/// A `workspace` whose roots all failed to resolve is read-only in effect, and the daemon
/// refuses a `workspace` plan that names no root, so it is sent as `read`.
#[test]
fn a_workspace_that_resolved_to_nothing_is_sent_as_read() {
    let plan = a_plan(&Confinement::Workspace {
        writable: Vec::new(),
        readable: None,
        network: crate::config::Network::Host,
    });
    assert_eq!(plan.level, Level::Read);
    assert!(plan.writable.is_empty());
}

/// An unconfined call never reaches this backend, but if it did it must not be able to ask for
/// writes: the mapping is total.
#[test]
fn an_unconfined_confinement_is_still_only_read() {
    let plan = a_plan(&Confinement::Unconfined);
    assert_eq!(plan.level, Level::Read);
    assert!(plan.writable.is_empty());
}

/// A variable that cannot be written as JSON text is left out rather than mangled.
#[test]
fn a_variable_that_is_not_text_is_left_out() {
    use std::os::unix::ffi::OsStringExt;

    let environment = vec![
        (OsString::from("PATH"), OsString::from("/bin")),
        (
            OsString::from("ODD"),
            OsString::from_vec(vec![0x66, 0x80, 0x6f]),
        ),
    ];
    let plan = plan_for(
        &Confinement::ReadOnly {
            readable: None,
            network: crate::config::Network::Host,
        },
        Path::new("/tmp"),
        &[],
        &environment,
        "true",
    );
    assert_eq!(plan.env.len(), 1);
    assert_eq!(plan.env["PATH"], "/bin");
}

/// A path that cannot be written as JSON makes the whole plan refuse, rather than arriving at
/// the daemon as a different path.
#[test]
fn a_working_directory_that_is_not_text_refuses_the_plan() {
    use std::os::unix::ffi::OsStringExt;

    let cwd = PathBuf::from(OsString::from_vec(vec![0x2f, 0x80]));
    let plan = plan_for(
        &Confinement::ReadOnly {
            readable: None,
            network: crate::config::Network::Host,
        },
        &cwd,
        &[],
        &[],
        "/bin/true",
    );
    let failure = plan.request("id").expect_err("a path JSON cannot carry");
    assert!(failure.message().contains("request"), "{failure:?}");
}

/// A refusal arrives before the daemon has built anything, and it is the daemon's own words
/// that reach the model.
#[tokio::test]
async fn a_refused_plan_fails_the_call_with_the_daemon_s_sentence() {
    let fake = Fake::start(|peer| {
        let _ = peer.request();
        peer.send(serde_json::json!({
            "event": "error",
            "id": "",
            "kind": "policy",
            "message": "the prefix policy refuses /usr/home/example at rw: prefix / grants ro",
        }));
    });
    let stream = tokio::net::UnixStream::connect(fake.socket())
        .await
        .expect("connects");
    let failure = start(
        stream,
        a_plan(&Confinement::ReadOnly {
            readable: None,
            network: crate::config::Network::Host,
        }),
    )
    .await
    .expect_err("a refusal is not a session");
    assert!(
        failure.message().contains("prefix / grants ro"),
        "{failure:?}"
    );
}

/// Output arrives on the two streams as the command writes it, and the exit status ends the
/// session.
#[tokio::test]
async fn output_is_streamed_and_the_exit_status_is_the_outcome() {
    let fake = Fake::start(|peer| {
        started(peer);
        for line in ["first\n", "second\n"] {
            peer.send(serde_json::json!({"event": "stdout", "id": "x", "data": line}));
        }
        peer.send(serde_json::json!({"event": "stderr", "id": "x", "data": "complaint\n"}));
        peer.send(serde_json::json!({"event": "exit", "id": "x", "status": 3, "canceled": false}));
    });
    let stream = tokio::net::UnixStream::connect(fake.socket())
        .await
        .expect("connects");
    let mut running = start(
        stream,
        a_plan(&Confinement::ReadOnly {
            readable: None,
            network: crate::config::Network::Host,
        }),
    )
    .await
    .expect("a session");

    use tokio::io::AsyncReadExt;

    let mut out = String::new();
    running
        .stdout
        .read_to_string(&mut out)
        .await
        .expect("reads the output");
    let mut err = String::new();
    running
        .stderr
        .read_to_string(&mut err)
        .await
        .expect("reads the output");
    assert_eq!(out, "first\nsecond\n");
    assert_eq!(err, "complaint\n");
    assert_eq!(
        running
            .outcome
            .await
            .expect("the pump ends")
            .expect("an exit"),
        Outcome {
            status: 3,
            canceled: false,
            clipped: Vec::new()
        }
    );
}

/// A daemon that goes away mid-command is a failure, not a command that exited zero.
#[tokio::test]
async fn a_daemon_that_goes_away_mid_command_fails_the_call() {
    let fake = Fake::start(|peer| {
        started(peer);
        peer.send(serde_json::json!({"event": "stdout", "id": "x", "data": "half a line"}));
    });
    let stream = tokio::net::UnixStream::connect(fake.socket())
        .await
        .expect("connects");
    let mut running = start(
        stream,
        a_plan(&Confinement::ReadOnly {
            readable: None,
            network: crate::config::Network::Host,
        }),
    )
    .await
    .expect("a session");
    use tokio::io::AsyncReadExt;
    let mut out = String::new();
    running
        .stdout
        .read_to_string(&mut out)
        .await
        .expect("reads the output");
    assert_eq!(out, "half a line");
    let failure = running
        .outcome
        .await
        .expect("the pump ends")
        .expect_err("no exit status");
    assert!(
        failure.message().contains("before the command ended"),
        "{failure:?}"
    );
}

/// A canceling call sends the id of the request the daemon is running, and the exit it gets
/// back says it was canceled.
#[tokio::test]
async fn canceling_names_the_running_request() {
    let fake = Fake::start(|peer| {
        let request = started(peer);
        let cancel = peer.request();
        assert_eq!(cancel["op"], "cancel", "{cancel}");
        assert_eq!(cancel["id"], request["id"], "{cancel}");
        peer.send(serde_json::json!({
            "event": "exit",
            "id": request["id"],
            "status": 137,
            "canceled": true,
        }));
    });
    let stream = tokio::net::UnixStream::connect(fake.socket())
        .await
        .expect("connects");
    let running = start(
        stream,
        a_plan(&Confinement::ReadOnly {
            readable: None,
            network: crate::config::Network::Host,
        }),
    )
    .await
    .expect("a session");
    running.cancel.send().await.expect("the cancel is sent");
    let outcome = running
        .outcome
        .await
        .expect("the pump ends")
        .expect("an exit");
    assert_eq!(outcome, Outcome {
        status: 137,
        canceled: true,
        clipped: Vec::new()
    });
}

/// A line that is not an event is the socket not being a broker, which is a failure rather than
/// an empty command.
#[tokio::test]
async fn a_socket_that_answers_with_anything_else_is_a_failure() {
    let fake = Fake::start(|peer| {
        let mut line = String::new();
        peer.reader.read_line(&mut line).expect("reads the request");
        peer.writer
            .write_all(b"{\"hello\":true}\n")
            .expect("writes");
        peer.writer.flush().expect("flushes");
    });
    let stream = tokio::net::UnixStream::connect(fake.socket())
        .await
        .expect("connects");
    let failure = start(
        stream,
        a_plan(&Confinement::ReadOnly {
            readable: None,
            network: crate::config::Network::Host,
        }),
    )
    .await
    .expect_err("not an event");
    assert!(
        failure.message().contains("not a jailbroker"),
        "{failure:?}"
    );
}

/// A dry run is not a session: the daemon built no jail and ran nothing, so the call fails rather
/// than reporting an exit the command never produced.
#[tokio::test]
async fn a_dry_run_fails_the_call_rather_than_reporting_an_exit() {
    let fake = Fake::start(|peer| {
        let request = peer.request();
        peer.send(serde_json::json!({
            "event": "started",
            "id": request["id"],
            "jail": "jb-0001-0",
            "mounts": 0,
            "clipped": [],
            "dry_run": true,
        }));
    });
    let stream = tokio::net::UnixStream::connect(fake.socket())
        .await
        .expect("connects");
    let failure = start(
        stream,
        a_plan(&Confinement::ReadOnly {
            readable: None,
            network: crate::config::Network::Host,
        }),
    )
    .await
    .expect_err("a dry run is not a session");
    assert!(failure.message().contains("dry run"), "{failure:?}");
    assert!(failure.message().contains("did not run"), "{failure:?}");
}

/// A daemon that accepts the connection and says nothing is bounded by the handshake deadline,
/// not by the caller's patience: without it the call would wait forever for a first event.
#[tokio::test]
async fn a_daemon_that_never_answers_the_plan_is_bounded_by_the_handshake_deadline() {
    let fake = Fake::start(|peer| {
        let _ = peer.request();
        // Hold the connection open and say nothing: this read sits until the client goes away
        // at the deadline and drops its end, which is the silence the deadline bounds. Ending
        // the script here would drop the socket and answer with a closed connection instead.
        let mut sink = String::new();
        let _ = peer.reader.read_line(&mut sink);
    });
    let stream = tokio::net::UnixStream::connect(fake.socket())
        .await
        .expect("connects");
    let failure = start_with_timeout(
        stream,
        a_plan(&Confinement::ReadOnly {
            readable: None,
            network: crate::config::Network::Host,
        }),
        std::time::Duration::from_millis(200),
    )
    .await
    .expect_err("no answer within the deadline");
    assert!(failure.message().contains("did not answer"), "{failure:?}");
}

/// A workspace session whose boundary the daemon clipped carries the clipped paths to its outcome,
/// so the tool result can say what the daemon cut rather than only logging it.
#[tokio::test]
async fn clipped_paths_on_a_workspace_session_reach_the_outcome() {
    let fake = Fake::start(|peer| {
        let request = peer.request();
        peer.send(serde_json::json!({
            "event": "started",
            "id": request["id"],
            "jail": "jb-0001-0",
            "mounts": 20,
            "clipped": ["/usr/home/example/src/secret"],
            "dry_run": false,
        }));
        peer.send(serde_json::json!({"event": "exit", "id": "x", "status": 0, "canceled": false}));
    });
    let stream = tokio::net::UnixStream::connect(fake.socket())
        .await
        .expect("connects");
    let running = start(
        stream,
        a_plan(&Confinement::Workspace {
            writable: vec![PathBuf::from("/usr/home/example/src")],
            readable: None,
            network: crate::config::Network::Host,
        }),
    )
    .await
    .expect("a session");
    assert_eq!(
        running
            .outcome
            .await
            .expect("the pump ends")
            .expect("an exit"),
        Outcome {
            status: 0,
            canceled: false,
            clipped: vec!["/usr/home/example/src/secret".to_string()]
        }
    );
}

/// The probe's answer is what makes the socket a usable backend, and the policy it reports is
/// what the startup warning is built from.
#[tokio::test]
async fn a_probe_answer_becomes_a_capability() {
    let fake = Fake::start(|peer| {
        let request = peer.request();
        assert_eq!(request["op"], "probe");
        peer.send(serde_json::json!({
            "event": "probe",
            "v": 1,
            "levels": ["read", "workspace"],
            "prefixes": [
                {"path": "/", "mode": "ro"},
                {"path": "/usr/home/example/src", "mode": "rw"},
            ],
        }));
    });
    let stream = std::os::unix::net::UnixStream::connect(fake.socket()).expect("connects");
    let answer = ask(stream).expect("a probe answer");
    assert_eq!(answer.writable_prefixes, vec![PathBuf::from(
        "/usr/home/example/src"
    )]);
}

/// A version this client does not speak is refused rather than half-understood.
#[tokio::test]
async fn another_version_is_not_a_backend() {
    let fake = Fake::start(|peer| {
        let _ = peer.request();
        peer.send(serde_json::json!({
            "event": "probe",
            "v": 2,
            "levels": ["read"],
            "prefixes": [],
        }));
    });
    let stream = std::os::unix::net::UnixStream::connect(fake.socket()).expect("connects");
    let reason = ask(stream).expect_err("a version meka does not speak");
    assert!(reason.contains("speaks version 2"), "{reason}");
}

/// A policy with no writable prefix is a probe answer too, and it is the one the startup
/// warning is emitted for.
#[test]
fn a_policy_that_grants_no_write_is_reported_to_the_warning() {
    let fake = Fake::start(|peer| {
        let _ = peer.request();
        peer.send(serde_json::json!({
            "event": "probe",
            "v": 1,
            "levels": ["read", "workspace"],
            "prefixes": [{"path": "/", "mode": "ro"}],
        }));
    });
    let stream = std::os::unix::net::UnixStream::connect(fake.socket()).expect("connects");
    let answer = ask(stream).expect("a probe answer");
    assert!(answer.writable_prefixes.is_empty());
}

/// A path with nothing at it is refused by name, which is what a user sees when the broker is
/// not running.
#[test]
fn a_socket_that_is_not_there_is_refused_by_name() {
    let temp = tempfile::tempdir().expect("tempdir");
    let missing = temp.path().join("nothing.sock");
    let reason = trust(&missing).expect_err("nothing is there");
    assert!(reason.contains("no socket at"), "{reason}");
    assert!(reason.contains("nothing.sock"), "{reason}");
}

/// A directory is not a socket, whatever its name ends in.
#[test]
fn a_directory_is_not_a_socket() {
    let temp = tempfile::tempdir().expect("tempdir");
    let reason = trust(temp.path()).expect_err("a directory is not a socket");
    assert!(reason.contains("is not a socket"), "{reason}");
}

/// A socket this user owns is not one root put there, whatever its mode says.
#[test]
fn a_socket_this_user_owns_is_refused() {
    let fake = Fake::start(|_| {});
    let reason = trust(&fake.socket()).expect_err("a socket this user owns");
    assert!(reason.contains("not owned by root"), "{reason}");
}

/// The directories are checked, not only the socket, and the check walks the whole path: a
/// directory a group or anyone else can write is one where a socket could be swapped for
/// another, which is why the daemon's own directory is root-owned.
#[test]
fn a_directory_this_user_can_write_is_not_a_trusted_chain() {
    let temp = tempfile::tempdir().expect("tempdir");
    let reason = chain_is_root_owned(&temp.path().join("jailbroker.sock"))
        .expect_err("a directory this process just created is writable by this user");
    assert!(
        reason.contains("writable by someone other than root"),
        "{reason}"
    );

    // The control, and why this is a predicate rather than a hardcoded list: where the daemon
    // usually puts its socket is trusted, and an operator who puts it somewhere else that is
    // root-owned gets the same answer.
    let usual = Path::new("/var/run/jailbroker.sock");
    if Path::new("/var/run").is_dir() {
        assert!(
            chain_is_root_owned(usual).is_ok(),
            "/var/run must be trusted, or the broker is unreachable on an ordinary host"
        );
    }
}
