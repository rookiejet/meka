//! Managed WSL command launches: the framed runner channel, its start permit, and the
//! one collector every native, guest and remote command shares.

#[cfg(windows)]
use async_trait::async_trait;

use super::{subshell::subshell_error, *};
use crate::util::require_str;

pub(super) enum SubshellRoute<'a> {
    #[allow(dead_code, reason = "the route only runs on Windows")]
    Wsl,
    Ssh(&'a serde_json::Map<String, serde_json::Value>),
}

impl ExecuteCommandTool {
    /// The route a `shell_execute` input selects. `wsl` and `ssh` are mutually exclusive, and a
    /// selector that cannot run here is refused rather than silently ignored: a command must not
    /// fall through to the native shell because its route was misspelled or unsupported.
    pub(super) fn selected_route(input: &serde_json::Value) -> Result<Option<SubshellRoute<'_>>> {
        let wsl = crate::util::optional_object(input, "wsl", "shell_execute")?;
        let ssh = crate::util::optional_object(input, "ssh", "shell_execute")?;
        match (wsl, ssh) {
            (Some(_), Some(_)) => Err(subshell_error(
                "shell_execute",
                "`wsl` and `ssh` select different routes; pass at most one",
            )),
            (Some(_), None) => {
                #[cfg(windows)]
                {
                    Ok(Some(SubshellRoute::Wsl))
                }
                #[cfg(not(windows))]
                {
                    Err(subshell_error(
                        "shell_execute",
                        "the `wsl` route is only available on Windows",
                    ))
                }
            }
            (None, Some(ssh)) => Ok(Some(SubshellRoute::Ssh(ssh))),
            (None, None) => Ok(None),
        }
    }

    /// The refusal a routed call meets from its own target, before anything is launched. A route
    /// answers to what it runs, not to the native backend the call does not use.
    pub(super) fn route_refusal(
        &self,
        level: Permission,
        route: SubshellRoute<'_>,
    ) -> Option<ToolOutput> {
        match route {
            SubshellRoute::Wsl => {
                #[cfg(windows)]
                {
                    if self.wsl_target.is_none() {
                        return Some(ToolOutput::from_error(&subshell_error(
                            "shell_execute",
                            "no managed WSL target is configured",
                        )));
                    }
                    if !Permission::Read.is_within(level) {
                        return Some(ToolOutput::from_error(&subshell_error(
                            "shell_execute",
                            format!(
                                "managed WSL requires at least `read` permission; the session is \
                                 at `{level}`"
                            ),
                        )));
                    }
                    None
                }
                #[cfg(not(windows))]
                Some(ToolOutput::from_error(&subshell_error(
                    "shell_execute",
                    "the `wsl` route is only available on Windows",
                )))
            }
            SubshellRoute::Ssh(ssh) => {
                let refusal = (|| -> Result<()> {
                    let name = require_str(
                        &serde_json::Value::Object(ssh.clone()),
                        "target",
                        "shell_execute",
                    )?;
                    let target = super::ssh::refuse_unknown_target(&name, &self.ssh_targets)?;
                    let minimum = target.minimum_permission();
                    if !minimum.is_within(level) {
                        return Err(subshell_error(
                            "shell_execute",
                            format!(
                                "SSH target {name:?} requires `{}` permission; the session is at \
                                 `{level}`",
                                minimum.name()
                            ),
                        ));
                    }
                    if self.site.network != meka_base::config::Network::Host {
                        return Err(subshell_error(
                            "shell_execute",
                            format!(
                                "SSH target {name:?} needs `[permissions].network = \"host\"`; \
                                 `{}` cannot be enforced for a client that dials the target's \
                                 address",
                                self.site.network
                            ),
                        ));
                    }
                    Ok(())
                })();
                refusal.err().map(|error| ToolOutput::from_error(&error))
            }
        }
    }

    /// The refusal a native-Wsl-shell call meets before anything is launched: the session
    /// must hold at least `read`, as every WSL route does, and nothing else gates it here:
    /// whether the guest can confine the level is the guest's to answer at spawn, and a
    /// pinned backend it cannot honour fails there with its remedy, never a quieter one.
    #[cfg(windows)]
    pub(super) fn native_refusal(&self, level: Permission) -> Option<meka_base::error::MekaError> {
        self.native_wsl.as_ref()?;
        if !Permission::Read.is_within(level) {
            return Some(subshell_error(
                "shell_execute",
                format!(
                    "a native WSL shell requires at least `read` permission; the session is \
                     at `{level}`"
                ),
            ));
        }
        None
    }

    /// Run one command on the session's native WSL shell: the session's confinement resolved
    /// as on a native Linux host, its roots translated into the distribution's spelling, and
    /// the command launched through the same call-bound guest channel the managed route
    /// uses. Roots outside the distribution narrow away (a native directory is not a guest
    /// path), which can only shrink what the command reaches.
    #[cfg(windows)]
    pub(super) fn start_native_wsl(
        &self,
        command: String,
        timeout: std::time::Duration,
    ) -> Result<crate::Started> {
        let target = self
            .native_wsl
            .as_ref()
            .ok_or_else(|| subshell_error("shell_execute", "no native WSL target is configured"))?;
        let lease = self.site.permission.lease();
        if let Some(refusal) = self.native_refusal(lease.level) {
            return Err(refusal);
        }
        let confinement = meka_base::sandbox::Confinement::resolve(
            self.sandbox_enabled,
            lease.level,
            &self.scope,
            &self.site.read_scope(),
            &self.site.cwd,
            self.site.network,
        );
        let guest_path = |path: &std::path::Path| -> Option<std::path::PathBuf> {
            meka_base::paths::WslDirectory::from_run_directory(path)
                .ok()
                .flatten()
                .map(|directory| std::path::PathBuf::from(directory.guest_path()))
        };
        let working_directory = guest_path(&self.site.cwd.get()).ok_or_else(|| {
            subshell_error(
                "shell_execute",
                "this session's working directory is not a WSL directory in the configured \
                 distribution; a native WSL shell command must start in one",
            )
        })?;
        let writable: Vec<std::path::PathBuf> = confinement
            .writable()
            .iter()
            .filter_map(|path| guest_path(path))
            .collect();
        let readable: Option<Vec<std::path::PathBuf>> = confinement
            .readable()
            .map(|roots| roots.iter().filter_map(|path| guest_path(path)).collect());
        let native = meka_base::subshell::NativeCommand {
            backend: None,
            writable,
            readable,
        };
        let timeout_ms = timeout.as_millis() as u64;
        let request = target
            .native_request(
                &working_directory.to_string_lossy(),
                &native,
                lease.level,
                meka_base::subshell::Target::guest_network(self.site.network),
                timeout_ms,
                command,
            )
            .map_err(|error| subshell_error("shell_execute", error))?;
        let request_timeout = request.timeout();
        let frame = request
            .encode()
            .map_err(|error| subshell_error("shell_execute", error))?;
        let target = Arc::clone(target);
        Ok(crate::Started::running(None, move |context| async move {
            let started = tokio::time::Instant::now();
            let launching = tokio::time::timeout(
                request_timeout,
                meka_base::sandbox::wsl_host::launch(&target, &frame),
            );
            tokio::pin!(launching);
            let delivered = tokio::select! {
                biased;
                () = lease.revoked() => {
                    if let Some(observation) = &context.teardown {
                        observation.note(false);
                        observation.note_route(meka_base::task::RouteEvidence::Guest);
                    }
                    return Err(subshell_error("shell_execute", "permission was lowered during setup; whether the native WSL command started is unconfirmed"));
                }
                () = context.cancellation.cancelled() => {
                    if let Some(observation) = &context.teardown {
                        observation.note(false);
                        observation.note_route(meka_base::task::RouteEvidence::Guest);
                    }
                    return Err(MekaError::Interrupted);
                }
                delivered = &mut launching => delivered,
            };
            let child = delivered
                .map_err(|_| {
                    subshell_error(
                        "shell_execute",
                        "timed out delivering the native WSL request",
                    )
                })?
                .map_err(|error| subshell_error("shell_execute", format!("{error:#}")))?;
            run_wsl_command_tree(
                child,
                &request.op,
                lease.level,
                request_timeout.saturating_sub(started.elapsed()),
                &context,
                &lease,
                None,
            )
            .await
            .map_err(|failure| match failure {
                CommandTreeError::Interrupted => MekaError::Interrupted,
                CommandTreeError::Wait(error) => subshell_error(
                    "shell_execute",
                    format!("failed to wait for the WSL launcher: {error}"),
                ),
            })
        }))
    }

    /// Route a literal invocation through the managed WSL broker as a one-shot call-bound
    /// channel. The channel lives and dies within this call: no persistent handle, no endpoint
    /// the Windows user could reach after the call ends.
    #[cfg(windows)]
    pub(super) fn start_wsl(
        &self,
        command: String,
        timeout: std::time::Duration,
        wsl: &serde_json::Value,
    ) -> Result<crate::Started> {
        use crate::util::{optional_bool, string_or_list};

        let target = self.wsl_target.as_ref().ok_or_else(|| {
            subshell_error("shell_execute", "no managed WSL target is configured")
        })?;
        let lease = self.site.permission.lease();
        let working_directory = require_str(wsl, "working_directory", "shell_execute")?;
        let workspace = string_or_list(wsl, "workspace", "shell_execute")?.unwrap_or_default();
        let readable = string_or_list(wsl, "readable", "shell_execute")?.unwrap_or_default();
        let read_only = optional_bool(wsl, "read_only", "shell_execute")?.unwrap_or(false);
        let timeout_ms = timeout.as_millis() as u64;
        let (request, identities) = target
            .request(
                meka_base::subshell::Selection {
                    working_directory,
                    workspace,
                    readable,
                    read_only,
                    timeout_ms,
                    command,
                    network: meka_base::subshell::Target::guest_network(self.site.network),
                    scratch: None,
                    transfer: None,
                },
                lease.level,
            )
            .map_err(|error| subshell_error("shell_execute", error))?;
        let request_timeout = request.timeout();
        let frame = request
            .encode()
            .map_err(|error| subshell_error("shell_execute", error))?;
        let target = Arc::clone(target);
        Ok(crate::Started::running(None, move |context| async move {
            // The identities are held until the call is done.
            let _identities = identities;
            let started = tokio::time::Instant::now();
            // Bound delivery as well as execution, and let a stop interrupt the delivery.
            // A request stopped here may already have reached the guest, so whether a command
            // started is unconfirmed; once the launcher is owned, `run_wsl_command_tree`
            // observes the stop itself.
            let launching = tokio::time::timeout(
                request_timeout,
                meka_base::sandbox::wsl_host::launch(&target, &frame),
            );
            tokio::pin!(launching);
            let delivered = tokio::select! {
                biased;
                () = lease.revoked() => {
                    if let Some(observation) = &context.teardown {
                        observation.note(false);
                        observation.note_route(meka_base::task::RouteEvidence::Guest);
                    }
                    return Err(subshell_error("shell_execute", "permission was lowered during setup; whether the managed WSL command started is unconfirmed"));
                }
                () = context.cancellation.cancelled() => {
                    if let Some(observation) = &context.teardown {
                        observation.note(false);
                        observation.note_route(meka_base::task::RouteEvidence::Guest);
                    }
                    return Err(MekaError::Interrupted);
                }
                delivered = &mut launching => delivered,
            };
            let child = delivered
                .map_err(|_| {
                    subshell_error(
                        "shell_execute",
                        "timed out delivering the managed WSL request",
                    )
                })?
                .map_err(|error| subshell_error("shell_execute", format!("{error:#}")))?;
            run_wsl_command_tree(
                child,
                &request.op,
                lease.level,
                request_timeout.saturating_sub(started.elapsed()),
                &context,
                &lease,
                None,
            )
            .await
            .map_err(|failure| match failure {
                CommandTreeError::Interrupted => MekaError::Interrupted,
                CommandTreeError::Wait(error) => subshell_error(
                    "shell_execute",
                    format!("failed to wait for the WSL launcher: {error}"),
                ),
            })
        }))
    }
}

#[derive(Debug)]
pub(super) enum CommandTreeError {
    Interrupted,
    Wait(std::io::Error),
}

/// Which program the command under the collector is: a local command, whose exit status is the
/// call's outcome; the SSH client, whose status 255 is its own failure rather than a remote exit
/// and whose termination leaves the remote side unaccounted for; or a WSL launcher, whose end says
/// nothing about the guest namespace behind it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CommandRoute {
    Native,
    Ssh,
    #[cfg_attr(
        not(windows),
        allow(dead_code, reason = "only the Windows host starts a WSL launcher")
    )]
    Wsl,
}

pub(super) async fn run_command_tree(
    child: meka_base::process::Tree,
    timeout: std::time::Duration,
    context: &crate::ToolContext,
) -> std::result::Result<ToolOutput, CommandTreeError> {
    run_command_tree_route(
        child,
        None,
        timeout,
        context,
        CommandRoute::Native,
        None,
        None,
    )
    .await
}

/// [`run_command_tree`] for the SSH client. The client's own failures and the remote command's
/// outcome share a wait and a capture, but not a meaning, so the result says which one it saw.
pub(super) async fn run_ssh_command_tree(
    child: meka_base::process::Tree,
    timeout: std::time::Duration,
    context: &crate::ToolContext,
    lease: &meka_base::permission::PermissionLease,
) -> std::result::Result<ToolOutput, CommandTreeError> {
    run_command_tree_route(
        child,
        None,
        timeout,
        context,
        CommandRoute::Ssh,
        Some(lease),
        None,
    )
    .await
}

/// What asked a managed launcher or client to stop.
#[derive(Clone, Copy)]
pub(super) enum StopCause {
    Turn,
    Lease,
    Handle,
}

/// Run one managed WSL command to its end, watching every authority that can end it.
///
/// The launcher belongs to one call: a turn stop, a permission downgrade and a handle close all
/// end it through the collector rather than by dropping the wait, so what the guest printed before
/// the stop is still captured and the result states what was and was not observed. The start
/// permit is committed here at the guest's readiness, under the authority the call was admitted
/// at, and every stop is a withdrawal first and a kill only when the guest's terminal proof does
/// not arrive within the teardown grace.
#[cfg(windows)]
pub(super) async fn run_wsl_command_tree(
    child: meka_base::process::Tree,
    op: &str,
    required: Permission,
    timeout: std::time::Duration,
    context: &crate::ToolContext,
    lease: &meka_base::permission::PermissionLease,
    closed: Option<&tokio_util::sync::CancellationToken>,
) -> std::result::Result<ToolOutput, CommandTreeError> {
    run_command_tree_route(
        child,
        Some(WslRun {
            op: op.to_owned(),
            required,
        }),
        timeout,
        context,
        CommandRoute::Wsl,
        Some(lease),
        closed,
    )
    .await
}

pub(super) async fn run_command_tree_route(
    child: meka_base::process::Tree,
    wsl: Option<WslRun>,
    timeout: std::time::Duration,
    context: &crate::ToolContext,
    route: CommandRoute,
    lease: Option<&meka_base::permission::PermissionLease>,
    closed: Option<&tokio_util::sync::CancellationToken>,
) -> std::result::Result<ToolOutput, CommandTreeError> {
    let stop = tokio_util::sync::CancellationToken::new();
    let budget = Arc::new(meka_base::process::OutputBudget::new(MAX_OUTPUT_BYTES));
    let relay = OutputRelay::for_call(context);
    #[cfg(windows)]
    let mut relay = relay;
    #[cfg_attr(
        not(windows),
        allow(
            unused_mut,
            reason = "the Windows controller takes the launcher's stdin"
        )
    )]
    let mut child = child;
    let managed = wsl.is_some();
    // One owner for a managed launch's whole life: the route holds the launcher's stdin (the
    // guest's lifetime signal), answers the guest's readiness through the commit gate, and turns
    // every stop authority into a withdrawal first and a kill only when the guest does not answer
    // with its terminal proof.
    #[cfg(windows)]
    let (frames, mut guest) = match wsl {
        Some(run) => {
            let (ready_tx, ready_rx) = tokio::sync::mpsc::channel(1);
            let permit = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let frames = Arc::new(CommandFrames::new(
                run.op,
                Arc::clone(&budget),
                stop.clone(),
                relay.take(),
                ready_tx,
                Arc::clone(&permit),
            ));
            let input = child.take_lease_input();
            let (writes, written) = tokio::sync::mpsc::channel::<LeaseWrite>(2);
            // The writer detaches with its channel: it ends when the route drops the sender, and
            // its last act is the hangup that withdraws from the guest.
            drop(input.map(|input| tokio::spawn(lease_writer(input, written))));
            let guest = GuestChannel {
                writes: Some(writes),
                permit,
                ready: ready_rx,
                decided: false,
                required: run.required,
            };
            (Some(frames), Some(guest))
        }
        None => (None, None),
    };
    #[cfg(not(windows))]
    let mut guest: Option<()> = {
        drop(wsl);
        None
    };
    let capture = {
        #[cfg(windows)]
        if let Some(frames) = &frames {
            meka_base::process::Capture {
                stdout: meka_base::process::Keep::Head(0),
                stderr: meka_base::process::Keep::Head(8 * meka_base::text::KIB),
                sink: Some(frames.clone() as Arc<dyn meka_base::process::Sink>),
            }
        } else {
            command_capture(&budget, relay)
        }
        #[cfg(not(windows))]
        {
            command_capture(&budget, relay)
        }
    };
    // A managed launcher answers its own end to the host's deadline and every stop: the route
    // withdraws first, so the run keeps no timeout of its own and kills the tree only at the
    // backstop after the teardown grace. The other routes keep the collector's own timeout.
    let run_timeout = if managed { None } else { Some(timeout) };
    let running = meka_base::process::run(
        child,
        capture,
        run_timeout,
        Some(meka_base::process::Stop::Graceful(&stop)),
        DRAIN_TIMEOUT,
    );
    tokio::pin!(running);
    // A route whose transport has no boundary of its own watches the authority that admitted it
    // and the handle that owns it beside the turn. The first cause to fire is the one reported;
    // the collector keeps running until the command has ended and its output has been taken.
    let started = tokio::time::Instant::now();
    let deadline = started + timeout;
    let mut stopped_by = None;
    let mut deadline_hit = false;
    let mut withdraw_at: Option<tokio::time::Instant> = None;
    let finished = loop {
        let teardown_wait = async {
            match withdraw_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            result = &mut running => break result.map_err(CommandTreeError::Wait)?,
            () = context.cancellation.cancelled(), if stopped_by.is_none() => {
                stopped_by = Some(StopCause::Turn);
                withdraw_at = Some(withdraw_guest(&mut guest));
            }
            () = until_revoked(lease), if stopped_by.is_none() => {
                stopped_by = Some(StopCause::Lease);
                withdraw_at = Some(withdraw_guest(&mut guest));
            }
            () = until_closed(closed), if stopped_by.is_none() => {
                stopped_by = Some(StopCause::Handle);
                withdraw_at = Some(withdraw_guest(&mut guest));
            }
            notice = guest_ready(&mut guest) => {
                if notice {
                    commit_permit(
                        &mut guest,
                        lease,
                        timeout.saturating_sub(started.elapsed()),
                    );
                }
            }
            () = teardown_wait, if withdraw_at.is_some() => {
                // The guest did not answer the withdrawal with its terminal proof in time. What
                // the local kill establishes is only the launcher's end; the record says so.
                withdraw_at = None;
                stop.cancel();
            }
            () = tokio::time::sleep_until(deadline), if managed && !deadline_hit && stopped_by.is_none() => {
                deadline_hit = true;
                withdraw_at = Some(withdraw_guest(&mut guest));
            }
        }
    };
    #[cfg(windows)]
    if route == CommandRoute::Wsl {
        return wsl_route_result(
            finished,
            &frames,
            context,
            stopped_by,
            deadline_hit,
            timeout,
            &budget,
        )
        .await;
    }
    let drained = DrainedOutput::from(finished.drained);
    match (route, finished.ended) {
        (_, meka_base::process::Ended::Stopped) => {
            if let Some(observation) = &context.teardown {
                // A local client or launcher reaped is the only thing this end observed. The SSH
                // client's remote command is beyond it.
                observation.note(route == CommandRoute::Native && finished.local_exit.is_some());
                observation.note_route(match route {
                    CommandRoute::Native => meka_base::task::RouteEvidence::Local,
                    CommandRoute::Ssh => meka_base::task::RouteEvidence::Remote,
                    CommandRoute::Wsl => meka_base::task::RouteEvidence::Guest,
                });
            }
            match (route, stopped_by) {
                (_, Some(StopCause::Turn)) | (_, None) => Err(CommandTreeError::Interrupted),
                (CommandRoute::Ssh, Some(StopCause::Lease)) => Ok(killed_command_output(
                    &drained,
                    &ssh_stopped_reason("Permission was lowered; the SSH call was stopped"),
                )),
                (CommandRoute::Native, Some(StopCause::Lease | StopCause::Handle)) => {
                    Err(CommandTreeError::Interrupted)
                }
                (CommandRoute::Ssh, Some(StopCause::Handle)) => Err(CommandTreeError::Interrupted),
                (CommandRoute::Wsl, Some(StopCause::Lease | StopCause::Handle)) => {
                    Err(CommandTreeError::Wait(std::io::Error::other(
                        "a managed WSL run must end through its own result path",
                    )))
                }
            }
        }
        (CommandRoute::Ssh, meka_base::process::Ended::OutputBound) => Ok(killed_command_output(
            &drained,
            &ssh_stopped_reason(&output_bound_reason()),
        )),
        (CommandRoute::Ssh, meka_base::process::Ended::TimedOut) => Ok(killed_command_output(
            &drained,
            &ssh_timed_out_reason(timeout, &budget),
        )),
        (CommandRoute::Native, meka_base::process::Ended::OutputBound) => {
            Ok(killed_command_output(&drained, &output_bound_reason()))
        }
        (CommandRoute::Native, meka_base::process::Ended::TimedOut) => Ok(killed_command_output(
            &drained,
            &timed_out_reason(timeout, &budget),
        )),
        (CommandRoute::Ssh, meka_base::process::Ended::Exited(status))
            if status.code() == Some(255) =>
        {
            Ok(led_by_reason(&drained, ssh_client_failure_reason()))
        }
        (
            CommandRoute::Wsl,
            meka_base::process::Ended::OutputBound | meka_base::process::Ended::TimedOut,
        ) => Err(CommandTreeError::Wait(std::io::Error::other(
            "a managed WSL run must end through its own result path",
        ))),
        (_, meka_base::process::Ended::Exited(status)) => {
            Ok(finish_command(&status, &drained, &budget))
        }
    }
}

/// Until the lease is revoked; never, when this route holds none.
pub(super) async fn until_revoked(lease: Option<&meka_base::permission::PermissionLease>) {
    match lease {
        Some(lease) => lease.revoked().await,
        None => std::future::pending().await,
    }
}

/// Until `closed` fires; never, when the caller has no handle to watch.
pub(super) async fn until_closed(closed: Option<&tokio_util::sync::CancellationToken>) {
    match closed {
        Some(closed) => closed.cancelled().await,
        None => std::future::pending().await,
    }
}

/// What a managed WSL run is: the operation every control frame must echo, and the level the call
/// was admitted at. The start permit commits only while that authority still holds, so the level
/// preserved is the one that admitted the call, not whatever the session reads later.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "the Windows controller owns managed launches")
)]
pub(super) struct WslRun {
    op: String,
    required: Permission,
}

/// How long a stopped managed WSL run is given to answer the host's withdrawal with its terminal
/// proof before the local launcher is torn down anyway. The withdrawal asks the guest to end the
/// namespace and reap it; the grace is what the question gets before the answer stops mattering.
#[cfg(windows)]
pub(super) const TEARDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

/// What one write to a managed launcher's stdin means. The permit is the only thing ever written
/// after the request; hanging up the pipe is the withdrawal.
#[cfg(windows)]
pub(super) enum LeaseWrite {
    /// The start permit line: the remaining budget of the one deadline, in milliseconds.
    Permit(String),
}

/// The launcher's stdin, held by one writer task. Everything the host writes to the guest goes
/// through the channel, so no lock ever sits across pipe I/O and the commit that authorizes a
/// start is a synchronous step.
#[cfg(windows)]
pub(super) struct GuestChannel {
    /// Dropping the sender ends the writer's loop and with it the launcher's stdin: the hangup is
    /// the withdrawal the guest reads.
    writes: Option<tokio::sync::mpsc::Sender<LeaseWrite>>,
    /// Set in the same synchronous step that commits the start permit, so `Started` before the
    /// commit is a protocol failure rather than a race.
    permit: Arc<std::sync::atomic::AtomicBool>,
    /// The guest's readiness notice, at most one.
    ready: tokio::sync::mpsc::Receiver<()>,
    /// The commit decision was made: grant or deny, once.
    decided: bool,
    /// The authority the permit commits under.
    required: Permission,
}

#[cfg(windows)]
pub(super) async fn lease_writer(
    mut input: tokio::process::ChildStdin,
    mut writes: tokio::sync::mpsc::Receiver<LeaseWrite>,
) {
    use tokio::io::AsyncWriteExt as _;

    while let Some(LeaseWrite::Permit(line)) = writes.recv().await {
        if input.write_all(line.as_bytes()).await.is_err() {
            break;
        }
    }
    // Dropping the input hangs up the launcher's stdin, which the guest reads as the host's
    // withdrawal and answers by tearing its namespace down and reaping it.
}

/// The guest's readiness notice: the route answers it through the commit gate. Once the decision
/// is made this pends, so the select arm cannot fire twice.
#[cfg(windows)]
pub(super) async fn guest_ready(guest: &mut Option<GuestChannel>) -> bool {
    let Some(ready) = guest.as_mut().filter(|guest| !guest.decided) else {
        std::future::pending::<()>().await;
        return false;
    };
    ready.ready.recv().await.is_some()
}

/// See the Windows definition: a platform with no managed launcher has nothing to wait for.
#[cfg(not(windows))]
pub(super) async fn guest_ready(_guest: &mut Option<()>) -> bool {
    std::future::pending::<()>().await;
    false
}

/// Withdraw from the guest and return when the teardown grace for its terminal proof ends. A
/// route with no managed launcher has nothing to ask: its grace is already over, and the kill it
/// backs is the only end it can establish.
#[cfg(windows)]
pub(super) fn withdraw_guest(guest: &mut Option<GuestChannel>) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    if let Some(guest) = guest.as_mut() {
        // Dropping the sender ends the writer's loop and with it the launcher's stdin: the hangup
        // is the withdrawal the guest reads.
        drop(guest.writes.take());
        return now + TEARDOWN_GRACE;
    }
    now
}

/// See the Windows definition: a platform with no managed launcher withdraws from nothing.
#[cfg(not(windows))]
pub(super) fn withdraw_guest(_guest: &mut Option<()>) -> tokio::time::Instant {
    tokio::time::Instant::now()
}

/// The one synchronous step that decides a start. Under the lease's own setter locks, enqueue the
/// permit and mark it committed, or refuse: a downgrade or stop that won before the commit cannot
/// be overtaken, and one landing after it is supervised like any later stop. The permit carries
/// the one deadline's remaining budget, so what the launch spent is not the guest's to spend.
#[cfg(windows)]
pub(super) fn commit_permit(
    guest: &mut Option<GuestChannel>,
    lease: Option<&meka_base::permission::PermissionLease>,
    budget: std::time::Duration,
) {
    let Some(guest) = guest.as_mut() else {
        return;
    };
    use std::sync::atomic::Ordering;

    guest.decided = true;
    let line = meka_base::subshell::permit_line(budget);
    let granted = {
        let permit = &guest.permit;
        let writes = guest.writes.as_ref();
        let commit = || {
            let Some(writes) = writes else {
                return false;
            };
            // The flag turns before the line can reach the guest, so a `Started` frame can never
            // outrun the commit it must match; a failed enqueue turns it back, and a guest that
            // could see it then cannot exist because no permit line was ever sent.
            permit.store(true, Ordering::Release);
            if writes.try_send(LeaseWrite::Permit(line.clone())).is_err() {
                permit.store(false, Ordering::Release);
                return false;
            }
            true
        };
        match lease {
            // The commit runs under the lease's own setter locks, so a downgrade or stop that won
            // before it cannot be overtaken.
            Some(lease) => lease
                .with_current_authority(guest.required, commit)
                .unwrap_or(false),
            // A route that holds no lease has nothing to re-check: the commit is the enqueue.
            None => commit(),
        }
    };
    if !granted {
        drop(guest.writes.take());
    }
}

/// See the Windows definition: a platform with no managed launcher permits no start.
#[cfg(not(windows))]
pub(super) fn commit_permit(
    _guest: &mut Option<()>,
    _lease: Option<&meka_base::permission::PermissionLease>,
    _budget: std::time::Duration,
) {
}

/// What stopping or ending a managed WSL launch established, in the three shapes the record may
/// take: the guest reported the reaped namespace, the command never started, or the end is
/// unconfirmed. The host never derives the guest's end from the launcher's.
#[cfg(windows)]
pub(super) fn wsl_end_reason(reason: &str, end: GuestEnd) -> String {
    match (end.started, end.stopped) {
        (false, _) => format!(
            "{reason}\nThe managed WSL command was never started: no start permit was acknowledged"
        ),
        (true, Some(code)) => format!(
            "{reason}\nThe guest reported the command was reaped and its namespace torn down \
             (status {code})"
        ),
        (true, None) => format!(
            "{reason}\nThe guest namespace's end is unconfirmed: the local launcher's end does \
             not confirm it"
        ),
    }
}

/// One managed WSL run's result, from what the guest's own frames proved and what the launcher's
/// end did. The three shapes of [`wsl_end_reason`] are the whole vocabulary here, and the guest's
/// reserved exit codes reconcile a launcher status with the outcome the runner reported.
#[cfg(windows)]
pub(super) async fn wsl_route_result(
    finished: meka_base::process::Finished,
    frames: &Option<Arc<CommandFrames>>,
    context: &crate::ToolContext,
    stopped_by: Option<StopCause>,
    deadline_hit: bool,
    timeout: std::time::Duration,
    budget: &meka_base::process::OutputBudget,
) -> std::result::Result<ToolOutput, CommandTreeError> {
    let Some(frames) = frames else {
        return Err(CommandTreeError::Wait(std::io::Error::other(
            "a managed WSL run without its command stream is a bug in the route",
        )));
    };
    if let Some(error) = frames.error().await {
        return Err(CommandTreeError::Wait(std::io::Error::other(format!(
            "the runner's command stream was refused: {error}"
        ))));
    }
    let (drained, end) = match finished.ended {
        // The runner ended on its own: a stream that stops short of its terminal frames is a
        // stale or broken runner, and the host says so instead of presenting its partial output.
        meka_base::process::Ended::Exited(_) => match frames.outcome().await {
            Ok(parts) => parts,
            Err(error) => {
                // Even a broken stream leaves the record honest: the snapshot says whether a
                // start was ever observed, which is what the teardown note is derived from.
                let (_partial, end) = frames.snapshot().await;
                if let Some(observation) = &context.teardown {
                    observation.note(!end.started || end.stopped.is_some());
                    observation.note_route(meka_base::task::RouteEvidence::Guest);
                }
                let stderr = String::from_utf8_lossy(&finished.drained.stderr.bytes).into_owned();
                let stderr = stderr.trim();
                return Err(CommandTreeError::Wait(std::io::Error::other(
                    if stderr.is_empty() {
                        format!("the WSL runner ended before a complete command stream: {error}")
                    } else {
                        format!(
                            "the WSL runner ended before a complete command stream: {error}: \
                             {stderr}"
                        )
                    },
                )));
            }
        },
        // The host ended the run: a guest killed before it could report owes no terminal frames,
        // and their absence is the honest record of an unconfirmed end.
        _ => frames.snapshot().await,
    };
    if let Some(observation) = &context.teardown {
        // Nothing running is a confirmed end: a command that never started has nothing left to
        // end, and a guest reap is the guest's own record of one.
        observation.note(!end.started || end.stopped.is_some());
        observation.note_route(meka_base::task::RouteEvidence::Guest);
    }
    let reason = |lead: &str| wsl_end_reason(lead, end);
    let guest_cut = frames.output_bound().await;
    if guest_cut && stopped_by.is_none() && !deadline_hit {
        return Ok(killed_command_output(
            &drained,
            &reason(&output_bound_reason()),
        ));
    }
    match (stopped_by, deadline_hit, finished.ended) {
        (Some(StopCause::Turn), ..) => Err(CommandTreeError::Interrupted),
        (Some(StopCause::Lease), ..) => Ok(killed_command_output(
            &drained,
            &reason("Permission was lowered; the managed WSL command was stopped."),
        )),
        (Some(StopCause::Handle), ..) => Ok(killed_command_output(
            &drained,
            &reason("The subshell handle was closed; the managed WSL command was stopped."),
        )),
        (None, true, _) => Ok(killed_command_output(
            &drained,
            &reason(&timed_out_reason(timeout, budget)),
        )),
        (None, false, meka_base::process::Ended::Exited(status)) => {
            match status.code() {
                Some(code) if code == meka_base::subshell::RUNNER_TIMED_OUT => Ok(
                    killed_command_output(&drained, &reason(&timed_out_reason(timeout, budget))),
                ),
                Some(code) if code == meka_base::subshell::RUNNER_CANCELED => {
                    Ok(killed_command_output(
                        &drained,
                        &reason("The managed WSL command was canceled."),
                    ))
                }
                Some(code) if code == meka_base::subshell::RUNNER_ERROR => {
                    let stderr = String::from_utf8_lossy(&finished.drained.stderr.bytes);
                    let stderr = stderr.trim();
                    Err(CommandTreeError::Wait(std::io::Error::other(
                        if stderr.is_empty() {
                            "the managed WSL runner failed".to_owned()
                        } else {
                            format!("the managed WSL runner failed: {stderr}")
                        },
                    )))
                }
                // A command's own exit: the launcher's status and the reaped outcome the guest
                // reported must agree, or the record says which one the host saw and refuses to
                // present either as the command's exit.
                code => match (code, end.stopped) {
                    (Some(code), Some(reported)) if code == reported => {
                        Ok(finish_command(&status, &drained, budget))
                    }
                    (_, Some(reported)) => {
                        Err(CommandTreeError::Wait(std::io::Error::other(format!(
                            "the WSL launcher exited {status:?} but the runner reported the \
                             command was reaped with status {reported}"
                        ))))
                    }
                    (_, None) => Err(CommandTreeError::Wait(std::io::Error::other(
                        "the WSL runner exited without reporting the command's outcome",
                    ))),
                },
            }
        }
        (None, false, ended) => {
            let lead = match ended {
                meka_base::process::Ended::OutputBound => output_bound_reason(),
                meka_base::process::Ended::TimedOut => timed_out_reason(timeout, budget),
                _ => "The managed WSL launcher was stopped.".to_owned(),
            };
            Ok(killed_command_output(&drained, &reason(&lead)))
        }
    }
}

/// Why an SSH call ended before the client reported an exit, with the one fact the local kill
/// cannot establish: what the remote command is doing now.
pub(super) fn ssh_stopped_reason(reason: &str) -> String {
    format!("{reason}\nThe local SSH client was stopped; the remote command's state is unknown")
}

pub(super) fn ssh_timed_out_reason(
    timeout: std::time::Duration,
    budget: &meka_base::process::OutputBudget,
) -> String {
    let mut reason = format!(
        "SSH call timed out after {}ms; the local client was stopped, so the remote command's \
         state is unknown",
        timeout.as_millis()
    );
    if budget.is_exhausted() {
        reason.push('\n');
        reason.push_str(&output_cut_note());
    }
    reason
}

/// What status 255 from `ssh` establishes. The client uses it for its own failures, and a remote
/// command that exits 255 reports the same number, so the outcome is not a confirmed remote exit.
pub(super) fn ssh_client_failure_reason() -> &'static str {
    "The SSH client exited 255: the client failed, or the remote command exited 255. Meka cannot \
     tell which, so no remote exit status was confirmed"
}
/// The framed command response the WSL runner writes: control frames and stdout/stderr chunks on
/// one stream. The parser enforces the order (ready, started, output, stopped, done), the operation
/// identifier on every control frame, the payload bound and the shared output budget, and hands
/// every accepted chunk to the live relay in arrival order. Raw bytes never reach the transcript,
/// so the teardown proof cannot be forged by a command's own output.
///
/// `ready` is where the guest's sandbox proof reaches the route: the guest proved its sandbox and
/// waits for the one line that permits a start. The route answers it through the commit gate, and
/// `Started` is only accepted after that commit, so a permit is never inferred from a start.
#[cfg(windows)]
pub(super) struct CommandFrames {
    state: tokio::sync::Mutex<CommandFrameState>,
    budget: Arc<meka_base::process::OutputBudget>,
    stop: tokio_util::sync::CancellationToken,
    relay: Option<OutputRelay>,
    /// The operation every control frame must echo.
    op: String,
    /// Where the readiness notice goes; bounded, and Ready happens at most once.
    ready: tokio::sync::mpsc::Sender<()>,
    /// Set in the same synchronous step that commits the start permit, so `Started` before the
    /// commit is a protocol failure rather than a race.
    permit: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(windows)]
#[derive(Default)]
pub(super) struct CommandFrameState {
    buffer: Vec<u8>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    ready: bool,
    started: bool,
    stopped: Option<i32>,
    done: bool,
    error: Option<String>,
    cut: bool,
}

#[cfg(windows)]
impl CommandFrames {
    fn new(
        op: String,
        budget: Arc<meka_base::process::OutputBudget>,
        stop: tokio_util::sync::CancellationToken,
        relay: Option<OutputRelay>,
        ready: tokio::sync::mpsc::Sender<()>,
        permit: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            state: tokio::sync::Mutex::new(CommandFrameState::default()),
            budget,
            stop,
            relay,
            op,
            ready,
            permit,
        }
    }

    /// Parse every complete frame in `chunk`, relaying accepted output after the lock is released.
    async fn push(&self, chunk: &[u8]) {
        use std::sync::atomic::Ordering;

        let mut state = self.state.lock().await;
        if state.error.is_some() {
            return;
        }
        if state.done {
            if !chunk.is_empty() {
                state.error = Some("the runner wrote past its done frame".to_string());
                self.stop.cancel();
            }
            return;
        }
        state.buffer.extend_from_slice(chunk);
        let mut relayed = Vec::new();
        loop {
            let Some(newline) = state.buffer.iter().position(|byte| *byte == b'\n') else {
                if state.buffer.len() > meka_base::subshell::FRAME_BYTES {
                    state.error = Some("a command frame exceeded its bound".to_string());
                    self.stop.cancel();
                }
                break;
            };
            if newline > meka_base::subshell::FRAME_BYTES {
                state.error = Some("a command frame exceeded its bound".to_string());
                self.stop.cancel();
                break;
            }
            let line = state.buffer.get(..newline).unwrap_or_default();
            let frame = match meka_base::subshell::Frame::decode(line) {
                Ok(frame) => frame,
                Err(error) => {
                    state.error = Some(format!("{error:#}"));
                    self.stop.cancel();
                    break;
                }
            };
            let payload = match &frame {
                meka_base::subshell::Frame::Output { len, .. } => match usize::try_from(*len) {
                    Ok(len) if len <= meka_base::subshell::FRAME_BYTES => len,
                    _ => {
                        state.error = Some("a command output frame exceeded its bound".to_string());
                        self.stop.cancel();
                        break;
                    }
                },
                _ => 0,
            };
            if state.buffer.len() < newline + 1 + payload {
                break;
            }
            state.buffer.drain(..=newline);
            let bytes: Vec<u8> = state.buffer.drain(..payload).collect();
            match frame {
                meka_base::subshell::Frame::Ready { op } => {
                    if op != self.op {
                        state.error = Some("the runner named another operation".to_string());
                        self.stop.cancel();
                        break;
                    }
                    if state.ready || state.started || state.stopped.is_some() || state.done {
                        state.error =
                            Some("the runner reported readiness out of order".to_string());
                        self.stop.cancel();
                        break;
                    }
                    state.ready = true;
                    if self.ready.try_send(()).is_err() {
                        // The route already stopped watching: no permit can authorize this
                        // start, and the teardown path owns the launcher now.
                        state.error = Some(
                            "the runner reported readiness after the host stopped".to_string(),
                        );
                        self.stop.cancel();
                        break;
                    }
                }
                meka_base::subshell::Frame::Started { op } => {
                    if op != self.op {
                        state.error = Some("the runner named another operation".to_string());
                        self.stop.cancel();
                        break;
                    }
                    if !self.permit.load(Ordering::Acquire) {
                        state.error = Some("the runner started without a start permit".to_string());
                        self.stop.cancel();
                        break;
                    }
                    if !state.ready || state.started || state.stopped.is_some() || state.done {
                        state.error = Some("a command started out of order".to_string());
                        self.stop.cancel();
                        break;
                    }
                    state.started = true;
                }
                meka_base::subshell::Frame::Output { stream, .. } => {
                    if !state.started || state.stopped.is_some() || state.done {
                        state.error = Some("command output arrived out of order".to_string());
                        self.stop.cancel();
                        break;
                    }
                    let keep = self.budget.spend(bytes.len());
                    match stream {
                        meka_base::subshell::OutputStream::Stdout => {
                            state.stdout.extend_from_slice(&bytes)
                        }
                        meka_base::subshell::OutputStream::Stderr => {
                            state.stderr.extend_from_slice(&bytes)
                        }
                    }
                    if !keep {
                        state.cut = true;
                        self.stop.cancel();
                        break;
                    }
                    relayed.push((
                        match stream {
                            meka_base::subshell::OutputStream::Stdout => {
                                meka_base::process::Stream::Stdout
                            }
                            meka_base::subshell::OutputStream::Stderr => {
                                meka_base::process::Stream::Stderr
                            }
                        },
                        bytes,
                    ));
                }
                meka_base::subshell::Frame::Stopped { op, code } => {
                    if op != self.op {
                        state.error = Some("the runner named another operation".to_string());
                        self.stop.cancel();
                        break;
                    }
                    if !state.started || state.stopped.is_some() || state.done {
                        state.error = Some("a command stopped out of order".to_string());
                        self.stop.cancel();
                        break;
                    }
                    state.stopped = Some(code);
                }
                meka_base::subshell::Frame::Done { op } => {
                    if op != self.op {
                        state.error = Some("the runner named another operation".to_string());
                        self.stop.cancel();
                        break;
                    }
                    if state.stopped.is_none() || state.done {
                        state.error = Some("a command finished out of order".to_string());
                        self.stop.cancel();
                        break;
                    }
                    state.done = true;
                }
                _ => {
                    state.error = Some("a transfer frame arrived on a command stream".to_string());
                    self.stop.cancel();
                    break;
                }
            }
        }
        drop(state);
        if let Some(relay) = &self.relay {
            for (stream, bytes) in relayed {
                meka_base::process::Sink::receive(relay, stream, &bytes).await;
            }
        }
    }

    /// What the parser accepted and what the guest proved. A stream that ends before an observed
    /// start owes no terminal frames and is a complete answer of its own: the command never
    /// started. A stream that started and then ended before its terminal frames, or that carries
    /// a protocol failure, is refused: the host reports a failed transfer-like end rather than
    /// presenting partial output as a normal command result.
    async fn outcome(&self) -> std::result::Result<(DrainedOutput, GuestEnd), String> {
        let state = self.state.lock().await;
        if let Some(error) = &state.error {
            return Err(error.clone());
        }
        if state.done {
            if !state.buffer.is_empty() {
                return Err("the runner ended mid-frame".to_string());
            }
            return Ok((state.drained(), state.guest_end()));
        }
        if !state.started {
            return Ok((state.drained(), state.guest_end()));
        }
        drop(state);
        Err("the runner ended before its terminal frames".to_string())
    }

    /// What the parser accepted and what the guest proved, for a run the host ended itself: the
    /// missing terminal frames of a guest that was killed before it could report are the record,
    /// not a stream failure.
    async fn snapshot(&self) -> (DrainedOutput, GuestEnd) {
        let state = self.state.lock().await;
        (state.drained(), state.guest_end())
    }

    async fn output_bound(&self) -> bool {
        self.state.lock().await.cut
    }

    async fn error(&self) -> Option<String> {
        self.state.lock().await.error.clone()
    }
}

#[cfg(windows)]
impl CommandFrameState {
    fn drained(&self) -> DrainedOutput {
        DrainedOutput {
            stdout: String::from_utf8_lossy(&self.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&self.stderr).into_owned(),
            stopped_early: false,
        }
    }

    fn guest_end(&self) -> GuestEnd {
        GuestEnd {
            started: self.started,
            stopped: self.stopped,
        }
    }
}

/// What the guest's own frames proved about a managed WSL command and its namespace.
///
/// The host never derives the guest's end from the launcher's: `stopped` is what the guest
/// reported after it tore its namespace down and reaped it, which it does on cancellation and
/// timeout as well as on a normal exit. Its absence is the record's honest answer, not a gap to
/// paper over.
#[cfg(windows)]
#[derive(Clone, Copy, Debug)]
pub(super) struct GuestEnd {
    /// The guest acknowledged the start permit with an observed start.
    started: bool,
    /// The reaped namespace's exit status, when the guest reported one.
    stopped: Option<i32>,
}

#[cfg(windows)]
#[async_trait]
impl meka_base::process::Sink for CommandFrames {
    async fn receive(&self, stream: meka_base::process::Stream, chunk: &[u8]) {
        if stream == meka_base::process::Stream::Stdout {
            self.push(chunk).await;
        }
    }
}
