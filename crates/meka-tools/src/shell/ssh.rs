//! Named SSH command targets: the pinned OpenSSH client, its route, and the refusals that
//! keep a remote command from standing in for a local one.

use super::{
    subshell::subshell_error,
    wsl::{CommandTreeError, run_ssh_command_tree},
    *,
};
use crate::util::require_str;

/// The named SSH target `name` selects, or the one refusal every door that looks one up
/// speaks: what was asked for, and what is configured, so the correction is in the sentence.
pub(super) fn refuse_unknown_target<'a>(
    name: &str,
    targets: &'a std::collections::BTreeMap<String, std::sync::Arc<meka_base::subshell::SshTarget>>,
) -> Result<&'a meka_base::subshell::SshTarget> {
    targets
        .get(name)
        .ok_or_else(|| {
            subshell_error(
                "shell_execute",
                meka_base::text::unknown_name("SSH target", name, targets.keys()),
            )
        })
        .map(|target| target.as_ref())
}

/// One word quoted for a POSIX shell, so the remote shell reads it as a single literal argument.
pub(super) fn shell_quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// The OpenSSH client this process runs: the one the platform installs, found by absolute path so
/// a `PATH` entry cannot substitute another program for it.
pub(super) fn ssh_binary() -> Result<std::path::PathBuf> {
    #[cfg(windows)]
    let candidate = meka_base::sandbox::wsl_host::system_directory()
        .map_err(|error| {
            subshell_error("shell_execute", format!("cannot locate Windows: {error}"))
        })?
        .join("OpenSSH")
        .join("ssh.exe");
    #[cfg(not(windows))]
    let candidate = std::path::PathBuf::from("/usr/bin/ssh");
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(subshell_error(
            "shell_execute",
            format!(
                "OpenSSH client not found at {}; install the OpenSSH client to use an SSH target",
                candidate.display()
            ),
        ))
    }
}

/// The minimal environment `ssh` runs with. The caller clears everything first: an ambient
/// `SSH_*`, `HOME` or config path could otherwise change what the pinned call does. What is kept
/// is what the client cannot start without: the system roots Windows loads from, and the machine
/// root OpenSSH resolves its program data under, without which the client exits 255 without a
/// word.
pub(super) fn ssh_environment(process: &mut tokio::process::Command) {
    process.env_clear();
    #[cfg(windows)]
    for name in ["SystemRoot", "WINDIR", "ProgramData"] {
        if let Some(value) = std::env::var_os(name) {
            process.env(name, value);
        }
    }
    #[cfg(unix)]
    process.env("HOME", std::env::temp_dir());
    process.env("LANG", "C");
}
impl ExecuteCommandTool {
    /// Route a command through a named SSH target. A remote login reaches a machine this process
    /// has no boundary on, so the transport runs only at the level the target's entry states
    /// (`unrestricted` when it states none), and only when the session's network setting
    /// permits a remote connection. The target address is the scope.
    pub(super) fn start_ssh(
        &self,
        command: String,
        timeout: std::time::Duration,
        ssh: &serde_json::Value,
    ) -> Result<crate::Started> {
        if let Some(fields) = ssh.as_object() {
            for field in fields.keys() {
                if !matches!(field.as_str(), "target" | "working_directory") {
                    return Err(subshell_error(
                        "shell_execute",
                        format!(
                            "unknown `ssh` parameter {field:?}; the route takes `target` and \
                             `working_directory` only"
                        ),
                    ));
                }
            }
        }
        let target_name = require_str(ssh, "target", "shell_execute")?;
        let target = refuse_unknown_target(&target_name, &self.ssh_targets)?;
        if self.site.network != meka_base::config::Network::Host {
            return Err(subshell_error(
                "shell_execute",
                format!(
                    "SSH target {target_name:?} needs `[permissions].network = \"host\"`; `{}` \
                     cannot be enforced for a client that dials the target's address",
                    self.site.network
                ),
            ));
        }
        let lease = self.site.permission.lease();
        let minimum = target.minimum_permission();
        if !minimum.is_within(lease.level) {
            return Err(subshell_error(
                "shell_execute",
                format!(
                    "SSH target {target_name:?} requires `{}` permission; the session is at `{}`",
                    minimum.name(),
                    lease.level
                ),
            ));
        }
        let working_directory =
            crate::util::optional_str(ssh, "working_directory", "shell_execute")?;
        let full_command = match working_directory {
            Some(working_directory) => {
                if !working_directory.starts_with('/')
                    || working_directory.chars().any(char::is_control)
                {
                    return Err(subshell_error(
                        "shell_execute",
                        format!(
                            "an SSH working directory must be an absolute remote path: \
                             {working_directory:?}"
                        ),
                    ));
                }
                format!(
                    "cd -- {} || exit 1\n{command}",
                    shell_quote(working_directory)
                )
            }
            None => command,
        };
        let (args, known_hosts) = target
            .ssh_args(&full_command)
            .map_err(|error| subshell_error("shell_execute", error))?;
        let binary = ssh_binary()?;
        let label = target.name().to_string();
        Ok(crate::Started::running(None, move |context| async move {
            // The pinned key file lives until `ssh` has read it.
            let _known_hosts = known_hosts;
            // The level that admitted the call can fall before this run reaches the spawn,
            // and a downgrade followed by a raise must not revive the lease either. A stop
            // accepted before the run reaches this point is settled in the same step: with
            // the same locks a downgrade takes held, there is no window in which a stopped
            // call still starts a client. Checking outside the gate and spawning inside it
            // would leave exactly that window.
            enum Launch {
                NotStarted,
                Spawned(Box<std::io::Result<meka_base::process::Tree>>),
            }
            let launched = lease.with_current_authority(minimum, || {
                if context.cancellation.is_cancelled() {
                    return Launch::NotStarted;
                }
                let mut process = tokio::process::Command::new(&binary);
                process
                    .args(&args)
                    .stdin(std::process::Stdio::null())
                    // Both streams are pipes: what the remote command prints comes back
                    // through the same collector as a native command, so it is bounded,
                    // relayed to a live view, and never written to Meka's own stdout (which
                    // in ACP carries the protocol).
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                ssh_environment(&mut process);
                Launch::Spawned(Box::new(meka_base::process::spawn_tree(&mut process)))
            });
            let Some(launched) = launched else {
                if let Some(observation) = &context.teardown {
                    observation.note(true);
                    observation.note_route(meka_base::task::RouteEvidence::Remote);
                }
                return Err(subshell_error(
                    "shell_execute",
                    format!("permission was lowered; the SSH call to {label:?} was not started"),
                ));
            };
            let Launch::Spawned(spawned) = launched else {
                if let Some(observation) = &context.teardown {
                    observation.note(true);
                    observation.note_route(meka_base::task::RouteEvidence::Remote);
                }
                return Err(subshell_error(
                    "shell_execute",
                    format!("the SSH call to {label:?} was stopped before ssh was started"),
                ));
            };
            let child = (*spawned).map_err(|error| {
                subshell_error(
                    "shell_execute",
                    format!("failed to start {}: {error}", binary.display()),
                )
            })?;
            // The route observes both stop authorities itself, so a cancellation or a
            // revocation ends the client through the collector and the result still holds
            // what it printed. Neither says anything about the remote command.
            run_ssh_command_tree(child, timeout, &context, &lease)
                .await
                .map_err(|failure| match failure {
                    CommandTreeError::Interrupted => MekaError::Interrupted,
                    CommandTreeError::Wait(error) => {
                        subshell_error("shell_execute", format!("failed to wait for ssh: {error}"))
                    }
                })
        }))
    }
}
