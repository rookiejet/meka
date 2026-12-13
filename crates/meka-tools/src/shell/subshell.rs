//! `subshell_open`, `subshell_execute`, `subshell_export` and `subshell_close`: the managed
//! WSL family. One handle pins one admitted scope for as long as it is open.

#[cfg(windows)]
use std::sync::Arc;

#[cfg(windows)]
use async_trait::async_trait;

use super::*;
#[cfg(windows)]
use super::{
    transfer::*,
    wsl::{CommandTreeError, run_wsl_command_tree},
};
#[cfg(windows)]
use crate::util::require_str;

/// How long a close waits for the calls it cancelled to return. Comfortably more than a stopped
/// command's drain, and short enough that a wedged guest does not hold the tool call open: past it
/// the close says the teardown is unconfirmed rather than pretending it finished.
#[cfg(windows)]
pub(super) const CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

#[cfg(windows)]
pub(crate) struct SubshellOpenTool {
    pub(crate) directories: meka_base::paths::Directories,
    pub(crate) handles: Arc<meka_base::subshell::Handles>,
    pub(crate) target: Arc<meka_base::subshell::Target>,
    pub(crate) permission: meka_base::permission::SharedPermission,
    pub(crate) required: Permission,
    pub(crate) site: crate::session::ToolSite,
}

#[cfg(windows)]
pub(crate) struct SubshellExecuteTool {
    pub(crate) handles: Arc<meka_base::subshell::Handles>,
    pub(crate) target: Arc<meka_base::subshell::Target>,
    pub(crate) permission: meka_base::permission::SharedPermission,
    pub(crate) required: Permission,
    pub(crate) site: crate::session::ToolSite,
}

#[cfg(windows)]
pub(crate) struct SubshellExportTool {
    pub(crate) handles: Arc<meka_base::subshell::Handles>,
    pub(crate) target: Arc<meka_base::subshell::Target>,
    pub(crate) permission: meka_base::permission::SharedPermission,
    pub(crate) required: Permission,
    pub(crate) scope: meka_base::workspace::WriteScope,
    pub(crate) site: crate::session::ToolSite,
}

#[cfg(windows)]
pub(crate) struct SubshellCloseTool {
    pub(crate) handles: Arc<meka_base::subshell::Handles>,
    pub(crate) permission: meka_base::permission::SharedPermission,
    pub(crate) required: Permission,
}

#[cfg(windows)]
pub(super) const SUBSHELL_OPEN: &str = "subshell_open";
#[cfg(windows)]
pub(super) const SUBSHELL_EXECUTE: &str = "subshell_execute";
#[cfg(windows)]
pub(super) const SUBSHELL_EXPORT: &str = "subshell_export";
#[cfg(windows)]
pub(super) const SUBSHELL_CLOSE: &str = "subshell_close";
pub(super) fn subshell_error(tool_name: &str, message: impl std::fmt::Display) -> MekaError {
    MekaError::ToolExecution {
        tool_name: tool_name.to_string(),
        message: message.to_string(),
    }
}

/// The permission refusal every subshell call meets before its arguments are read: the call needs
/// `required`, and `subshell_export` states `Permission::Workspace` there because a read-level
/// session cannot export to disk however the operator configured the family.
#[cfg(windows)]
pub(super) fn admit_subshell(
    tool_name: &str,
    level: Permission,
    required: Permission,
) -> Result<()> {
    if required.is_within(level) {
        Ok(())
    } else {
        Err(subshell_error(
            tool_name,
            format!("managed WSL requires `{required}` permission; the session is at `{level}`"),
        ))
    }
}

/// The handle one call is addressed to, re-checked against the session that owns it.
#[cfg(windows)]
pub(super) fn addressed_handle(
    handles: &meka_base::subshell::Handles,
    session: Option<uuid::Uuid>,
    input: &serde_json::Value,
    tool_name: &str,
) -> Result<Arc<meka_base::subshell::Handle>> {
    let name = require_str(input, "handle", tool_name)?;
    handles
        .get(session, &name)
        .map_err(|error| subshell_error(tool_name, error))
}

#[cfg(windows)]
#[async_trait]
impl Tool for SubshellOpenTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: SUBSHELL_OPEN.to_string(),
            description: format!(
                "Open a session-owned subshell handle over the granted WSL directories. {} \
                 The handle pins this scope for later `subshell_execute`, `subshell_export` and \
                 `subshell_close` calls; every call starts a fresh shell, so nothing carries \
                 between them. The handle also pins what its commands may reach on the network, \
                 narrowed from this session's setting and never widened after the open. With \
                 `scratch` the handle runs in a private Linux-native workspace holding a snapshot \
                 of an admitted source instead of the live tree, at `workspace` permission only. \
                 At `read`, only private temporary storage is writable.",
                self.target.scope_description(),
            ),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "handle": {"type": "string", "description": "The name to open the handle under, unique within the session. Later subshell calls address the handle by this name."},
                    "working_directory": {"type": "string", "description": "An exact CLI grant's Linux or Windows path, mounted at /workspace. Required unless `scratch` is given."},
                    "scratch": {"type": "object", "description": "Open the handle over a private scratch workspace instead of a live directory: a snapshot of `source` (a Windows path beneath one of the session's workspace roots, or a granted WSL directory) is staged into a private /var/tmp/meka-scratch/<id> directory in the guest and deleted when the handle closes, so anything worth keeping must be exported first. Exporting back over the staged source refuses conflicts: a file changed, deleted or created there since the snapshot is never overwritten. Runs only at `workspace` permission or above.", "properties": {"source": {"type": "string", "description": "The directory to snapshot."}, "quota_mb": {"type": "integer", "description": "Snapshot quota in MiB, 1 to 8192. Default 1024."}}, "required": ["source"]},
                    "workspace": {"type": "array", "items": {"type": "string"}, "description": "Additional workspace grants, mounted at /workspaces/0, /workspaces/1, etc. Omit to mount none."},
                    "readable": {"type": "array", "items": {"type": "string"}, "description": "Additional grants to mount read-only at /references/0, /references/1, etc. Omit to mount none."},
                    "read_only": {"type": "boolean", "default": false, "description": "Make all mounts read-only even at workspace or unrestricted."}
                },
                "required": ["handle"]
            }),
            ..Default::default()
        }
    }

    fn required_permission(&self) -> Permission {
        Permission::Read
    }

    async fn refusal_at_level(
        &self,
        level: Permission,
        _: &serde_json::Value,
    ) -> Option<ToolOutput> {
        admit_subshell(SUBSHELL_OPEN, level, self.required)
            .err()
            .map(|error| ToolOutput::from_error(&error))
    }

    async fn execute(
        &self,
        input: serde_json::Value,
        context: crate::ToolContext,
    ) -> Result<ToolOutput> {
        use crate::util::{optional_bool, optional_object, optional_str, string_or_list};

        let lease = self.permission.lease();
        admit_subshell(SUBSHELL_OPEN, lease.level, self.required)?;
        let name = require_str(&input, "handle", SUBSHELL_OPEN)?;
        let working_directory = optional_str(&input, "working_directory", SUBSHELL_OPEN)?;
        let scratch_input = optional_object(&input, "scratch", SUBSHELL_OPEN)?;
        if working_directory.is_some() == scratch_input.is_some() {
            return Err(subshell_error(
                SUBSHELL_OPEN,
                "open exactly one of `working_directory` or `scratch`",
            ));
        }
        let workspace = string_or_list(&input, "workspace", SUBSHELL_OPEN)?.unwrap_or_default();
        let readable = string_or_list(&input, "readable", SUBSHELL_OPEN)?.unwrap_or_default();
        let read_only = optional_bool(&input, "read_only", SUBSHELL_OPEN)?.unwrap_or(false);
        if let Some(scratch) = scratch_input {
            if !workspace.is_empty() {
                return Err(subshell_error(
                    SUBSHELL_OPEN,
                    "scratch mode mounts only its own workspace; additional `workspace` grants \
                     cannot be combined with it",
                ));
            }
            let scratch = serde_json::Value::Object(scratch.clone());
            return self
                .open_scratch(context, &name, &scratch, &readable, read_only)
                .await;
        }
        let working_directory = working_directory.unwrap_or_default();
        // Re-checked here and again at every later use: authority is admitted when it is used,
        // never trusted from when the handle was opened.
        let writable = self
            .target
            .admit(working_directory, &workspace, &readable)
            .map_err(|error| subshell_error(SUBSHELL_OPEN, error))?;
        let access = if read_only || !writable {
            Permission::Read
        } else {
            lease.level.greatest_within_both(Permission::Workspace)
        };
        let handle = meka_base::subshell::Handle::new(
            Arc::clone(&self.target),
            context.session_id,
            working_directory.to_owned(),
            workspace,
            readable,
            read_only,
            meka_base::subshell::Target::guest_network(self.site.network),
        );
        let handle = self
            .handles
            .open(context.session_id, &name, handle)
            .map_err(|error| subshell_error(SUBSHELL_OPEN, error))?;
        Ok(ToolOutput::text(
            format!(
                "opened subshell handle {name:?}\n{}\naccess: {access}",
                handle.scope_description()
            ),
            false,
        ))
    }
}

#[cfg(windows)]
impl SubshellOpenTool {
    /// Open a handle over a scratch workspace: one typed transfer creates the private guest
    /// directory and installs the admitted snapshot in it. A guest source is walked by the runner
    /// itself; a Windows source is walked by the host under its native read fence and uploaded,
    /// and the runner refuses any file whose received bytes are not the digest announced for it.
    ///
    /// The order is the isolation argument. The runner creates the directory at the `0700` mode it
    /// enforces again on every launch, so no other guest user can read it; the snapshot lands
    /// second. A Windows source is read under the host's read fence before the request is sent,
    /// and a guest source was admitted by the target's grants. A failure at either step asks
    /// the runner to remove the workspace before the refusal comes back.
    async fn open_scratch(
        &self,
        context: crate::ToolContext,
        name: &str,
        scratch: &serde_json::Value,
        readable: &[String],
        read_only: bool,
    ) -> Result<ToolOutput> {
        use crate::util::optional_u64;

        let lease = self.permission.lease();
        if read_only {
            return Err(subshell_error(
                SUBSHELL_OPEN,
                "scratch mode is a writable workspace; `read_only` cannot apply to it",
            ));
        }
        if !Permission::Workspace.is_within(lease.level) {
            return Err(subshell_error(
                SUBSHELL_OPEN,
                format!(
                    "scratch mode needs `workspace` permission; the session is at {}",
                    lease.level
                ),
            ));
        }
        let source = require_str(scratch, "source", SUBSHELL_OPEN)?;
        let quota_bytes = match optional_u64(scratch, "quota_mb", SUBSHELL_OPEN)? {
            Some(mebibytes) => mebibytes.saturating_mul(meka_base::text::MIB as u64),
            None => meka_base::subshell::DEFAULT_SCRATCH_BYTES,
        };
        if !(1..=meka_base::subshell::MAX_SCRATCH_BYTES).contains(&quota_bytes) {
            return Err(subshell_error(
                SUBSHELL_OPEN,
                format!(
                    "the scratch quota must be between 1 and {} MiB",
                    meka_base::subshell::MAX_SCRATCH_BYTES / meka_base::text::MIB as u64
                ),
            ));
        }
        let unique = uuid::Uuid::new_v4().simple().to_string();
        let id = &unique[..meka_base::subshell::SCRATCH_ID_BYTES * 2];
        let guest_path = format!("{}/{id}", meka_base::subshell::SCRATCH_ROOT);
        let timeout_ms =
            u64::try_from(meka_base::subshell::TRANSFER_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        // The source is named by the spelling its kind uses: a guest path the runner opens and
        // walks itself, or a Windows path the host snapshots under its native read fence and
        // uploads, since a Windows-backed tree walked through DrvFS cannot bind every object the
        // walk would copy.
        enum StagePlan {
            /// The runner copies this guest source into the workspace itself.
            Guest(meka_base::subshell::MountRoot),
            /// The host sends the snapshot it read; the manifest and bytes follow the request.
            Upload(StageSnapshot),
        }
        let (plan, source_root, guest_source) = if source.starts_with('/') {
            if !meka_base::subshell::is_normalized_guest_path(&source)
                || source.contains('\\')
                || !self.target.admits_source(&source)
            {
                return Err(subshell_error(
                    SUBSHELL_OPEN,
                    format!(
                        "the source must be a normalized directory beneath a granted WSL \
                         directory, and may not spell a Windows separator: {source:?}"
                    ),
                ));
            }
            (
                StagePlan::Guest(meka_base::subshell::MountRoot::Guest(
                    std::path::PathBuf::from(&source),
                )),
                std::path::PathBuf::from(&source),
                true,
            )
        } else {
            let spelled = meka_base::workspace::resolve_against_cwd(&self.site.cwd, &source);
            let resolved = meka_base::workspace::strip_verbatim(
                meka_base::workspace::resolve_existing_prefix(&spelled),
            );
            let roots = meka_base::workspace::writable_roots(
                &self.site.cwd,
                &self.site.roots,
                &self.directories,
            );
            if !roots.iter().any(|root| resolved.starts_with(root)) {
                return Err(subshell_error(
                    SUBSHELL_OPEN,
                    format!(
                        "the source {source:?} must be a directory beneath one of the session's \
                         workspace roots"
                    ),
                ));
            }
            if !resolved.is_dir() {
                return Err(subshell_error(
                    SUBSHELL_OPEN,
                    format!("the source {source:?} is not a directory"),
                ));
            }
            verify_native_ancestors(&resolved).map_err(|refusal| {
                subshell_error(
                    SUBSHELL_OPEN,
                    format!("the source is not a real directory: {refusal}"),
                )
            })?;
            let fence = self.site.read_scope().fence(&self.site.cwd);
            if let Some(refusal) = fence.refusal(&resolved) {
                return Err(subshell_error(
                    SUBSHELL_OPEN,
                    format!("the source was not staged: {refusal}"),
                ));
            }
            let resolved_text = resolved.to_string_lossy().into_owned();
            if meka_base::subshell::windows_components(&resolved_text).is_none()
                || !self.target.admits_source(&resolved_text)
            {
                return Err(subshell_error(
                    SUBSHELL_OPEN,
                    format!(
                        "the source must be a normalized drive-absolute directory beneath a \
                         granted WSL directory; a guest directory is named by its Linux path: \
                         {source:?}"
                    ),
                ));
            }
            let snapshot = snapshot_stage_tree(&resolved, quota_bytes, &self.directories).map_err(
                |refusal| {
                    subshell_error(
                        SUBSHELL_OPEN,
                        format!("the source was not staged: {refusal}"),
                    )
                },
            )?;
            (StagePlan::Upload(snapshot), resolved, false)
        };
        // One typed transfer creates the workspace and installs the snapshot in it: the runner
        // copies a guest source itself, and writes the host's fence-read bytes digest-checked for
        // a Windows one. The identities behind its mounts are held until the transfer is done.
        let selection = meka_base::subshell::Selection {
            working_directory: guest_path.clone(),
            workspace: Vec::new(),
            readable: readable.to_vec(),
            read_only: false,
            timeout_ms,
            command: String::new(),
            // A transfer runs no command and opens no network.
            network: meka_base::config::Network::None,
            scratch: Some(meka_base::subshell::ScratchSelection {
                path: guest_path.clone(),
                quota_bytes,
                create: true,
            }),
            transfer: Some(match &plan {
                StagePlan::Guest(source) => meka_base::subshell::Transfer::Stage {
                    source: source.clone(),
                },
                StagePlan::Upload(_) => meka_base::subshell::Transfer::Upload,
            }),
        };
        let mut manifest = meka_base::subshell::ManifestOnly::default();
        let staged = async {
            let (request, _request_identities) = self
                .target
                .request(selection, lease.level)
                .map_err(|error| format!("{error:#}"))?;
            let mut frame = request.encode().map_err(|error| format!("{error:#}"))?;
            if let StagePlan::Upload(snapshot) = &plan {
                let upload =
                    upload_stream(&request.op, snapshot).map_err(|error| format!("{error:#}"))?;
                frame.extend_from_slice(&upload);
            }
            drive_transfer(
                &self.target,
                &request.op,
                &frame,
                &lease,
                &context,
                true,
                &mut manifest,
            )
            .await
        }
        .await;
        // A manifest entry is the only evidence that the runner created and wrote this workspace.
        // A request that never got that far is left to the guest reaper: removing an id this open
        // cannot prove it owns is worse than a workspace that expires on its own.
        let staged_workspace = !manifest.entries.is_empty();
        let scratch_path = guest_path.clone();
        let discard = async {
            if staged_workspace {
                self.discard_scratch(&scratch_path, quota_bytes, readable, lease.level)
                    .await;
            }
        };
        let run = match staged {
            Ok(run) => run,
            Err(detail) => {
                discard.await;
                return Err(subshell_error(
                    SUBSHELL_OPEN,
                    format!(
                        "the source was not staged: {detail}{}",
                        if staged_workspace {
                            "; the partial workspace was removed"
                        } else {
                            "; any workspace the runner created is left to its reaper"
                        }
                    ),
                ));
            }
        };
        match run {
            TransferRun::Done => {}
            TransferRun::Lowered => {
                discard.await;
                return Err(subshell_error(
                    SUBSHELL_OPEN,
                    "permission was lowered; the scratch workspace was not staged",
                ));
            }
            TransferRun::Cancelled | TransferRun::Stopped => {
                discard.await;
                return Err(MekaError::Interrupted);
            }
        }
        let baseline = match stage_baseline(&manifest) {
            Ok(baseline) => baseline,
            Err(detail) => {
                discard.await;
                return Err(subshell_error(
                    SUBSHELL_OPEN,
                    format!("the source was not staged: {detail}"),
                ));
            }
        };
        let staged_files = baseline.len();
        let staged_bytes: u64 = baseline.values().map(|entry| entry.len).sum();
        let scratch_path = guest_path.clone();
        let handle = meka_base::subshell::Handle::new(
            Arc::clone(&self.target),
            context.session_id,
            guest_path.clone(),
            Vec::new(),
            readable.to_vec(),
            false,
            meka_base::subshell::Target::guest_network(self.site.network),
        )
        .with_scratch(meka_base::subshell::ScratchState {
            path: guest_path,
            source: source.to_owned(),
            source_root,
            quota_bytes,
            guest_source,
            baseline,
        });
        let handle = match self.handles.open(context.session_id, name, handle) {
            Ok(handle) => handle,
            Err(error) => {
                // The workspace was staged before the handle could claim it; a name already open
                // must not leave that copy behind for the guest reaper to find a day later.
                self.discard_scratch(&scratch_path, quota_bytes, readable, lease.level)
                    .await;
                return Err(subshell_error(SUBSHELL_OPEN, error));
            }
        };
        Ok(ToolOutput::text(
            format!(
                "opened subshell handle {name:?}\n{}\naccess: workspace\nstaged {staged_files} \
                 file(s), {staged_bytes} bytes from {source:?}",
                handle.scope_description()
            ),
            false,
        ))
    }

    /// Ask the runner to remove a scratch workspace this open created but will not keep. The
    /// caller reports its own refusal; a removal that fails is left to the runner's lease sweep,
    /// which reaps workspaces no live handle holds.
    async fn discard_scratch(
        &self,
        guest_path: &str,
        quota_bytes: u64,
        readable: &[String],
        level: Permission,
    ) {
        let timeout_ms =
            u64::try_from(meka_base::subshell::TRANSFER_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        let selection = meka_base::subshell::Selection {
            working_directory: guest_path.to_owned(),
            workspace: Vec::new(),
            readable: readable.to_vec(),
            read_only: false,
            timeout_ms,
            command: String::new(),
            // A removal runs no command and opens no network.
            network: meka_base::config::Network::None,
            scratch: Some(meka_base::subshell::ScratchSelection {
                path: guest_path.to_owned(),
                quota_bytes,
                create: false,
            }),
            transfer: Some(meka_base::subshell::Transfer::RemoveScratch),
        };
        let removal = async {
            let (request, _request_identities) = self
                .target
                .request(selection, level)
                .map_err(|error| format!("{error:#}"))?;
            let frame = request.encode().map_err(|error| format!("{error:#}"))?;
            let timeout = meka_base::subshell::TRANSFER_TIMEOUT;
            let tree = tokio::time::timeout(
                timeout,
                meka_base::sandbox::wsl_host::launch(&self.target, &frame),
            )
            .await
            .map_err(|_| "timed out starting the removal".to_string())?
            .map_err(|error| format!("{error:#}"))?;
            let mut visitor = meka_base::subshell::ManifestOnly::default();
            meka_base::sandbox::wsl_host::collect_transfer(
                tree,
                &request.op,
                timeout,
                None,
                true,
                &mut visitor,
            )
            .await
            .map_err(|error| format!("{error:#}"))?;
            Ok::<(), String>(())
        }
        .await;
        if let Err(error) = removal {
            tracing::debug!(
                "the refused open left scratch workspace {guest_path} for the reaper: {error}"
            );
        }
    }
}

/// Read a stage response's manifest into the snapshot baseline: every file the runner copied,
/// keyed by its `/`-separated path below the source root. Directory entries describe the tree the
/// runner created and carry no file baseline; a stage names no root and numbers its only source
/// zero.
#[cfg(windows)]
#[async_trait]
impl Tool for SubshellExecuteTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: SUBSHELL_EXECUTE.to_string(),
            description: format!(
                "Run one POSIX shell command in a confined WSL workspace under a handle opened by \
                 `subshell_open`. {} Every call starts a fresh shell with the handle's mounts, so \
                 `cd`, environment changes and background processes do not carry between calls. \
                 No Windows drives. Output is capped at {}.",
                self.target.scope_description(),
                meka_base::text::format_size(MAX_OUTPUT_BYTES),
            ),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "handle": {"type": "string", "description": "The handle name opened by `subshell_open`."},
                    "command": {"type": "string", "description": "POSIX shell command to run."},
                    "timeout_ms": {"type": "integer", "default": DEFAULT_TIMEOUT.as_millis(), "maximum": meka_base::subshell::MAX_TIMEOUT.as_millis(), "description": "Command timeout in milliseconds."},
                    "scratchpad": {"type": "string", "description": "Save command output under this scratchpad entry name."}
                },
                "required": ["handle", "command"]
            }),
            ..Default::default()
        }
    }

    fn required_permission(&self) -> Permission {
        Permission::Read
    }

    async fn refusal_at_level(
        &self,
        level: Permission,
        _: &serde_json::Value,
    ) -> Option<ToolOutput> {
        admit_subshell(SUBSHELL_EXECUTE, level, self.required)
            .err()
            .map(|error| ToolOutput::from_error(&error))
    }

    fn reports_failure_as_output(&self) -> bool {
        true
    }

    fn as_detachable(&self) -> Option<&dyn crate::Detachable> {
        Some(self)
    }

    async fn execute(
        &self,
        input: serde_json::Value,
        context: crate::ToolContext,
    ) -> Result<ToolOutput> {
        crate::start_and_run(self, input, context).await
    }
}

#[cfg(windows)]
#[async_trait]
impl crate::Detachable for SubshellExecuteTool {
    async fn start(
        &self,
        input: serde_json::Value,
        context: &crate::ToolContext,
    ) -> Result<crate::Started> {
        use crate::util::optional_u64;

        let lease = self.permission.lease();
        admit_subshell(SUBSHELL_EXECUTE, lease.level, self.required)?;
        let handle = addressed_handle(&self.handles, context.session_id, &input, SUBSHELL_EXECUTE)?;
        let effective = lease.level;
        if handle.scratch().is_some() && !Permission::Workspace.is_within(effective) {
            return Err(subshell_error(
                SUBSHELL_EXECUTE,
                format!(
                    "a scratch handle needs `workspace` permission; this call runs at {effective}"
                ),
            ));
        }
        let timeout_ms = optional_u64(&input, "timeout_ms", SUBSHELL_EXECUTE)?
            .unwrap_or(DEFAULT_TIMEOUT.as_millis() as u64);
        let (request, identities) = handle
            .request(
                require_str(&input, "command", SUBSHELL_EXECUTE)?,
                timeout_ms,
                lease.level,
                meka_base::subshell::Target::guest_network(self.site.network),
            )
            .map_err(|error| subshell_error(SUBSHELL_EXECUTE, error))?;
        let timeout = request.timeout();
        let frame = request
            .encode()
            .map_err(|error| subshell_error(SUBSHELL_EXECUTE, error))?;
        let target = Arc::clone(&self.target);
        // The claim this call holds on the handle, returned when the call ends however it ends, so
        // a close can report what it stopped. A handle already closed refuses here rather than
        // starting a command in a scope the close has released.
        let outstanding = handle
            .begin()
            .map_err(|error| subshell_error(SUBSHELL_EXECUTE, error))?;
        let closed = handle.cancelled();
        Ok(crate::Started::running(None, move |context| async move {
            // The identities are held until the call is done.
            let _identities = identities;
            let _outstanding = outstanding;
            let started = tokio::time::Instant::now();
            // Bound delivery as well as execution. The launcher may not consume its input if
            // the distro cannot start. A stop during setup is unconfirmed: the request may
            // already have reached the guest, and the local launcher's end says nothing about
            // the namespace it asked for.
            let launch = tokio::time::timeout(
                timeout,
                meka_base::sandbox::wsl_host::launch(&target, &frame),
            );
            tokio::pin!(launch);
            let child = tokio::select! {
                biased;
                () = lease.revoked() => {
                    if let Some(observation) = &context.teardown {
                        observation.note(false);
                        observation.note_route(meka_base::task::RouteEvidence::Guest);
                    }
                    return Err(subshell_error(SUBSHELL_EXECUTE, "permission was lowered during setup; whether the managed WSL command started is unconfirmed"));
                }
                () = closed.cancelled() => {
                    if let Some(observation) = &context.teardown {
                        observation.note(false);
                        observation.note_route(meka_base::task::RouteEvidence::Guest);
                    }
                    return Err(subshell_error(SUBSHELL_EXECUTE, "the subshell handle was closed during setup; whether the command started is unconfirmed"));
                }
                () = context.cancellation.cancelled() => {
                    if let Some(observation) = &context.teardown {
                        observation.note(false);
                        observation.note_route(meka_base::task::RouteEvidence::Guest);
                    }
                    return Err(MekaError::Interrupted);
                }
                launched = &mut launch => launched
                    .map_err(|_| subshell_error(SUBSHELL_EXECUTE, "timed out delivering the managed WSL request"))?
                    .map_err(|error| subshell_error(SUBSHELL_EXECUTE, format!("{error:#}")))?,
            };
            run_wsl_command_tree(
                child,
                &request.op,
                lease.level,
                timeout.saturating_sub(started.elapsed()),
                &context,
                &lease,
                Some(&closed),
            )
            .await
            .map_err(|failure| match failure {
                CommandTreeError::Interrupted => MekaError::Interrupted,
                CommandTreeError::Wait(error) => subshell_error(
                    SUBSHELL_EXECUTE,
                    format!("failed to wait for the WSL launcher: {error}"),
                ),
            })
        }))
    }
}

#[cfg(windows)]
#[async_trait]
impl Tool for SubshellExportTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: SUBSHELL_EXPORT.to_string(),
            description: format!(
                "Copy files or directories out of a subshell handle's admitted scope into an \
                 authorized Windows destination. {} The destination is rechecked against the \
                 session's current write scope at every call, and a `read` session cannot export. \
                 Sources must be real paths within the handle's scope, never symlinks. A destination \
                 name that already exists is refused: export to a fresh name.",
                self.target.scope_description(),
            ),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "handle": {"type": "string", "description": "The handle name opened by `subshell_open`."},
                    "paths": {"type": "array", "items": {"type": "string"}, "description": "Guest Linux paths within the handle's admitted scope to copy."},
                    "destination": {"type": "string", "description": "An existing directory within the session's write scope to copy into."}
                },
                "required": ["handle", "paths", "destination"]
            }),
            ..Default::default()
        }
    }

    fn required_permission(&self) -> Permission {
        Permission::Read
    }

    async fn refusal_at_level(
        &self,
        level: Permission,
        _: &serde_json::Value,
    ) -> Option<ToolOutput> {
        // A read-level session cannot export to disk: the floor is the operation's own, whatever
        // the operator configured for the family.
        admit_subshell(
            SUBSHELL_EXPORT,
            level,
            self.required.max(Permission::Workspace),
        )
        .err()
        .map(|error| ToolOutput::from_error(&error))
    }

    async fn execute(
        &self,
        input: serde_json::Value,
        context: crate::ToolContext,
    ) -> Result<ToolOutput> {
        use crate::util::string_or_list;

        let lease = self.permission.lease();
        admit_subshell(
            SUBSHELL_EXPORT,
            lease.level,
            self.required.max(Permission::Workspace),
        )?;
        let handle = addressed_handle(&self.handles, context.session_id, &input, SUBSHELL_EXPORT)?;
        // Hold the handle open for the whole export and watch its close token: a close removes the
        // handle, but a copy already under way would otherwise keep reading the scope the close
        // released.
        let _outstanding = handle
            .begin()
            .map_err(|error| subshell_error(SUBSHELL_EXPORT, error))?;
        let closed = handle.cancelled();
        if !Permission::Workspace.is_within(lease.level) {
            let level = lease.level;
            return Err(subshell_error(
                SUBSHELL_EXPORT,
                format!(
                    "an export publishes files to disk and needs `workspace`; this call runs at \
                     {level}"
                ),
            ));
        }
        let paths = string_or_list(&input, "paths", SUBSHELL_EXPORT)?.unwrap_or_default();
        let destination = require_str(&input, "destination", SUBSHELL_EXPORT)?;
        let mut copies = plan_export(
            &handle,
            &self.site.cwd,
            &self.scope,
            lease.level,
            &paths,
            &destination,
        )?;
        // Every target is re-admitted against the level in force *now*, not the one the call was
        // admitted at, and its destination chain is created one verified component at a time. A
        // downgrade or a revocation stops the export between files.
        let admit = |target: &std::path::Path| -> Result<()> {
            let live = self.permission.get();
            let resolved = meka_base::workspace::resolve_existing_prefix(target);
            self.scope
                .admit_shown_at(live, &self.site.cwd, target, &resolved)
                .map_err(|refusal| {
                    subshell_error(
                        SUBSHELL_EXPORT,
                        format!("the export stopped at {}: {refusal}", target.display()),
                    )
                })
        };
        let mut copied = Vec::new();
        let mut copied_bytes = 0u64;
        if let Some(destination) = copies.runner_destination.clone() {
            // Every source maps to a guest path under the request mounts and the destination
            // resolves beneath the handle's own working-directory grant: the runner copies the
            // files itself, one request per file, and the host publishes nothing on this machine.
            // The request a host-side export would stream plans the manifest first, so every name
            // is claimed, refused, and admitted before the first copy runs.
            let sources = copies.guest_sources.clone();
            let transfer = meka_base::subshell::Transfer::Export {
                sources: sources.clone(),
            };
            let timeout_ms = u64::try_from(meka_base::subshell::TRANSFER_TIMEOUT.as_millis())
                .unwrap_or(u64::MAX);
            let (request, _identities) = handle
                .transfer_request(timeout_ms, transfer, lease.level)
                .map_err(|error| subshell_error(SUBSHELL_EXPORT, format!("{error:#}")))?;
            let frame = request
                .encode()
                .map_err(|error| subshell_error(SUBSHELL_EXPORT, format!("{error:#}")))?;
            let planned = {
                let mut planner = RunnerCopyPlanner {
                    site: &self.site,
                    scope: &self.scope,
                    permission: &self.permission,
                    handle: &handle,
                    plan: &mut copies,
                    sources: &sources,
                    scratch: handle.scratch(),
                    destination,
                    copies: Vec::new(),
                };
                let run = drive_transfer(
                    &self.target,
                    &request.op,
                    &frame,
                    &lease,
                    &context,
                    true,
                    &mut planner,
                )
                .await
                .map_err(|detail| subshell_error(SUBSHELL_EXPORT, detail))?;
                match run {
                    TransferRun::Done => {}
                    TransferRun::Lowered => {
                        return Err(subshell_error(
                            SUBSHELL_EXPORT,
                            "permission was lowered during the export; the export ended",
                        ));
                    }
                    TransferRun::Cancelled | TransferRun::Stopped => {
                        return Err(MekaError::Interrupted);
                    }
                }
                std::mem::take(&mut planner.copies)
            };
            for copy in &planned {
                if let Err(stop) = commit_gate(&closed, &context.cancellation, &lease) {
                    return match stop {
                        CommitStop::Canceled => Err(MekaError::Interrupted),
                        other => Err(subshell_error(SUBSHELL_EXPORT, other.report(copied.len()))),
                    };
                }
                admit(&copy.target)?;
                if let Some(parent) = copy.target.parent() {
                    create_verified_directories(&copies.root, parent)
                        .map_err(|refusal| subshell_error(SUBSHELL_EXPORT, refusal))?;
                }
                let transfer = meka_base::subshell::Transfer::Copy {
                    source: copy.source.clone(),
                    destination: copy.destination.clone(),
                };
                let (request, _identities) = handle
                    .transfer_request(timeout_ms, transfer, lease.level)
                    .map_err(|error| subshell_error(SUBSHELL_EXPORT, format!("{error:#}")))?;
                let frame = request
                    .encode()
                    .map_err(|error| subshell_error(SUBSHELL_EXPORT, format!("{error:#}")))?;
                let mut report = meka_base::subshell::ManifestOnly::default();
                let run = drive_transfer(
                    &self.target,
                    &request.op,
                    &frame,
                    &lease,
                    &context,
                    false,
                    &mut report,
                )
                .await
                .map_err(|refusal| {
                    subshell_error(
                        SUBSHELL_EXPORT,
                        format!(
                            "{refusal}; {} file(s) were published before it and remain",
                            copied.len()
                        ),
                    )
                })?;
                match run {
                    TransferRun::Done => {}
                    TransferRun::Lowered => {
                        return Err(subshell_error(
                            SUBSHELL_EXPORT,
                            "permission was lowered during the export; the export ended",
                        ));
                    }
                    TransferRun::Cancelled | TransferRun::Stopped => {
                        return Err(MekaError::Interrupted);
                    }
                }
                // The answer is the file's own account of what it wrote: the runner published the
                // bytes under its own identity, admission, and change checks, and the summary
                // counts the digest and size the answer reports. A source that changed since the
                // planning manifest refused the plan; one that changes again is refused here.
                let [entry] = report.entries.as_slice() else {
                    return Err(subshell_error(
                        SUBSHELL_EXPORT,
                        format!(
                            "the runner reported {} file(s) for one copy; the export is incomplete",
                            report.entries.len()
                        ),
                    ));
                };
                if entry.len != copy.len || entry.digest != copy.digest {
                    return Err(subshell_error(
                        SUBSHELL_EXPORT,
                        format!(
                            "{} changed between the export's manifest and its bytes",
                            copy.target.display()
                        ),
                    ));
                }
                copied_bytes = copied_bytes.saturating_add(entry.len);
                copied.push(copy.target.display().to_string());
            }
        } else if !copies.guest_sources.is_empty() {
            // Guest sources are read by the runner, not by a host walk: the request carries the
            // exact paths the handle admitted, and the response's manifest is planned and refused
            // before the first byte arrives.
            let sources = copies.guest_sources.clone();
            let transfer = meka_base::subshell::Transfer::Export {
                sources: sources.clone(),
            };
            let timeout_ms = u64::try_from(meka_base::subshell::TRANSFER_TIMEOUT.as_millis())
                .unwrap_or(u64::MAX);
            let (request, _identities) = handle
                .transfer_request(timeout_ms, transfer, lease.level)
                .map_err(|error| subshell_error(SUBSHELL_EXPORT, format!("{error:#}")))?;
            let frame = request
                .encode()
                .map_err(|error| subshell_error(SUBSHELL_EXPORT, format!("{error:#}")))?;
            let (streamed, planned) = {
                let mut visitor = GuestExportVisitor::new(
                    &self.site,
                    &self.scope,
                    &self.permission,
                    &context.cancellation,
                    &closed,
                    &lease,
                    &handle,
                    &mut copies,
                    &sources,
                );
                visitor.scratch = handle.scratch();
                let run = drive_transfer(
                    &self.target,
                    &request.op,
                    &frame,
                    &lease,
                    &context,
                    true,
                    &mut visitor,
                )
                .await
                .map_err(|detail| subshell_error(SUBSHELL_EXPORT, detail))?;
                match run {
                    TransferRun::Done => {}
                    TransferRun::Lowered => {
                        return Err(subshell_error(
                            SUBSHELL_EXPORT,
                            "permission was lowered during the export; the export ended",
                        ));
                    }
                    TransferRun::Cancelled | TransferRun::Stopped => {
                        return Err(MekaError::Interrupted);
                    }
                }
                (visitor.streamed(), visitor.planned())
            };
            if streamed != planned {
                return Err(subshell_error(
                    SUBSHELL_EXPORT,
                    format!(
                        "the runner's transfer ended after {streamed} of {planned} file(s); the \
                         export is incomplete"
                    ),
                ));
            }
            for (source, target) in &copies.files {
                if let PlannedSource::Guest { len, .. } = source {
                    copied_bytes = copied_bytes.saturating_add(*len);
                    copied.push(target.display().to_string());
                }
            }
        }
        for (source, target) in &copies.files {
            let PlannedSource::Native(source) = source else {
                continue;
            };
            if let Err(stop) = commit_gate(&closed, &context.cancellation, &lease) {
                return match stop {
                    CommitStop::Canceled => Err(MekaError::Interrupted),
                    other => Err(subshell_error(SUBSHELL_EXPORT, other.report(copied.len()))),
                };
            }
            admit(target)?;
            if let Some(parent) = target.parent() {
                create_verified_directories(&copies.root, parent)
                    .map_err(|refusal| subshell_error(SUBSHELL_EXPORT, refusal))?;
            }
            let staged = stage_export_file(source, target)
                .map_err(|refusal| subshell_error(SUBSHELL_EXPORT, refusal))?;
            // The gate again after the copy and before the rename: a stop or downgrade that won
            // while the bytes moved must not be overtaken by the publication.
            if let Err(stop) = commit_gate(&closed, &context.cancellation, &lease) {
                return match stop {
                    CommitStop::Canceled => Err(MekaError::Interrupted),
                    other => Err(subshell_error(SUBSHELL_EXPORT, other.report(copied.len()))),
                };
            }
            admit(target)?;
            let pinned = target
                .parent()
                .map(|parent| PinnedDirectory::pin(parent, None))
                .transpose()
                .map_err(|refusal| subshell_error(SUBSHELL_EXPORT, refusal))?
                .ok_or_else(|| {
                    subshell_error(
                        SUBSHELL_EXPORT,
                        format!("{} has no parent directory", target.display()),
                    )
                })?;
            copied_bytes = copied_bytes.saturating_add(
                publish_export_temp(staged, target, pinned).map_err(|refusal| {
                    subshell_error(
                        SUBSHELL_EXPORT,
                        format!(
                            "{refusal}; {} file(s) were published before it and remain",
                            copied.len()
                        ),
                    )
                })?,
            );
            copied.push(target.display().to_string());
        }
        for directory in &copies.directories {
            if closed.is_cancelled() {
                return Err(subshell_error(
                    SUBSHELL_EXPORT,
                    "the handle was closed during the export; the export ended",
                ));
            }
            if context.cancellation.is_cancelled() {
                return Err(MekaError::Interrupted);
            }
            if lease.is_revoked() {
                return Err(subshell_error(
                    SUBSHELL_EXPORT,
                    "permission was lowered during the export; the export ended",
                ));
            }
            admit(directory)?;
            create_verified_directories(&copies.root, directory)
                .map_err(|refusal| subshell_error(SUBSHELL_EXPORT, refusal))?;
        }
        Ok(ToolOutput::text(
            format!(
                "exported {copied_bytes} byte(s) in {} file(s) to {}:\n{}",
                copied.len(),
                destination,
                copied
                    .iter()
                    .map(|path| format!("  {path}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
            false,
        ))
    }
}

#[cfg(windows)]
#[async_trait]
impl Tool for SubshellCloseTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: SUBSHELL_CLOSE.to_string(),
            description: "Close a subshell handle: stop the work running under it and release its \
                 scope. Anything worth keeping must be exported first."
                .to_string(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "handle": {"type": "string", "description": "The handle name opened by `subshell_open`."}
                },
                "required": ["handle"]
            }),
            ..Default::default()
        }
    }

    fn required_permission(&self) -> Permission {
        Permission::Read
    }

    async fn refusal_at_level(
        &self,
        level: Permission,
        _: &serde_json::Value,
    ) -> Option<ToolOutput> {
        admit_subshell(SUBSHELL_CLOSE, level, self.required)
            .err()
            .map(|error| ToolOutput::from_error(&error))
    }

    async fn execute(
        &self,
        input: serde_json::Value,
        context: crate::ToolContext,
    ) -> Result<ToolOutput> {
        let lease = self.permission.lease();
        admit_subshell(SUBSHELL_CLOSE, lease.level, self.required)?;
        let name = require_str(&input, "handle", SUBSHELL_CLOSE)?;
        let handle = self
            .handles
            .close(context.session_id, &name)
            .map_err(|error| subshell_error(SUBSHELL_CLOSE, error))?;
        // Cancellation is a request, not a result. A call whose last check already passed keeps
        // its process tree alive until it returns, so the close waits for the calls it stopped
        // before it claims they stopped: saying "stopped" over work that is still unwinding is
        // the one report a caller cannot act on.
        let stopping = handle.outstanding();
        let idle = stopping == 0
            || tokio::time::timeout(CLOSE_WAIT, handle.wait_idle())
                .await
                .is_ok();
        let mut text = if idle {
            format!(
                "closed subshell handle {name:?}; stopped {stopping} running command(s). Released: {}",
                handle.scope_description()
            )
        } else {
            format!(
                "closed subshell handle {name:?}; stop requested for {stopping} running command(s), \
                 which had not returned within {}s. The guest teardown is unconfirmed and the \
                 scratch workspace is left for the reaper. Released: {}",
                CLOSE_WAIT.as_secs(),
                handle.scope_description()
            )
        };
        if idle && let Some(scratch) = handle.scratch() {
            // The runner removes the workspace it created, by the id the handle was opened with,
            // and never by a host path. A removal the runner does not confirm is reported as
            // unconfirmed: the lease sweep reaps whatever remains.
            let removal = async {
                let timeout_ms = u64::try_from(meka_base::subshell::TRANSFER_TIMEOUT.as_millis())
                    .unwrap_or(u64::MAX);
                let (request, _identities) = handle
                    .transfer_request(
                        timeout_ms,
                        meka_base::subshell::Transfer::RemoveScratch,
                        lease.level,
                    )
                    .map_err(|error| format!("{error:#}"))?;
                let frame = request.encode().map_err(|error| format!("{error:#}"))?;
                let mut visitor = meka_base::subshell::ManifestOnly::default();
                drive_transfer(
                    handle.target(),
                    &request.op,
                    &frame,
                    &lease,
                    &context,
                    true,
                    &mut visitor,
                )
                .await
            }
            .await;
            match removal {
                Ok(TransferRun::Done) => {}
                Ok(_) => text.push_str(&format!(
                    "\nthe scratch workspace {} was not confirmed removed; it will be reaped",
                    scratch.path
                )),
                Err(error) => text.push_str(&format!(
                    "\nthe scratch workspace {} was not confirmed removed: {error}; it will be \
                     reaped",
                    scratch.path
                )),
            }
        }
        Ok(ToolOutput::text(text, false))
    }
}

/// Everything one export will copy, decided before the first byte moves: the file pairs, the
/// directories to create, and the destination spelling the model named.
///
/// Check-then-copy rather than copy-as-you-go because every refusal has to land before anything
/// is written: a source outside the handle's scope, a symlink anywhere in a source, a destination
/// outside the write scope, or a name already taken at the destination must each leave the
/// destination untouched. The destination is judged against the parent's *current* write scope at
/// every call, so a lowered permission cannot be routed around by a handle opened earlier.
#[cfg(windows)]
pub(super) struct ExportPlan {
    /// The admitted destination root every target lives beneath.
    pub(super) root: std::path::PathBuf,
    pub(super) files: Vec<(PlannedSource, std::path::PathBuf)>,
    pub(super) directories: Vec<std::path::PathBuf>,
    /// Every destination already planned, lowercased for Windows' case-insensitive names.
    pub(super) seen: std::collections::HashSet<String>,
    /// The typed guest sources the runner reads, in the order its manifest's root indices name.
    pub(super) guest_sources: Vec<meka_base::subshell::ExportSource>,
    /// Where a runner-side copy publishes, when the export routes its files through the runner:
    /// the typed destination beneath the handle's own working-directory grant. A destination
    /// anywhere else keeps the export on the host path.
    pub(super) runner_destination: Option<meka_base::subshell::ExportSource>,
}

/// Where one planned file's bytes will come from: the host reads a native source itself, while a
/// guest source is streamed by the runner after its manifest is planned and refused or accepted.
#[cfg(windows)]
#[derive(Clone, Debug)]
pub(super) enum PlannedSource {
    Native(std::path::PathBuf),
    Guest { root: usize, path: String, len: u64 },
}

#[cfg(windows)]
/// The remedy an identity refusal adds beside the volume's own answer, so one refusal carries
/// both rules an export meets: where a publication may land at the level the call runs at. Inside
/// the workspace the bound has nothing better to offer, so the way out is the level; outside it,
/// the way out is the path.
pub(super) fn export_identity_remedy(level: Permission, inside_workspace: bool) -> &'static str {
    if Permission::Unrestricted.is_within(level) {
        "name a local fixed NTFS or ReFS path instead"
    } else if inside_workspace {
        "this workspace cannot take a publication either, so the export needs `unrestricted` and \
         a local fixed NTFS or ReFS path"
    } else {
        "export to a local fixed NTFS or ReFS path instead: one inside the workspace, or any at \
         `unrestricted`"
    }
}
