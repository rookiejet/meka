//! Background tasks: the `background_tasks` table.

use meka_base::task::{BackgroundTask, TaskStatus};
use rusqlite::OptionalExtension as _;

use super::*;

/// A scratchpad entry a background call's outcome writes: the entry the call named, the spill of
/// an output over the report's bound, or an image the report cannot carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedOutput {
    pub session_id: Uuid,
    pub name: String,
    pub content: String,
}

/// Where a task's work ran, which decides what ending it on this machine can prove about it. A
/// native process tree can be killed and reaped here; a guest command leaves this machine with a
/// launcher, and a remote one with a client, whose end is not the command's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteEvidence {
    /// Work native to this machine: what was ended here is the whole of it.
    Local,
    /// A command in the managed WSL guest: ending the local launcher does not end the guest's
    /// namespace.
    Guest,
    /// A command on a remote host over SSH: ending the local client does not end the remote
    /// command.
    Remote,
    /// The run recorded no route, so nothing here speaks for what the work started elsewhere.
    Unrecorded,
}

/// Who asked for a stop. The note a stopped task's outcome opens with names it, so a stored and
/// delivered outcome says why the work ended rather than only that it did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// The agent's own `task_cancel` call.
    AgentRequest,
    /// A person or client at a host surface: `/task cancel`, `meka task cancel`,
    /// `DELETE /v1/tasks/{id}`.
    UserRequest,
    /// The host releasing the session or shutting down: nobody asked for this work to stop, so it
    /// reports `interrupted`, not `canceled`.
    HostRelease,
}

impl StopReason {
    /// The status a task stopped for this reason reports.
    pub fn status(self) -> TaskStatus {
        match self {
            Self::AgentRequest | Self::UserRequest => TaskStatus::Canceled,
            Self::HostRelease => TaskStatus::Interrupted,
        }
    }

    /// The reason a stop recorded as `status` reports.
    pub fn matching(status: TaskStatus) -> Self {
        match status {
            TaskStatus::Interrupted => Self::HostRelease,
            _ => Self::UserRequest,
        }
    }
}

/// What the run recorded about the end of a stopped task: whether the work had begun at all,
/// whether the task's own result landed after the stop, where the work ran, and who asked it to
/// stop. The note [`stop_outcome`] builds is worded from these, so a stored and delivered outcome
/// carries the evidence instead of a guess about a route the run may never have taken.
#[derive(Clone, Copy, Debug)]
pub struct Teardown {
    pub started: bool,
    pub confirmed: bool,
    pub route: RouteEvidence,
    pub reason: Option<StopReason>,
}

impl Teardown {
    /// A caller that observed only its own result: a run that began and ended, with nothing
    /// recorded about where the work ran or who stopped it.
    pub const RECORDED: Teardown = Teardown {
        started: true,
        confirmed: true,
        route: RouteEvidence::Unrecorded,
        reason: None,
    };
}

/// The tools whose calls can run off this machine: a shell command routed through WSL or SSH, and
/// the WSL subshell tools. Only these get the route hedge below when the run recorded no route.
fn route_capable(tool: &str) -> bool {
    matches!(
        tool,
        "shell_execute"
            | "subshell_open"
            | "subshell_execute"
            | "subshell_export"
            | "subshell_close"
    )
}

/// The route a tool's work always runs on when the run recorded none. A subshell call is guest
/// work by definition and any other tool is local by definition; a shell command is neither.
fn default_route(tool: &str) -> RouteEvidence {
    match tool {
        "subshell_open" | "subshell_execute" | "subshell_export" | "subshell_close" => {
            RouteEvidence::Guest
        }
        "shell_execute" => RouteEvidence::Unrecorded,
        _ => RouteEvidence::Local,
    }
}

/// The sentence a stopped task's outcome opens with: who asked, what the stop itself established,
/// and the one thing stopping on this machine cannot establish for work that runs elsewhere.
pub fn stop_outcome(tool: &str, teardown: Teardown, outcome: Option<String>) -> String {
    let mut note = match teardown.reason {
        Some(StopReason::AgentRequest) => "Stopped at the agent's request",
        Some(StopReason::UserRequest) => "Stopped on request",
        Some(StopReason::HostRelease) => "Stopped when the host released the session",
        None => "A stop was requested",
    }
    .to_string();
    if !teardown.started {
        note.push_str(" before the work began: nothing ran, so there is nothing to tear down.");
    } else if teardown.confirmed {
        note.push_str("; the task's own work ended afterwards, so local teardown is confirmed.");
    } else {
        note.push_str(", but nothing reported after it: local teardown is unconfirmed.");
    }
    if teardown.started {
        match teardown.route {
            RouteEvidence::Local => {}
            RouteEvidence::Guest => note.push_str(
                "\nThe guest command's state is unknown: stopping the local launcher does not stop \
                 what it started.",
            ),
            RouteEvidence::Remote => note.push_str(
                "\nThe remote command's state is unknown: stopping the local client does not stop \
                 what it started.",
            ),
            RouteEvidence::Unrecorded => match default_route(tool) {
                RouteEvidence::Guest => note.push_str(
                    "\nThe guest command's state is unknown: stopping the local launcher does not \
                     stop what it started.",
                ),
                _ if route_capable(tool) => note.push_str(
                    "\nThe run recorded no route for this call, so what it started beyond this \
                     process is unknown.",
                ),
                _ => {}
            },
        }
    }
    match outcome {
        Some(outcome) if !outcome.trim().is_empty() => format!("{note}\n\n{outcome}"),
        _ => note,
    }
}

/// Background work's slice of the session database, handed out by
/// [`crate::Store::background_store`].
#[derive(Clone)]
pub struct BackgroundStore {
    pub(crate) connection: std::sync::Arc<super::connection::Connection>,
    clock: meka_base::clock::Clock,
}
impl BackgroundStore {
    /// A handle on the table over `connection`, stamping by `clock`.
    pub(crate) fn new(
        connection: std::sync::Arc<super::connection::Connection>,
        clock: meka_base::clock::Clock,
    ) -> Self {
        Self { connection, clock }
    }

    /// What this handle reads as now, for a caller whose `now` is compared with the stamps it
    /// writes.
    pub fn clock(&self) -> &meka_base::clock::Clock {
        &self.clock
    }

    /// Record a task as started. Written before the work is spawned, so a process that dies between
    /// the two leaves a `running` row the sweep will retire rather than a task nobody knows about.
    pub async fn start_background_task(
        &self,
        task: &BackgroundTask,
    ) -> meka_base::error::Result<()> {
        let id = task.id.clone();
        let session_id = task.session_id.to_string();
        let tool = task.tool.clone();
        let label = task.label.clone();
        let status = task.status.name().to_string();
        let started_at = task.started_at.to_rfc3339();

        self.connection
            .call(move |connection| -> rusqlite::Result<_> {
                connection.execute(
                    "INSERT INTO background_tasks \
                     (id, session_id, tool, label, status, started_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![id, session_id, tool, label, status, started_at],
                )?;
                Ok(())
            })
            .await
            .map_err(|error| {
                MekaError::Database(format!("failed to start background task: {error}"))
            })
    }

    /// Record a terminal outcome.
    ///
    /// Guarded on the task not having ended yet. A `stopping` row is still open: a stop request
    /// moved it there without deciding how it ended, and this write is the one that does, which is
    /// why the first *terminal* write still wins and a canceled task cannot report success.
    /// This form is the run's own result landing, with nothing recorded about where the work ran
    /// or who stopped it; a caller holding that evidence takes
    /// [`Self::finish_background_task_observed`].
    pub async fn finish_background_task(
        &self,
        id: &str,
        status: TaskStatus,
        outcome: Option<String>,
        scratchpad_entry: Option<String>,
    ) -> meka_base::error::Result<()> {
        self.finish_background_task_observed(
            id,
            status,
            outcome,
            scratchpad_entry,
            Teardown::RECORDED,
        )
        .await
    }

    /// [`Self::finish_background_task`] with what the run saw of its own stop. A caller that
    /// watched a cancellation request cannot assume confirmation: only an observation can say
    /// the work's processes ended. The evidence rides into the stored outcome, so what is
    /// delivered says who asked for the stop and what ending it here could and could not prove.
    pub async fn finish_background_task_observed(
        &self,
        id: &str,
        status: TaskStatus,
        outcome: Option<String>,
        scratchpad_entry: Option<String>,
        teardown: Teardown,
    ) -> meka_base::error::Result<()> {
        let id = id.to_string();
        let stopped = matches!(status, TaskStatus::Canceled | TaskStatus::Interrupted);
        let status = status.name().to_string();
        let finished_at = self.clock.now().to_rfc3339();
        self.connection
            .call(move |connection| -> rusqlite::Result<_> {
                // Read first only to word a stop: what the row ends as is decided by the one
                // guarded write below, so a row that moves between the two reads changes nothing.
                // A run reporting its own end on a row a stop was recorded against keeps the ask
                // in the outcome too.
                let open = connection
                    .query_row(
                        "SELECT tool, status FROM background_tasks \
                         WHERE id = ?1 AND status IN ('running', 'stopping')",
                        [id.as_str()],
                        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                    )
                    .optional()?;
                let outcome = match open {
                    Some((tool, recorded)) if stopped || recorded == "stopping" => {
                        Some(stop_outcome(&tool, teardown, outcome))
                    }
                    _ => outcome,
                };
                connection.execute(
                    "UPDATE background_tasks \
                     SET status = ?2, outcome = ?3, scratchpad_entry = ?4, finished_at = ?5 \
                     WHERE id = ?1 AND status IN ('running', 'stopping')",
                    rusqlite::params![id, status, outcome, scratchpad_entry, finished_at],
                )?;
                Ok(())
            })
            .await
            .map_err(|error| {
                MekaError::Database(format!("failed to finish background task: {error}"))
            })
    }

    /// Record that `ids` were asked to stop, without deciding how they ended: each row becomes
    /// `stopping`, stays out of every delivery pool, and the work's own result ends it.
    ///
    /// This is the durable acceptance of a stop, recorded after the live claim has signaled the
    /// owner: a request whose future dies before this write has still stopped its task, and a row
    /// left `stopping` here is what a retry re-signals against. A task whose outcome landed first
    /// is left alone, and answers the ids whose row moved: those are the requests this write
    /// accepted.
    pub async fn request_stop_background_tasks(
        &self,
        ids: Vec<String>,
    ) -> meka_base::error::Result<Vec<String>> {
        if ids.is_empty() {
            return Ok(ids);
        }
        let stopping = TaskStatus::Stopping.name().to_string();
        self.connection
            .call(move |connection| -> rusqlite::Result<_> {
                let transaction = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let mut requested = Vec::with_capacity(ids.len());
                for id in ids {
                    let moved = transaction.execute(
                        "UPDATE background_tasks SET status = ?2 \
                         WHERE id = ?1 AND status = 'running'",
                        rusqlite::params![id, &stopping],
                    )?;
                    let open = transaction
                        .query_row(
                            "SELECT status FROM background_tasks WHERE id = ?1",
                            [id.as_str()],
                            |row| row.get::<_, String>(0),
                        )
                        .optional()?;
                    // A row already `stopping` carries a prior request's acceptance: signal it
                    // again, since its owner may never have heard the first one.
                    if moved > 0 || open.as_deref() == Some(stopping.as_str()) {
                        requested.push(id);
                    }
                }
                transaction.commit()?;
                Ok(requested)
            })
            .await
            .map_err(|error| {
                MekaError::Database(format!("failed to request a background task stop: {error}"))
            })
    }

    /// Claim the start of `id` against a recorded stop. The guarded write is the serialization
    /// point against [`Self::request_stop_background_tasks`]: both observe a `running` row, so a
    /// stop that recorded first owns the task and the work must not start.
    pub async fn claim_task_start(&self, id: &str) -> meka_base::error::Result<bool> {
        let id = id.to_string();
        let running = TaskStatus::Running.name().to_string();
        self.connection
            .call(move |connection| -> rusqlite::Result<_> {
                let moved = connection.execute(
                    "UPDATE background_tasks SET status = ?2 \
                     WHERE id = ?1 AND status = ?2",
                    rusqlite::params![id, running],
                )?;
                Ok(moved > 0)
            })
            .await
            .map_err(|error| {
                MekaError::Database(format!("failed to claim a background task start: {error}"))
            })
    }

    /// Record each of `ids` still running as stopped with `status`, in one transaction, and answer
    /// the ids whose row moved: the ones to signal, since a task whose own outcome landed first
    /// keeps it. Recorded ahead of the signal, because the work reacting to it reports an
    /// interruption, which would otherwise land as `failed` and tell the agent its build broke.
    pub async fn stop_background_tasks(
        &self,
        ids: Vec<String>,
        status: TaskStatus,
    ) -> meka_base::error::Result<Vec<String>> {
        if ids.is_empty() {
            return Ok(ids);
        }
        let status = status.name().to_string();
        let finished_at = self.clock.now().to_rfc3339();
        self.connection
            .call(move |connection| -> rusqlite::Result<_> {
                let transaction = connection.transaction()?;
                let mut canceled = Vec::with_capacity(ids.len());
                for id in ids {
                    let moved = transaction.execute(
                        "UPDATE background_tasks SET status = ?3, finished_at = ?2 \
                         WHERE id = ?1 AND status = 'running'",
                        rusqlite::params![id, finished_at, status],
                    )?;
                    if moved > 0 {
                        canceled.push(id);
                    }
                }
                transaction.commit()?;
                Ok(canceled)
            })
            .await
            .map_err(|error| {
                MekaError::Database(format!("failed to stop background tasks: {error}"))
            })
    }

    /// [`Self::finish_background_task`] with the scratchpad entries its outcome writes, among them
    /// the one the row names as `scratchpad_entry`: saved with the outcome, in one transaction and
    /// only while the row is still running, so a task stopped before its work came back leaves no
    /// entry that no row names and has no say over an entry the model named.
    pub async fn finish_background_task_with_entries(
        &self,
        id: &str,
        status: TaskStatus,
        outcome: String,
        scratchpad_entry: Option<String>,
        entries: Vec<SavedOutput>,
    ) -> meka_base::error::Result<()> {
        self.finish_background_task_with_entries_observed(
            id,
            status,
            outcome,
            scratchpad_entry,
            entries,
            Teardown::RECORDED,
        )
        .await
    }

    /// [`Self::finish_background_task_with_entries`] with what the run saw of its own stop.
    pub async fn finish_background_task_with_entries_observed(
        &self,
        id: &str,
        status: TaskStatus,
        outcome: String,
        scratchpad_entry: Option<String>,
        entries: Vec<SavedOutput>,
        teardown: Teardown,
    ) -> meka_base::error::Result<()> {
        let id = id.to_string();
        let stopped = matches!(status, TaskStatus::Canceled | TaskStatus::Interrupted);
        let status = status.name().to_string();
        let finished_at = self.clock.now().to_rfc3339();
        self.connection
            .call(move |connection| -> rusqlite::Result<_> {
                let transaction = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let open = transaction
                    .query_row(
                        "SELECT tool, status FROM background_tasks \
                         WHERE id = ?1 AND status IN ('running', 'stopping')",
                        [id.as_str()],
                        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                    )
                    .optional()?;
                let Some((tool, recorded)) = open else {
                    transaction.commit()?;
                    return Ok(());
                };
                let outcome = if stopped || recorded == "stopping" {
                    stop_outcome(&tool, teardown, Some(outcome))
                } else {
                    outcome
                };
                let finished = transaction.execute(
                    "UPDATE background_tasks \
                     SET status = ?2, outcome = ?3, scratchpad_entry = ?4, finished_at = ?5 \
                     WHERE id = ?1 AND status IN ('running', 'stopping')",
                    rusqlite::params![id, status, outcome, scratchpad_entry, finished_at],
                )?;
                if finished > 0 {
                    for entry in entries {
                        transaction.execute(
                            "INSERT OR REPLACE INTO scratchpad_entries \
                             (session_id, name, content, created_at) VALUES (?1, ?2, ?3, ?4)",
                            rusqlite::params![
                                entry.session_id.to_string(),
                                entry.name,
                                entry.content,
                                finished_at
                            ],
                        )?;
                    }
                }
                transaction.commit()
            })
            .await
            .map_err(|error| {
                MekaError::Database(format!("failed to finish background task: {error}"))
            })
    }

    /// Every task belonging to one session, newest first.
    pub async fn list_background_tasks(
        &self,
        session_id: Uuid,
    ) -> meka_base::error::Result<Vec<BackgroundTask>> {
        self.query_background_tasks(
            "SELECT id, session_id, tool, label, status, outcome, scratchpad_entry, \
             started_at, finished_at, announced_at, delivered_at, subagent_id FROM background_tasks \
             WHERE session_id = ?1 ORDER BY started_at DESC",
            vec![session_id.to_string()],
        )
        .await
    }

    /// A session's tasks still running, oldest first. Backs the `[Background]` index and the Ctrl+C
    /// survivor line.
    pub async fn list_running_background_tasks(
        &self,
        session_id: Uuid,
    ) -> meka_base::error::Result<Vec<BackgroundTask>> {
        self.query_background_tasks(
            "SELECT id, session_id, tool, label, status, outcome, scratchpad_entry, \
             started_at, finished_at, announced_at, delivered_at, subagent_id FROM background_tasks \
             WHERE session_id = ?1 AND status IN ('running', 'stopping') ORDER BY started_at ASC",
            vec![session_id.to_string()],
        )
        .await
    }

    /// A session's finished-but-unreported tasks, oldest first. The delivery poll's query; served
    /// by `idx_background_tasks_session_id_status`.
    ///
    /// What a turn reads here it holds in memory until the save of the message that carries the
    /// report stamps the row ([`stamp_delivered_in`]), so two readers of one session would each
    /// render the same outcome. Delivery only happens inside a session, and a session is held by
    /// one process at a time from the moment its row exists, so the read rests on the session
    /// lock. Anything that ever lets two hosts open one session at once has to give the read a
    /// claim in the store first.
    pub async fn list_undelivered_background_tasks(
        &self,
        session_id: Uuid,
    ) -> meka_base::error::Result<Vec<BackgroundTask>> {
        self.query_background_tasks(
            "SELECT id, session_id, tool, label, status, outcome, scratchpad_entry, \
             started_at, finished_at, announced_at, delivered_at, subagent_id FROM background_tasks \
             WHERE session_id = ?1 AND status NOT IN ('running', 'stopping') AND delivered_at IS NULL \
             ORDER BY finished_at ASC",
            vec![session_id.to_string()],
        )
        .await
    }

    /// Stamp outcomes as delivered with no message of the conversation carrying them, answering
    /// each row the stamp won as the stamp left it, in the order of `ids`: a row stamped already
    /// is not answered. For a session let go by a run that shows the outcomes itself; an outcome a
    /// turn reports is stamped by the save of the message that carries it
    /// ([`crate::Store::save_event_carrying`]), and by nothing ahead of it.
    pub async fn mark_background_tasks_delivered(
        &self,
        ids: &[String],
    ) -> meka_base::error::Result<Vec<BackgroundTask>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids = ids.to_vec();
        let delivered_at = self.clock.now().to_rfc3339();
        let rows = self
            .connection
            .call(move |connection| -> rusqlite::Result<_> {
                // One transaction, so a failure part-way cannot leave half a batch stamped: the
                // caller shows every one of these at once, and stamping only some of them would
                // have the rest reported beside it later.
                let transaction = connection.transaction()?;
                let stamped = stamp_delivered_in(&transaction, &ids, &delivered_at)?;
                transaction.commit()?;
                Ok(stamped)
            })
            .await
            .map_err(|error| {
                MekaError::Database(format!("failed to mark tasks delivered: {error}"))
            })?;
        Ok(decoded(rows))
    }

    /// A session's finished-but-unannounced tasks, oldest first.
    ///
    /// The poller's own question, and deliberately not [`Self::list_undelivered_background_tasks`]:
    /// telling subscribers a task finished needs nothing from a live session, while telling the
    /// model needs a turn. An outcome that waits for one must stay undelivered without also being
    /// re-announced on every poll.
    ///
    /// Bounded to the undelivered pool, which is what keeps it news. `announced_at` is written only
    /// by `meka serve`, so every task a screen or ACP session ever ran is unannounced forever in a
    /// shared store; without this clause, opening one of those sessions in `meka serve` would fire
    /// `task.finished` for work that finished weeks ago and was reported at the time. A task still
    /// in the pool has been reported to nobody, which is the case worth pushing.
    pub async fn list_unannounced_background_tasks(
        &self,
        session_id: Uuid,
    ) -> meka_base::error::Result<Vec<BackgroundTask>> {
        self.query_background_tasks(
            "SELECT id, session_id, tool, label, status, outcome, scratchpad_entry, \
             started_at, finished_at, announced_at, delivered_at, subagent_id FROM background_tasks \
             WHERE session_id = ?1 AND status NOT IN ('running', 'stopping') AND announced_at IS NULL \
             AND delivered_at IS NULL ORDER BY finished_at ASC",
            vec![session_id.to_string()],
        )
        .await
    }

    /// Stamp a batch announced. One transaction, so a failure part-way cannot leave half a batch
    /// stamped.
    pub async fn mark_background_tasks_announced(
        &self,
        ids: &[String],
    ) -> meka_base::error::Result<Vec<String>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids = ids.to_vec();
        let announced_at = self.clock.now().to_rfc3339();
        self.connection
            .call(move |connection| -> rusqlite::Result<_> {
                let transaction = connection.transaction()?;
                let mut claimed = Vec::new();
                {
                    let mut statement = transaction.prepare(
                        "UPDATE background_tasks SET announced_at = ?2 \
                         WHERE id = ?1 AND announced_at IS NULL",
                    )?;
                    for id in &ids {
                        if statement.execute(rusqlite::params![id, announced_at])? == 1 {
                            claimed.push(id.clone());
                        }
                    }
                }
                transaction.commit()?;
                Ok(claimed)
            })
            .await
            .map_err(|error| {
                MekaError::Database(format!("failed to mark tasks announced: {error}"))
            })
    }

    /// Retire every open task in this session as [`TaskStatus::Interrupted`], returning how many
    /// were swept.
    ///
    /// Called when a process takes ownership of a session. The session lock
    /// ([`crate::Store::lock_session`]) is the lease: holding it means no other
    /// process can still be running this session's tasks, so any row that still says `running`
    /// belongs to a process that is gone. A `stopping` row is a request whose owner never answered,
    /// so its outcome says the teardown is unconfirmed rather than standing in for the work's end.
    pub(crate) async fn sweep_interrupted_background_tasks_except(
        &self,
        session_id: Uuid,
        still_live: &[String],
    ) -> meka_base::error::Result<usize> {
        let session_id = session_id.to_string();
        let still_live = still_live.to_vec();
        let status = TaskStatus::Interrupted.name().to_string();
        let stopping = TaskStatus::Stopping.name().to_string();
        let finished_at = self.clock.now().to_rfc3339();
        self.connection
            .call(move |connection| -> rusqlite::Result<_> {
                let transaction = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let open: Vec<(String, String, String)> = {
                    let mut statement = transaction.prepare(
                        "SELECT id, tool, status FROM background_tasks \
                         WHERE session_id = ?1 AND status IN ('running', 'stopping')",
                    )?;
                    statement
                        .query_map([session_id.as_str()], |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, String>(2)?,
                            ))
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?
                };
                let mut swept = 0;
                for (id, tool, was) in open {
                    if still_live.contains(&id) {
                        continue;
                    }
                    let outcome = (was == stopping).then(|| {
                        stop_outcome(
                            &tool,
                            Teardown {
                                started: true,
                                confirmed: false,
                                route: RouteEvidence::Unrecorded,
                                reason: None,
                            },
                            None,
                        )
                    });
                    swept += transaction.execute(
                        "UPDATE background_tasks SET status = ?2, outcome = ?3, finished_at = ?4 \
                         WHERE id = ?1 AND status IN ('running', 'stopping')",
                        rusqlite::params![id, status, outcome, finished_at],
                    )?;
                }
                transaction.commit()?;
                Ok(swept)
            })
            .await
            .map_err(|error| {
                MekaError::Database(format!("failed to sweep background tasks: {error}"))
            })
    }

    /// [`Self::sweep_interrupted_background_tasks_except`] sparing nothing, for a process taking
    /// ownership of a session that holds no live background work of its own.
    pub async fn sweep_interrupted_background_tasks(
        &self,
        session_id: Uuid,
    ) -> meka_base::error::Result<usize> {
        self.sweep_interrupted_background_tasks_except(session_id, &[])
            .await
    }

    /// One task by its full id, whatever session it is in, or `None` when no task has it.
    pub async fn background_task_by_id(
        &self,
        id: &str,
    ) -> meka_base::error::Result<Option<BackgroundTask>> {
        let tasks = self
            .query_background_tasks(
                "SELECT id, session_id, tool, label, status, outcome, scratchpad_entry, \
                 started_at, finished_at, announced_at, delivered_at, subagent_id FROM background_tasks \
                 WHERE id = ?1",
                vec![id.to_string()],
            )
            .await?;
        Ok(tasks.into_iter().next())
    }

    /// Remove the row of a call that did not start, so the call leaves no task. A stop recorded on
    /// it while the call was starting goes with it, since nothing ran for a report to tell of; a
    /// row with an outcome or a delivery is not one this call alone wrote, and stays.
    pub async fn withdraw_background_task(&self, id: &str) -> meka_base::error::Result<()> {
        let id = id.to_string();
        self.connection
            .call(move |connection| -> rusqlite::Result<_> {
                connection.execute(
                    "DELETE FROM background_tasks \
                     WHERE id = ?1 AND outcome IS NULL AND delivered_at IS NULL",
                    rusqlite::params![id],
                )?;
                Ok(())
            })
            .await
            .map_err(|error| {
                MekaError::Database(format!("failed to withdraw a background task: {error}"))
            })
    }

    /// Record the sub-agent a backgrounded `agent_spawn` or `agent_followup` drives, on the task's
    /// row.
    pub async fn record_task_subagent(
        &self,
        task_id: &str,
        subagent_id: Uuid,
    ) -> meka_base::error::Result<()> {
        let task_id = task_id.to_string();
        self.connection
            .call(move |connection| -> rusqlite::Result<_> {
                connection.execute(
                    "UPDATE background_tasks SET subagent_id = ?2 WHERE id = ?1",
                    rusqlite::params![task_id, subagent_id.to_string()],
                )?;
                Ok(())
            })
            .await
            .map_err(|error| {
                MekaError::Database(format!("failed to record the task's sub-agent: {error}"))
            })
    }

    /// Every session's tasks, newest first, or only those in one `status`.
    pub async fn list_all_background_tasks(
        &self,
        status: Option<TaskStatus>,
    ) -> meka_base::error::Result<Vec<BackgroundTask>> {
        match status {
            Some(status) => {
                self.query_background_tasks(
                    "SELECT id, session_id, tool, label, status, outcome, scratchpad_entry, \
                     started_at, finished_at, announced_at, delivered_at, subagent_id \
                     FROM background_tasks WHERE status = ?1 ORDER BY started_at DESC",
                    vec![status.name().to_string()],
                )
                .await
            }
            None => {
                self.query_background_tasks(
                    "SELECT id, session_id, tool, label, status, outcome, scratchpad_entry, \
                     started_at, finished_at, announced_at, delivered_at, subagent_id \
                     FROM background_tasks ORDER BY started_at DESC",
                    Vec::new(),
                )
                .await
            }
        }
    }

    /// The one task whose id `id_prefix` begins, in `within`'s tasks or in every session's: in one
    /// session's for a caller answering inside one conversation (a tool, the screen's `/task`), in
    /// every session's for `meka task show`, where the operator has an id and no session. `None`
    /// when it begins none, and an unusable prefix begins none, so a blank one cannot reach every
    /// task. A prefix that begins several is refused rather than picked from. The HTTP routes take
    /// a task's full id ([`Self::background_task_by_id`]).
    pub async fn resolve_background_task(
        &self,
        id_prefix: &str,
        within: Option<Uuid>,
    ) -> meka_base::error::Result<Option<BackgroundTask>> {
        if !meka_base::text::is_usable_id_prefix(id_prefix) {
            return Ok(None);
        }
        let wanted = meka_base::text::id_prefix_for_matching(id_prefix);
        let matches = match within {
            Some(session) => {
                self.query_background_tasks(
                    "SELECT id, session_id, tool, label, status, outcome, scratchpad_entry, \
                     started_at, finished_at, announced_at, delivered_at, subagent_id \
                     FROM background_tasks \
                     WHERE session_id = ?1 AND substr(id, 1, length(?2)) = ?2",
                    vec![session.to_string(), wanted],
                )
                .await?
            }
            None => {
                self.query_background_tasks(
                    "SELECT id, session_id, tool, label, status, outcome, scratchpad_entry, \
                     started_at, finished_at, announced_at, delivered_at, subagent_id \
                     FROM background_tasks WHERE substr(id, 1, length(?1)) = ?1",
                    vec![wanted],
                )
                .await?
            }
        };
        match matches.len() {
            0 => Ok(None),
            1 => Ok(matches.into_iter().next()),
            _ => Err(MekaError::Usage(format!(
                "task id '{}' is ambiguous; it matches {} tasks",
                id_prefix,
                matches.len()
            ))),
        }
    }

    /// Shared row decoder, mirroring `ScheduleStore::query_schedules`: one unreadable row is
    /// skipped with a warning rather than failing every other task in the query.
    pub(crate) async fn query_background_tasks(
        &self,
        sql: &'static str,
        params: Vec<String>,
    ) -> meka_base::error::Result<Vec<BackgroundTask>> {
        let rows: Vec<BackgroundTaskRow> = self
            .connection
            .call(move |connection| -> rusqlite::Result<_> {
                let mut statement = connection.prepare(sql)?;
                let rows = statement
                    .query_map(
                        rusqlite::params_from_iter(params.iter()),
                        BackgroundTaskRow::read,
                    )?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
            .map_err(|error| {
                MekaError::Database(format!("failed to load background tasks: {error}"))
            })?;

        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let id = row.id.clone();
                row.decode()
                    .inspect_err(|error| {
                        tracing::warn!("skipping unreadable background task {id}: {error}");
                    })
                    .ok()
            })
            .collect())
    }
}

/// Stamp each of `ids` delivered at `now`, inside `transaction`, and read each row the stamp moved
/// after its update: the rows as the write leaves them, which no other writer can change before
/// the commit. A row stamped already is not moved, and not answered. The one statement that
/// delivers an outcome: the save of the message that carries its report runs it in its own
/// transaction, so the stamp and the message land together or not at all.
pub(crate) fn stamp_delivered_in(
    transaction: &rusqlite::Transaction<'_>,
    ids: &[String],
    now: &str,
) -> rusqlite::Result<Vec<BackgroundTaskRow>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut stamp = transaction.prepare_cached(
        "UPDATE background_tasks SET delivered_at = ?2 WHERE id = ?1 AND delivered_at IS NULL",
    )?;
    let mut read = transaction.prepare_cached(
        "SELECT id, session_id, tool, label, status, outcome, scratchpad_entry, \
         started_at, finished_at, announced_at, delivered_at, subagent_id \
         FROM background_tasks WHERE id = ?1",
    )?;
    let mut moved = Vec::new();
    for id in ids {
        if stamp.execute(rusqlite::params![id, now])? == 1 {
            moved.push(read.query_row([id], BackgroundTaskRow::read)?);
        }
    }
    Ok(moved)
}

/// The tasks `rows` decode to: one that does not decode is said and left out.
pub(crate) fn decoded(rows: Vec<BackgroundTaskRow>) -> Vec<BackgroundTask> {
    rows.into_iter()
        .filter_map(|row| {
            let id = row.id.clone();
            row.decode()
                .inspect_err(|error| {
                    tracing::warn!("skipping unreadable background task {id}: {error}");
                })
                .ok()
        })
        .collect()
}

/// Raw `background_tasks` row, decoded outside the database closure so a parse failure can be
/// logged and skipped individually.
pub(crate) struct BackgroundTaskRow {
    pub(crate) id: String,
    pub(crate) session_id: String,
    pub(crate) tool: String,
    pub(crate) label: String,
    pub(crate) status: String,
    pub(crate) outcome: Option<String>,
    pub(crate) scratchpad_entry: Option<String>,
    pub(crate) started_at: String,
    pub(crate) finished_at: Option<String>,
    pub(crate) announced_at: Option<String>,
    pub(crate) delivered_at: Option<String>,
    pub(crate) subagent_id: Option<String>,
}
impl BackgroundTaskRow {
    /// The row a query selected, its columns in the order every query here names them.
    pub(crate) fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            session_id: row.get(1)?,
            tool: row.get(2)?,
            label: row.get(3)?,
            status: row.get(4)?,
            outcome: row.get(5)?,
            scratchpad_entry: row.get(6)?,
            started_at: row.get(7)?,
            finished_at: row.get(8)?,
            announced_at: row.get(9)?,
            delivered_at: row.get(10)?,
            subagent_id: row.get(11)?,
        })
    }

    /// The row as a [`BackgroundTask`], or what about it did not parse.
    pub(crate) fn decode(self) -> std::result::Result<BackgroundTask, String> {
        let parse_time =
            |text: &str| -> std::result::Result<chrono::DateTime<chrono::Utc>, String> {
                chrono::DateTime::parse_from_rfc3339(text)
                    .map(|at| at.with_timezone(&chrono::Utc))
                    .map_err(|error| format!("bad timestamp '{text}': {error}"))
            };
        let parse_optional = |text: Option<String>| -> std::result::Result<_, String> {
            text.as_deref().map(parse_time).transpose()
        };

        Ok(BackgroundTask {
            id: self.id,
            session_id: Uuid::parse_str(&self.session_id)
                .map_err(|error| format!("bad session id: {error}"))?,
            tool: self.tool,
            label: self.label,
            status: self.status.parse()?,
            outcome: self.outcome,
            scratchpad_entry: self.scratchpad_entry,
            started_at: parse_time(&self.started_at)?,
            finished_at: parse_optional(self.finished_at)?,
            announced_at: parse_optional(self.announced_at)?,
            delivered_at: parse_optional(self.delivered_at)?,
            subagent_id: self
                .subagent_id
                .as_deref()
                .map(Uuid::parse_str)
                .transpose()
                .map_err(|error| format!("bad sub-agent id: {error}"))?,
        })
    }
}

/// Helpers the store's background tests share with the background module's.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::*;

    #[allow(
        clippy::expect_used,
        reason = "a test fixture panics on failure by design"
    )]
    pub async fn task_fixture(
        store: &Store,
        session_id: Uuid,
        label: &str,
    ) -> meka_base::task::BackgroundTask {
        let task = meka_base::task::BackgroundTask {
            id: Uuid::new_v4().to_string(),
            session_id,
            tool: "shell_execute".to_string(),
            label: label.to_string(),
            status: meka_base::task::TaskStatus::Running,
            outcome: None,
            scratchpad_entry: None,
            started_at: chrono::Utc::now(),
            finished_at: None,
            announced_at: None,
            delivered_at: None,
            subagent_id: None,
        };
        store
            .background_store()
            .start_background_task(&task)
            .await
            .expect("start background task");
        task
    }
}

#[cfg(test)]
mod tests;
