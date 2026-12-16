//! The append renderer: every row of a run prints once and stays where the terminal scrolled it,
//! so the shell's own scrollback is the transcript and the rows above can be copied, searched and
//! piped like anything else the terminal printed.
//!
//! It attaches to the same session the screen holds, through [`Held`], and takes the runtime's
//! events from the holder's channel. The screen's model turns them into items, and the screen's
//! view lays each item out; `flush_rows` puts their text at column zero, keeping what the gutter
//! said as status lines. [`console::Console`] writes those rows once and owns the one block a run
//! like this redraws: the composer's input line and the status row under it.

#![allow(
    clippy::indexing_slicing,
    reason = "the line editor and the row cutter work in byte offsets into one text at a time"
)]

use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    time::{Duration, Instant},
};

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
#[cfg(not(windows))]
use futures::StreamExt;
use meka_base::{
    config::PromptPadding,
    conversation::InboxClass,
    permission::{Permission, SharedPermission},
    ports::{ElicitationKind, ElicitationPrompt, ElicitationResponse},
    text,
};
use meka_host::{
    relay::LogLine,
    render::{MIN_OUTPUT_WIDTH, tui as draw},
    terminal::{Escalation, Interruption, Interruptions},
};
use meka_runtime::{
    event::{
        Answer, CompactionEvent, Event as SessionEvent, Prompt, PromptEvent, PromptId, PromptKind,
        SessionRecord, TurnEvent,
    },
    handle::SettingChange,
};
use ratatui::{
    style::Style,
    text::{Line, Span},
};
use uuid::Uuid;

use super::{
    channel::{self, ApprovalDecision, ApprovalRequest, UiEvent},
    commands::{self, Answerer, Asking, SlashCommand},
    console::{Console, RowState},
    held::{Held, Posted, Read, SwitchTo, Typed, an_image_waits},
    input::{self, Action, Attachment, ComposerState, Focus, action_for, shorten_path_with_tilde},
    model::{Entry, Item, RanUnder, ToolState},
    screen::{self, ScreenLaunch},
    view,
};

/// How often the row the cursor sits on is refreshed and the ambient work is read.
const TICK: Duration = Duration::from_millis(100);
/// A question takes no answer this soon after opening: a key already on its way to the composer,
/// Enter above all, would otherwise land on the answer line.
const QUESTION_GRACE: Duration = Duration::from_millis(350);
/// Entries loaded into memory when a walk through the recall entries begins.
const RECALL_WALK_ENTRIES: usize = 500;
/// Log lines kept for `/log`: enough to read back a turn's worth.
const LOG_RING_LINES: usize = 500;
/// The hint when a question is taken off the run unanswered.
const QUESTION_WITHDRAWN_HINT: &str = "The question was withdrawn";

/// The four answers an approval prompt offers, in the order drawn.
const APPROVAL_CHOICES: [(&str, Option<char>, ApprovalDecision); 4] = [
    ("Allow", Some('y'), ApprovalDecision::Allow),
    (
        "Allow for the session",
        Some('a'),
        ApprovalDecision::AllowAlways,
    ),
    ("Deny", Some('n'), ApprovalDecision::Deny),
    ("Deny for the session", None, ApprovalDecision::DenyAlways),
];
/// The three answers a URL consent flow offers, in the order drawn.
const URL_CHOICES: [(&str, Option<char>); 3] = [
    ("Open in the browser", Some('y')),
    ("Skip", Some('s')),
    ("Decline", Some('n')),
];

/// A question the session's work asks, waiting for one line of the composer.
enum Question {
    Approval(ApprovalRequest),
    Elicitation {
        prompt: ElicitationPrompt,
        id: PromptId,
        turn: Option<Uuid>,
    },
}

impl Question {
    fn id(&self) -> PromptId {
        match self {
            Self::Approval(request) => request.prompt,
            Self::Elicitation { id, .. } => *id,
        }
    }

    fn turn(&self) -> Option<Uuid> {
        match self {
            Self::Approval(request) => request.turn,
            Self::Elicitation { turn, .. } => *turn,
        }
    }

    /// Answer the question the safe way, for a turn the user has stopped.
    fn withdraw(self, held: &Held) {
        match self {
            Self::Approval(request) => held.withdraw_prompt(
                request.prompt,
                Answer::Approval(ApprovalDecision::Deny.answer()),
            ),
            Self::Elicitation { id, .. } => {
                held.withdraw_prompt(id, Answer::Elicitation(ElicitationResponse::Decline))
            }
        }
    }
}

/// The question a prompt of the session's puts to the person.
fn question_of(prompt: Prompt, session: Option<Uuid>) -> Question {
    let subagent_id = (session != Some(prompt.asked_by)).then_some(prompt.asked_by);
    match prompt.kind {
        PromptKind::Approval {
            tool_name, input, ..
        } => Question::Approval(ApprovalRequest {
            tool_name,
            input,
            subagent_id,
            prompt: prompt.id,
            turn: prompt.turn_id,
        }),
        PromptKind::Elicitation {
            server,
            message,
            kind,
        } => Question::Elicitation {
            prompt: ElicitationPrompt {
                server_name: server,
                kind,
                message,
                deadline: tokio::time::Instant::now(),
                subagent_id,
            },
            id: prompt.id,
            turn: prompt.turn_id,
        },
    }
}

/// A server-supplied string on one row of Meka's own, cut at `columns`.
fn one_line(value: &str, columns: usize) -> String {
    draw::cut_text(&text::sanitize_to_line(value, usize::MAX), columns)
}

/// A log line as the row its level asks for.
fn log_item(line: LogLine) -> Item {
    match line.level {
        tracing::Level::ERROR => Item::Error(line.message),
        tracing::Level::WARN => Item::Notice {
            level: meka_base::ports::NoticeLevel::Warn,
            text: line.message,
        },
        _ => Item::Log {
            target: line.target,
            message: line.message,
        },
    }
}

/// The append renderer's state between keys: the console that prints, the session it holds, the
/// line being typed, the question waiting for its answer, and what of the transcript has printed.
struct Append<'held> {
    launch: ScreenLaunch,
    held: &'held mut Held,
    console: Console,
    width: usize,
    editor: LineEditor,
    /// Images pasted as paths, to go with the next prompt: shown over the composer as their
    /// chip line, and carried by the prompt that sends the line they wait beside.
    attachments: Vec<Attachment>,
    recall_entries: Vec<String>,
    record: SessionRecord,
    /// Which entries of the transcript have printed as rows, and how much of each streamed answer.
    printed: HashSet<u64>,
    printed_text: HashMap<u64, usize>,
    /// The streamed answers whose tail still sits in the console's open stream, held back
    /// until the answer settles: closing the stream is what prints it, and only an answer
    /// that still has one owes the close. An answer whose tail printed when it settled
    /// owes nothing, and closing on its account would flush whatever answer streams now.
    held_text: HashSet<u64>,
    /// The inbox items whose prompt has printed, under whichever entry drew them: the model
    /// takes a drawn prompt off the tail and puts its clone back where the block lands, under a
    /// new entry id, and printed rows never redraw, so the clock of that is told by the item.
    printed_inbox: HashSet<Uuid>,
    /// The level the running turn opened under, while one runs: what a prompt queued for it
    /// prints as its level, the words for the bar the screen repaints once the turn opens.
    running_level: Option<Permission>,
    questions: VecDeque<Question>,
    open: Option<(Question, LineEditor, Instant)>,
    presses: VecDeque<bool>,
    log_ring: VecDeque<LogLine>,
    busy: bool,
    leaving: bool,
    dirty: bool,
    activity: view::Activity,
    compacting: bool,
    working_since: Option<Instant>,
    shown_working: Option<(u64, usize)>,
}

impl<'held> Append<'held> {
    fn new(launch: ScreenLaunch, held: &'held mut Held) -> Self {
        let width = output_width();
        let record = launch.snapshot.session.clone();
        let recall_entries = launch
            .recall
            .as_ref()
            .and_then(|recall| recall.recent(RECALL_WALK_ENTRIES).ok())
            .unwrap_or_default();
        Self {
            launch,
            held,
            console: Console::new(width),
            width,
            editor: LineEditor::default(),
            attachments: Vec::new(),
            recall_entries,
            record,
            printed: HashSet::new(),
            printed_text: HashMap::new(),
            held_text: HashSet::new(),
            printed_inbox: HashSet::new(),
            running_level: None,
            questions: VecDeque::new(),
            open: None,
            presses: VecDeque::new(),
            log_ring: VecDeque::with_capacity(LOG_RING_LINES),
            busy: false,
            leaving: false,
            dirty: true,
            activity: view::Activity::Working,
            compacting: false,
            working_since: None,
            shown_working: None,
        }
    }

    /// The session's working directory, or the one the record holds while it opens.
    fn directory(&self) -> PathBuf {
        self.held
            .session()
            .live()
            .settings
            .map(|settings| settings.directory)
            .unwrap_or_else(|| self.record.settings.directory.clone())
    }

    /// Print the rows the launcher already holds (the banner, a resumed session's id) and open
    /// the first turn on what `--prompt` or `--skill` gave the run.
    fn open(&mut self) {
        self.console.start(RowState::Empty);
        self.print_entries();
        if self.launch.pick_session {
            self.reply(
                "The session picker is not available in append mode; pass `--resume <session>`.",
            );
        }
        let session = self.record.id();
        for prompt in self.launch.snapshot.prompts.clone() {
            self.ask(question_of(prompt, session));
        }
        if let Some(opening) = self.launch.opening.take() {
            if let Typed::Words(words) = &opening {
                self.push_prompt(words.clone(), None, None, true, RanUnder::Pending);
                self.print_entries();
            }
            self.held.start(opening);
        }
    }

    /// One item as a block of its own.
    fn print_item(&mut self, item: Item) {
        let entry = Entry {
            id: 0,
            item,
            expanded: false,
            revision: 0,
            compaction: None,
            left_to_replay: false,
        };
        self.print_rows(&entry);
        self.dirty = true;
    }

    /// The rows of one entry, printed where the screen's copy model puts their text.
    fn print_rows(&mut self, entry: &Entry) {
        let rows = draw::lines_to_ansi(&entry_rows(
            entry,
            self.width,
            &self.directory(),
            self.launch.transcript.prompt_padding(),
        ));
        self.console.block(&rows);
    }

    /// A reply from Meka's side, wrapped to the terminal and set off like any block. It speaks
    /// in the screen's voice, as the screen's own reply does: led by a capital and without a
    /// closing period.
    fn reply(&mut self, words: impl AsRef<str>) {
        let inner = self.width.max(MIN_OUTPUT_WIDTH);
        let voiced: Vec<String> = words
            .as_ref()
            .lines()
            .map(|line| draw::screen_voice(line).into_owned())
            .collect();
        let lines = draw::edge_rows(draw::plain_lines(
            &voiced.join("\n"),
            inner,
            Style::default(),
        ));
        let rows = draw::lines_to_ansi(&draw::flush_text_rows(lines));
        self.console.block(&rows);
        self.dirty = true;
    }

    /// A dim note beside the conversation.
    fn note(&mut self, words: impl AsRef<str>) {
        self.print_item(Item::note(words.as_ref().to_string()));
    }

    /// What the user sent, as a row of the transcript.
    fn push_prompt(
        &mut self,
        words: String,
        class: Option<InboxClass>,
        inbox_id: Option<Uuid>,
        delivered: bool,
        ran_under: RanUnder,
    ) {
        self.launch.transcript.push(Item::Prompt {
            text: words,
            class,
            inbox_id,
            delivered,
            ran_under,
        });
    }

    /// Print the transcript's rows that have not printed yet. A streamed answer goes to the
    /// console a delta at a time, which prints each settled markdown block whole; a tool call
    /// waits for its result, so the row carries the last progress line and its outcome.
    fn print_entries(&mut self) {
        let width = self.width;
        let padding = self.launch.transcript.prompt_padding();
        let directory = self.directory();
        let entries: Vec<Entry> = self.launch.transcript.drawn().cloned().collect();
        for entry in &entries {
            match &entry.item {
                Item::Text { text, streaming } => {
                    self.printed.insert(entry.id);
                    let at = self.printed_text.entry(entry.id).or_insert(0);
                    match text.get(*at..) {
                        Some(delta) if !delta.is_empty() => {
                            let delta = delta.to_string();
                            *at = text.len();
                            self.console.text_delta(&delta);
                            if *streaming {
                                self.held_text.insert(entry.id);
                            }
                        }
                        Some(_) => {
                            // The answer settled with all of it handed over: its held tail
                            // prints now, once. An answer already settled on an earlier pass
                            // was closed then and owes nothing; closing again would flush
                            // whatever answer streams now, fragment by fragment.
                            if !*streaming && self.held_text.remove(&entry.id) {
                                self.console.close_stream();
                            }
                        }
                        // A settled text shorter than what printed of it was replaced under its
                        // id: its rows print whole, in place of the tail, and the offset follows.
                        None => {
                            *at = text.len();
                            if !*streaming {
                                self.printed_text.remove(&entry.id);
                                self.held_text.remove(&entry.id);
                                self.console.close_stream();
                                self.force_print(entry);
                            }
                        }
                    }
                }
                Item::Thinking { ended: false, .. } => {}
                Item::ToolCall {
                    state: ToolState::Composing | ToolState::Running,
                    ..
                } => {}
                _ => {
                    if self.printed.insert(entry.id) && self.claims_inbox_print(&entry.item) {
                        let rows =
                            draw::lines_to_ansi(&entry_rows(entry, width, &directory, padding));
                        self.console.block(&rows);
                    }
                }
            }
        }
    }

    /// A turn that ended leaves no open row: whatever was held for its result prints as it stands.
    fn settle_entries(&mut self) {
        self.console.close_stream();
        self.held_text.clear();
        let width = self.width;
        let padding = self.launch.transcript.prompt_padding();
        let directory = self.directory();
        let entries: Vec<Entry> = self.launch.transcript.drawn().cloned().collect();
        for entry in &entries {
            if self.printed.insert(entry.id) && self.claims_inbox_print(&entry.item) {
                let rows = draw::lines_to_ansi(&entry_rows(entry, width, &directory, padding));
                self.console.block(&rows);
                if matches!(entry.item, Item::Text { .. }) {
                    self.printed_text.remove(&entry.id);
                    self.held_text.remove(&entry.id);
                }
            }
        }
        self.prune_printed(&entries);
    }

    /// Whether this entry's rows may print: a prompt the model drew for an inbox item prints
    /// once per item, however the entries carrying it come and go. The first drawing claims the
    /// item; a clone the model put back where its block landed finds it claimed and stays
    /// unprinted, as one row on the screen.
    fn claims_inbox_print(&mut self, item: &Item) -> bool {
        match item {
            Item::Prompt {
                inbox_id: Some(id), ..
            } => self.printed_inbox.insert(*id),
            _ => true,
        }
    }

    /// Print one entry's rows even though its id is marked printed: the epoch changed under
    /// it, so what stands in the scrollback is another session's row. The mark stays; the
    /// printed-text offset is dropped, so a streaming tail of the entry continues from the
    /// fresh rows.
    fn force_print(&mut self, entry: &Entry) {
        let width = self.width;
        let padding = self.launch.transcript.prompt_padding();
        let directory = self.directory();
        let rows = draw::lines_to_ansi(&entry_rows(entry, width, &directory, padding));
        self.console.block(&rows);
    }

    /// Let go of the print marks of entries the transcript no longer draws.
    fn prune_printed(&mut self, drawn: &[Entry]) {
        let ids: HashSet<u64> = drawn.iter().map(|entry| entry.id).collect();
        self.printed.retain(|id| ids.contains(id));
        self.printed_text.retain(|id, _| self.printed.contains(id));
        self.held_text.retain(|id| self.printed.contains(id));
        // An item whose prompt the transcript no longer draws at all — a switch left it behind,
        // say — may print again if it is drawn in the session that stands now; one still drawn
        // keeps its claim, though its entry changed under it.
        let drawn_inbox: HashSet<Uuid> = drawn
            .iter()
            .filter_map(|entry| match &entry.item {
                Item::Prompt {
                    inbox_id: Some(id), ..
                } => Some(*id),
                _ => None,
            })
            .collect();
        self.printed_inbox.retain(|id| drawn_inbox.contains(id));
    }

    /// Mark every drawn entry printed, with each text entry's whole text accounted for: the
    /// transcript was rebuilt under marks the scrollback no longer backs, so nothing drawn
    /// prints again, and a streamed tail continues from where the rebuild's text ends.
    fn resync_printed(&mut self) {
        self.printed.clear();
        self.printed_text.clear();
        self.held_text.clear();
        self.printed_inbox.clear();
        for entry in self.launch.transcript.drawn() {
            self.printed.insert(entry.id);
            if let Item::Text { text, .. } = &entry.item {
                self.printed_text.insert(entry.id, text.len());
            }
            if let Item::Prompt {
                inbox_id: Some(id), ..
            } = &entry.item
            {
                self.printed_inbox.insert(*id);
            }
        }
    }

    /// Take one event of the session's: what the working row says, the questions it asks, and the
    /// rows its model draws.
    fn take_event(&mut self, event: &SessionEvent) {
        self.activity.take(event);
        self.launch.transcript.take(event);
        self.launch.transcript.flush_turn_end();
        self.launch.transcript.settle_unopened_prompts();
        match event {
            SessionEvent::Turn(TurnEvent::Started(opening)) => {
                self.busy = true;
                self.running_level = Some(opening.permission);
                self.console.close_stream();
                tracing::trace!(turn = %opening.turn_id, "a turn started");
            }
            SessionEvent::Turn(TurnEvent::Ended(_)) => {
                self.busy = false;
                self.running_level = None;
                self.activity = view::Activity::Working;
                self.compacting = false;
                self.settle_entries();
            }
            SessionEvent::Compaction(CompactionEvent::Started { .. }) => self.compacting = true,
            SessionEvent::Session(record) => self.record = SessionRecord::clone(record),
            SessionEvent::Prompt(PromptEvent::Opened(prompt)) => {
                self.ask(question_of(prompt.clone(), self.record.id()));
            }
            SessionEvent::Prompt(PromptEvent::Closed { id, .. }) => {
                self.close_question(*id);
            }
            _ => {}
        }
        self.print_entries();
        self.dirty = true;
    }

    /// Take what the holder posted.
    fn take_posted(&mut self, posted: Posted) {
        match posted {
            Posted::Read { generation, read } if generation == self.held.generation() => {
                self.take_read(read);
            }
            Posted::Read { .. } => {}
            Posted::Admitted(_) | Posted::Done => {}
            Posted::StartRefused => self.note("The prompt was not admitted"),
            Posted::Queued(item) => {
                // The row the session's own event drew for this item already stands, with the
                // level it joined the turn under: a second copy would print twice and lose
                // that level, as the screen's queued row avoids by the same guard. Ours prints
                // once and never repaints, so it takes the running turn's level now: the words
                // are where the screen's bar is repainted from.
                if !self.launch.transcript.draws_inbox_item(item.id) {
                    let ran_under = self
                        .running_level
                        .map_or(RanUnder::Pending, RanUnder::Level);
                    self.push_prompt(
                        item.body.trim().to_string(),
                        Some(item.class),
                        Some(item.id),
                        false,
                        ran_under,
                    );
                    self.print_entries();
                }
            }
            Posted::Stopped(found) => self.climb(found),
            Posted::Reply(words) | Posted::Show(words) | Posted::Hint(words) => self.reply(words),
            Posted::Item(item) => self.print_item(*item),
            Posted::SwitchEnded(moved) => {
                self.held.switch_ended(moved);
                // Rows printed for the session just left stand in the scrollback. The
                // transcript holds the new session's entries only once its history lands,
                // and until then resyncing would mark whatever is drawn as already printed:
                // what is drawn now is owed a print, and the offsets reset with the epoch
                // while their ids are forgotten below when nothing is drawn.
                let drawn: Vec<u64> = self
                    .launch
                    .transcript
                    .drawn()
                    .map(|entry| entry.id)
                    .collect();
                if drawn.is_empty() {
                    self.printed.clear();
                    self.printed_text.clear();
                    self.held_text.clear();
                    self.printed_inbox.clear();
                } else {
                    self.resync_printed();
                }
            }
            Posted::Rendered(rendered) => {
                self.held.rendered(rendered);
            }
        }
        self.dirty = true;
    }

    fn take_read(&mut self, read: Read) {
        match read {
            Read::Note(note) => self.print_item(Item::note(note)),
            Read::Event(event) => self.take_event(&event),
        }
    }

    /// What reaches the composer's channel: the session's events and the answers of the commands
    /// the run asked of the holder.
    fn handle_ui(&mut self, event: UiEvent) {
        match event {
            UiEvent::Posted(posted) => self.take_posted(posted),
            UiEvent::LoginQuestion { prompt, responder } => {
                self.reply(format!(
                    "{}: {} (declined: append mode has no form)",
                    one_line(&prompt.server_name, 64),
                    one_line(&prompt.message, 120)
                ));
                if responder.send(ElicitationResponse::Decline).is_err() {
                    tracing::debug!("the login question's asker has gone without its answer");
                }
            }
            UiEvent::LevelRefused(_) => {}
            UiEvent::McpServers(servers) => {
                let rows: Vec<String> = servers
                    .iter()
                    .map(|server| format!("{}: {}", server.name, server.state))
                    .collect();
                if rows.is_empty() {
                    self.reply("No MCP servers.");
                } else {
                    self.reply(rows.join("\n"));
                }
            }
            UiEvent::Reloaded { .. } => {
                // Nothing in append asks for a whole history read, so one arriving rebuilds
                // the transcript under the print marks: resync them against what is drawn,
                // as a switch does, rather than print the rebuilt rows a second time.
                if self.launch.transcript.drawn_len() > 0 {
                    self.resync_printed();
                }
            }
            UiEvent::HistoryPage { .. }
            | UiEvent::Attached { .. }
            | UiEvent::ShellFinished { .. } => {}
        }
    }

    /// Queue a question. A structured form has nowhere to type in a one-line composer, so it is
    /// declined with a note, as a screen that cannot show it would be.
    fn ask(&mut self, question: Question) {
        if let Question::Elicitation { prompt, id, .. } = &question
            && matches!(prompt.kind, ElicitationKind::Form { .. })
        {
            self.reply(format!(
                "{}: {} (declined: append mode has no form)",
                one_line(&prompt.server_name, 64),
                one_line(&prompt.message, 120)
            ));
            self.held.answer_prompt(
                *id,
                Answer::Elicitation(ElicitationResponse::Decline),
                None,
                None,
            );
            return;
        }
        self.questions.push_back(question);
        self.dirty = true;
    }

    /// A prompt closed by the session is no longer the person's to answer.
    fn close_question(&mut self, id: PromptId) {
        if self
            .open
            .as_ref()
            .is_some_and(|(question, ..)| question.id() == id)
        {
            self.open = None;
        }
        self.questions.retain(|question| question.id() != id);
        self.dirty = true;
    }

    /// Put the next queued question on the row above the composer.
    fn open_question(&mut self) {
        if self.open.is_some() {
            return;
        }
        let Some(question) = self.questions.pop_front() else {
            return;
        };
        let rows = match &question {
            Question::Approval(request) => approval_rows(request, self.width),
            Question::Elicitation { prompt, .. } => elicitation_rows(prompt, self.width),
        };
        self.console.block(&rows);
        self.open = Some((question, LineEditor::default(), Instant::now()));
        self.dirty = true;
    }

    /// Answer the open question from its one line below the rows.
    fn answer_open(&mut self) {
        let Some((question, answer, _)) = self.open.take() else {
            return;
        };
        let said = answer.text().to_string();
        match question {
            Question::Approval(request) => match approval_answer(&said) {
                Some(decision) => {
                    self.console.commit_transient();
                    let name = one_line(&request.tool_name, 64);
                    let note = Item::note(meka_base::ports::approval_answered(
                        &name,
                        decision.allows(),
                        matches!(
                            decision,
                            ApprovalDecision::AllowAlways | ApprovalDecision::DenyAlways
                        ),
                    ));
                    self.held.answer_prompt(
                        request.prompt,
                        Answer::Approval(decision.answer()),
                        None,
                        Some(note),
                    );
                }
                None => {
                    self.reply("Takes y, a, n, or the words allow, always, deny, never.");
                    self.open = Some((
                        Question::Approval(request),
                        LineEditor::default(),
                        Instant::now(),
                    ));
                }
            },
            Question::Elicitation { prompt, id, turn } => match url_answer(&said) {
                Some(answer) => {
                    self.console.commit_transient();
                    let (response, link, note) = match answer {
                        UrlAnswer::Open => (
                            ElicitationResponse::Accept { content: None },
                            match &prompt.kind {
                                ElicitationKind::Url { url } => Some(url.clone()),
                                ElicitationKind::Form { .. } => None,
                            },
                            "opened in the browser",
                        ),
                        UrlAnswer::Skip => (ElicitationResponse::Cancel, None, "skipped"),
                        UrlAnswer::Decline => (ElicitationResponse::Decline, None, "declined"),
                    };
                    if let Some(link) = &link {
                        screen::open_in_browser(link.clone());
                    }
                    let note = Item::note(note);
                    self.held
                        .answer_prompt(id, Answer::Elicitation(response), link, Some(note));
                }
                None => {
                    self.reply("Takes y, s, n, or the words open, skip, decline.");
                    self.open = Some((
                        Question::Elicitation { prompt, id, turn },
                        LineEditor::default(),
                        Instant::now(),
                    ));
                }
            },
        }
        self.dirty = true;
    }

    /// Answer every question the safe way: a turn the user has stopped is not waiting on one.
    fn withdraw_questions(&mut self) {
        let mut withdrawn = false;
        if let Some((question, ..)) = self.open.take() {
            question.withdraw(self.held);
            withdrawn = true;
        }
        while let Some(question) = self.questions.pop_front() {
            question.withdraw(self.held);
            withdrawn = true;
        }
        if withdrawn {
            self.reply(QUESTION_WITHDRAWN_HINT);
        }
        self.dirty = true;
    }

    /// The screen's status row, from the same facts, under the composer's input line.
    fn status_row_line(&self) -> Line<'static> {
        let live = self.held.session().live();
        let settings = live
            .settings
            .unwrap_or_else(|| self.record.settings.clone());
        let profile = (!settings.profile.is_empty()).then_some(settings.profile.clone());
        let model = self
            .held
            .runtime()
            .installation()
            .profiles()
            .profiles
            .get(&settings.profile)
            .and_then(|profile| profile.model.clone());
        let context =
            view::context_gauge_text(live.gauge.used.unwrap_or(0), live.gauge.window.unwrap_or(0));
        let facts = view::StatusFacts {
            shown: &self.launch.status_row,
            permission: settings.level,
            path: Some(shorten_path_with_tilde(&settings.directory)),
            project: settings.project,
            profile,
            model,
            context,
            work: view::RunningWork {
                tasks: live.tasks_running,
                subagents: live.children_at_work,
            },
            shell_mode: false,
        };
        view::status_line(&facts, self.width)
    }

    /// The working row as it stands while a turn runs, or none while idle.
    fn working_line_now(&self) -> Option<Line<'static>> {
        let since = self.working_since?;
        let activity = if self.open.is_some() {
            view::Activity::Waiting
        } else if self.compacting && self.activity == view::Activity::Working {
            view::Activity::Compacting
        } else {
            self.activity
        };
        let frame = self.shown_working.map_or(0, |(_, frame)| frame);
        Some(view::working_line(
            &activity,
            since.elapsed(),
            frame,
            self.width,
        ))
    }

    /// Keep the working row's clock: it starts with the first tick that sees the turn busy, and
    /// redraws when its seconds or its spinner frame change.
    fn tick_working(&mut self) {
        if !self.busy {
            if self.working_since.take().is_some() {
                self.shown_working = None;
                self.dirty = true;
            }
            return;
        }
        let since = *self.working_since.get_or_insert_with(Instant::now);
        let waiting = self.open.is_some();
        let elapsed = since.elapsed();
        let frame = if waiting {
            self.shown_working.map_or(0, |(_, frame)| frame)
        } else {
            view::spinner_frame(elapsed)
        };
        let shown = (elapsed.as_secs(), frame);
        if self.shown_working != Some(shown) {
            self.shown_working = Some(shown);
            self.dirty = true;
        }
    }

    /// Draw the row the cursor sits on, if anything moved since the last draw, and hand the
    /// terminal everything this turn of the loop wrote as one batch.
    fn refresh(&mut self) {
        if self.dirty {
            self.dirty = false;
            let width = self.width;
            let (typed, cursor) = match &self.open {
                Some((_, answer, _)) => (answer.text().to_string(), answer.cursor()),
                None => (self.editor.text().to_string(), self.editor.cursor()),
            };
            let status = self.status_row_line();
            let lead = "> ".to_string();
            let working = self.working_line_now();
            // The images waiting on the next prompt ride above the working row, one chip line
            // each, as the screen's chips ride above its composer.
            let hints: Vec<Line<'static>> = self
                .attachments
                .iter()
                .map(|attachment| {
                    draw::glyph_text_rows(
                        draw::ACT_GLYPH,
                        draw::gray(),
                        &attachment.label,
                        draw::gray(),
                        width,
                    )
                    .into_iter()
                    .next()
                    .unwrap_or_default()
                })
                .collect();
            let above = hints.len() + usize::from(working.is_some());
            let (lines, cursor_row, cursor_at) = composer_lines(
                &typed,
                cursor,
                composer_row_cap().saturating_sub(above).max(1),
            );
            let rows = above + lines.len() + 1;
            self.console.transient(rows, above + cursor_row, |out| {
                draw_composer(
                    out,
                    &lead,
                    &lines,
                    cursor_row,
                    cursor_at,
                    &hints,
                    working.as_ref(),
                    &status,
                    width,
                )
            });
        }
        self.console.flush();
    }

    /// Enter on the composer: send the line to the session, or put it through the slash-command
    /// dispatch the screen's composer uses.
    fn submit(&mut self) {
        let words = self.editor.text().trim().to_string();
        if words.is_empty() && self.attachments.is_empty() {
            return;
        }
        // An image goes only with a prompt (or a skill or MCP invocation): while a turn runs it
        // waits there, and the line and its images stay in the composer, as on the screen.
        if !self.attachments.is_empty() && self.busy && !words.starts_with('/') {
            self.reply(an_image_waits(None));
            self.dirty = true;
            return;
        }
        if !words.is_empty() {
            self.remember(&words);
        }
        self.editor.clear();
        self.console.erase_transient();
        if words.eq_ignore_ascii_case("exit") || words.eq_ignore_ascii_case("quit") {
            self.leaving = true;
            return;
        }
        if words.starts_with('/') {
            self.run_command_line(words);
            return;
        }
        if words.starts_with('!') {
            self.reply("The shell escape (!) is not available in append mode.");
            self.dirty = true;
            return;
        }
        if !self.attachments.is_empty() {
            let attachments: Vec<Attachment> = std::mem::take(&mut self.attachments);
            if !words.is_empty() {
                self.push_prompt(words.clone(), None, None, true, RanUnder::Pending);
            }
            for attachment in &attachments {
                self.launch
                    .transcript
                    .push(Item::Image(attachment.picture.clone()));
            }
            self.print_entries();
            let parts = if words.is_empty() {
                Vec::new()
            } else {
                vec![meka_base::conversation::ContentBlock::Text {
                    text: words,
                    provider_fields: None,
                }]
            };
            let images = attachments
                .iter()
                .map(|attachment| attachment.source.clone())
                .collect();
            match meka_runtime::handle::TurnInput::sent(parts, images) {
                Ok(input) => self.held.start(Typed::Images(input)),
                Err(empty) => self.print_item(Item::Error(empty.to_string())),
            }
            self.dirty = true;
            return;
        }
        if self.busy {
            self.held.enqueue(self.launch.send_class, words);
        } else {
            self.push_prompt(words.clone(), None, None, true, RanUnder::Pending);
            self.print_entries();
            self.held.start(Typed::Words(words));
        }
        self.dirty = true;
    }

    /// Put a slash command through the same dispatch the screen's composer uses. Images waiting
    /// beside the line ride a skill or MCP invocation, as on the screen; another command takes
    /// none, and the images stay for the next prompt either way the refusal goes.
    fn run_command_line(&mut self, line: String) {
        let routed = if self.attachments.is_empty() {
            None
        } else {
            match commands::with_images(&line, Vec::new()) {
                commands::WithImages::Invocation(command) => Some(command),
                commands::WithImages::TakesNone => {
                    self.reply(
                        "An image goes with a prompt, a skill or an MCP prompt; send this \
                         command without it",
                    );
                    return;
                }
                commands::WithImages::Unknown => {
                    self.reply(commands::unknown_command_message(&line));
                    return;
                }
            }
        };
        let images: Vec<meka_base::image::ImageSource> = self
            .attachments
            .drain(..)
            .map(|attachment| attachment.source)
            .collect();
        let command = match routed {
            Some(SlashCommand::SkillInvoke { name, extra, .. }) => SlashCommand::SkillInvoke {
                name,
                extra,
                images,
            },
            Some(SlashCommand::McpPrompt {
                server,
                prompt,
                args,
                ..
            }) => SlashCommand::McpPrompt {
                server,
                prompt,
                args,
                images,
            },
            Some(command) => command,
            None => match commands::parse_slash_command(&line) {
                Some(command) => command,
                None => {
                    self.reply(commands::unknown_command_message(&line));
                    return;
                }
            },
        };
        match command.answered_by() {
            Answerer::Screen => self.answer_locally(command),
            Answerer::Host if self.busy => self.reply(SlashCommand::busy_refusal(&line)),
            Answerer::Host => self.ask_command(command, line),
        }
    }

    /// A command the holder answers, awaited off the composer's task.
    fn ask_command(&mut self, command: SlashCommand, line: String) {
        let runtime = self.held.runtime().clone();
        match command {
            SlashCommand::Resume(Some(value)) => self.held.switch(SwitchTo::Resume(value)),
            SlashCommand::Fork => self.held.switch(SwitchTo::Fork),
            SlashCommand::SkillInvoke {
                name,
                extra,
                images,
            } => self
                .held
                .invoke(line, commands::render_skill(runtime, name, extra, images)),
            SlashCommand::McpPrompt {
                server,
                prompt,
                args,
                images,
            } => self.held.invoke(
                line,
                commands::render_mcp_prompt(runtime, server, prompt, args, images),
            ),
            command => {
                let asking = Asking {
                    runtime,
                    session: self.held.session().clone(),
                    sender: self.launch.sender.clone(),
                    launch_cwd: self.launch.launch_cwd.clone(),
                    directory: self.directory(),
                };
                self.held.answer(commands::answer(command, asking));
            }
        }
    }

    /// The commands the composer answers on its own, answered in rows.
    fn answer_locally(&mut self, command: SlashCommand) {
        match command {
            SlashCommand::Exit => self.leaving = true,
            SlashCommand::Log => self.print_log_ring(),
            SlashCommand::Help => {
                let table = commands::help_text();
                let table = table
                    .split_once("\n  Shortcuts:")
                    .map_or(table.as_str(), |(table, _)| table.trim_end());
                self.reply(format!(
                    "{table}\n\n  Keys here:\n\
                     \x20   Up/Down   Walk what you sent before\n\
                     \x20   Ctrl+A/E  The start and the end of the line\n\
                     \x20   Ctrl+K/U  Cut to the end, cut to the start\n\
                     \x20   Ctrl+W    Cut the word behind the cursor\n\
                     \x20   Enter     Send\n\
                     \x20   Alt+Enter A line break (Ctrl+J; Shift+Enter on a kitty-protocol terminal)\n\
                     \x20   Esc, Ctrl+C Stop the turn, then background work, then leave\n\
                     \x20   Ctrl+D    Leave, on the empty composer of an idle run"
                ));
            }
            SlashCommand::Session => self.reply(match self.record.id() {
                Some(id) => format!("Current session: {id}"),
                None => "No active session yet.".to_string(),
            }),
            SlashCommand::Resume(None) => self.reply(
                "The session picker is not available in append mode; pass an argument: /resume <session>.",
            ),
            SlashCommand::Project(commands::ProjectVerb::Picker) => self.reply(
                "The project picker is not available in append mode; pass an argument: /project [open <name>|close].",
            ),
            SlashCommand::Profile(None) => {
                self.reply(format!("Profile: {}", self.record.settings.profile));
            }
            SlashCommand::Shell(None) => self.reply(format!(
                "Shell: {}. `/shell <shell>` changes it",
                self.record.settings.shell
            )),
            SlashCommand::Shell(Some(name)) => match name.parse::<meka_base::config::SessionShell>() {
                Ok(shell) => self.change(
                    SettingChange::Shell(shell),
                    Some(format!("Shell set to: {shell}")),
                ),
                Err(error) => self.reply(error),
            },
            SlashCommand::Permission(None) => self.reply(format!(
                "Permission level: {}. `/permission <level>` changes it.",
                self.record.settings.level
            )),
            SlashCommand::Permission(Some(level)) => match level.parse::<Permission>() {
                Ok(level) => self.change(
                    SettingChange::Level(level),
                    Some(format!("Permission level set to: {level}")),
                ),
                Err(error) => self.reply(error),
            },
            SlashCommand::Approvals(argument) => match argument.as_deref().map(str::trim) {
                None | Some("") => self.reply(format!(
                    "Approvals: {}",
                    if self.record.settings.approvals {
                        "on"
                    } else {
                        "off"
                    }
                )),
                Some(word @ ("on" | "off")) => self.change(
                    SettingChange::Approvals(word == "on"),
                    Some(format!("Approvals set to: {word}")),
                ),
                Some(other) => self.reply(format!(
                    "'{other}' is not a setting: `/approvals` takes on or off"
                )),
            },
            _ => self.reply(
                "That command needs the screen's panels; append mode takes its argument form. See /help.",
            ),
        }
    }

    /// Change a setting of the session held, answering off the composer's task with the note.
    fn change(&mut self, change: SettingChange, note: Option<String>) {
        let changed = self.held.session().set(change);
        let sender = self.launch.sender.clone();
        tokio::spawn(async move {
            let posted = match changed.await {
                Ok(_) => note.map(|note| Posted::Item(Box::new(Item::note(note)))),
                Err(error) => super::held::refusal(&error, "").map(Posted::Reply),
            };
            if let Some(posted) = posted {
                channel::send(&sender, UiEvent::Posted(posted));
            }
        });
    }

    /// The rows `/log` prints back: what the run has kept of what was written to its log.
    fn print_log_ring(&mut self) {
        if self.log_ring.is_empty() {
            self.reply("No log lines yet.");
            return;
        }
        let lines: Vec<String> = self
            .log_ring
            .iter()
            .map(|line| {
                format!(
                    "{} {:>5} {}: {}",
                    text::format_timestamp(line.at, text::Precision::Seconds),
                    line.level,
                    line.target,
                    line.message
                )
            })
            .collect();
        self.reply(lines.join("\n"));
    }

    /// Shift+Tab walks the permission level, as it does on the screen.
    fn cycle_permission(&mut self) {
        let current = self
            .held
            .session()
            .live()
            .settings
            .map_or(self.record.settings.level, |settings| settings.level);
        let levels = self.held.runtime().installation().levels();
        let level = SharedPermission::new(current, levels.enabled).cycle();
        self.change(
            SettingChange::Level(level),
            Some(format!("Permission level set to: {level}")),
        );
    }

    /// Tab: a single match fills in the word, several share a prefix, otherwise the matches are
    /// listed in the scrollback.
    fn complete_line(&mut self) {
        let line = self.editor.text().to_string();
        if line.starts_with("/skill") {
            let names: Vec<String> =
                meka_base::skills::discover_skills_in_roots(&self.launch.skill_roots)
                    .skills
                    .iter()
                    .map(|skill| skill.name.clone())
                    .collect();
            if let Ok(mut held) = self.launch.completer.skill_names.write() {
                *held = names;
            }
        }
        let directory = self.directory();
        let rows = self
            .launch
            .completer
            .suggestions(&line, self.editor.cursor(), &directory);
        let Some(first) = rows.first() else {
            return;
        };
        let (start, end) = (first.start, first.end);
        if let [only] = rows.as_slice() {
            let mut value = only.value.clone();
            if only.append_whitespace && !line.get(end..).unwrap_or_default().starts_with(' ') {
                value.push(' ');
            }
            self.editor.replace_range(start..end, &value);
            return;
        }
        let typed = line.get(start..end).unwrap_or_default();
        let shared = common_prefix(rows.iter().map(|row| row.value.as_str()));
        if shared.len() > typed.len() {
            self.editor.replace_range(start..end, &shared);
            return;
        }
        let listing: Vec<String> = rows
            .iter()
            .map(|row| match &row.description {
                Some(description) => format!("{}  {description}", row.value),
                None => row.value.clone(),
            })
            .collect();
        self.reply(listing.join("\n"));
        self.dirty = true;
    }

    /// Remember a line sent, so Up walks to it: the newest one is not repeated.
    fn remember(&mut self, words: &str) {
        if self.recall_entries.last().map(String::as_str) == Some(words) {
            return;
        }
        self.recall_entries.push(words.to_string());
        if self.recall_entries.len() > RECALL_WALK_ENTRIES {
            self.recall_entries.remove(0);
        }
        if let Some(recall) = &self.launch.recall
            && let Err(error) = recall.append(words)
        {
            tracing::debug!("failed to remember the line: {error}");
        }
    }

    /// Ctrl+C, Esc and a signal: the screen's interruption ladder.
    fn press(&mut self, signaled: bool) {
        let climbed = self.held.press();
        if climbed.is_empty() {
            self.presses.push_back(signaled);
            return;
        }
        let waiting = (climbed.len() > 1).then(|| self.presses.pop_front().unwrap_or(false));
        for (rung, signaled) in climbed
            .into_iter()
            .zip(waiting.into_iter().chain([signaled]))
        {
            self.climb_to(rung, signaled);
        }
    }

    /// What a press's stop found, as the holder hands it back.
    fn climb(&mut self, found: Option<Uuid>) {
        // A stop of the turn that asked takes its question off the composer.
        if let Some(stopped) = found {
            let withdraw = self
                .open
                .as_ref()
                .is_some_and(|(question, ..)| question.turn() == Some(stopped));
            if withdraw && let Some((question, ..)) = self.open.take() {
                question.withdraw(self.held);
                self.reply(QUESTION_WITHDRAWN_HINT);
            }
        }
        if let Some(rung) = self.held.stopped(found) {
            let signaled = self.presses.pop_front().unwrap_or(false);
            self.climb_to(rung, signaled);
        }
    }

    fn climb_to(&mut self, rung: Escalation, signaled: bool) {
        match rung {
            Escalation::CancelTurn if !signaled => {
                self.withdraw_questions();
            }
            Escalation::CancelTurn | Escalation::CancelBackgroundTasks => {}
            Escalation::Leave => self.leaving = true,
        }
        self.dirty = true;
    }

    /// A hangup or a termination ends the run.
    fn hang_up(&mut self) {
        self.held.hear(Interruption::Signal);
        self.leaving = true;
    }

    /// A key on the composer or the open question's answer line.
    fn handle_key(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if self.open.is_some() {
            self.handle_question_key(key);
            self.dirty = true;
            return;
        }
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        // Ctrl+P and Ctrl+N walk the recall entries as a shell's do.
        if control && matches!(key.code, KeyCode::Char('p' | 'n')) {
            let entries = self.recall_entries.clone();
            if matches!(key.code, KeyCode::Char('p')) {
                self.editor.previous(&entries);
            } else {
                self.editor.next();
            }
            self.dirty = true;
            return;
        }
        let state = ComposerState {
            empty: self.editor.is_empty(),
            at_first_row: true,
            at_last_row: true,
            walking: false,
            cursor: false,
            busy: self.busy,
        };
        let action = action_for(&key, Focus::Composer, state);
        match action {
            Action::Submit => self.submit(),
            Action::Newline => self.editor.insert('\n'),
            Action::Interrupt => self.press(false),
            Action::Leave => self.leaving = true,
            Action::Escape => {}
            Action::CyclePermission => self.cycle_permission(),
            Action::Complete => self.complete_line(),
            Action::RecallPrevious => self.editor.previous(&self.recall_entries.clone()),
            Action::RecallNext => self.editor.next(),
            Action::Redraw => {}
            Action::Edit => {
                if !self.editor.readline(&key)
                    && let KeyCode::Char(character) = key.code
                    && !control
                    && !alt
                {
                    self.editor.insert(character);
                }
            }
            Action::RecallSearch
            | Action::PasteImage
            | Action::PickPrevious
            | Action::PickNext
            | Action::ScrollUp
            | Action::ScrollDown
            | Action::ScrollTop
            | Action::ScrollBottom
            | Action::CursorPrevious
            | Action::CursorNext
            | Action::ToggleItem
            | Action::ToggleThinking
            | Action::ToggleTools
            | Action::CycleSendClass => {}
        }
        self.dirty = true;
    }

    /// A question's answer line reads one line; Esc withdraws, Ctrl+C takes the ladder.
    fn handle_question_key(&mut self, key: KeyEvent) {
        let Some((question, mut answer, opened)) = self.open.take() else {
            return;
        };
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        if control && matches!(key.code, KeyCode::Char('c')) {
            self.open = Some((question, answer, opened));
            self.press(false);
            return;
        }
        if key.code == KeyCode::Esc {
            question.withdraw(self.held);
            self.reply(QUESTION_WITHDRAWN_HINT);
            return;
        }
        if opened.elapsed() < QUESTION_GRACE {
            // Text typed into the answer line is not an answer: like the screen's question
            // focus, it goes in during the grace and can be taken back, where a key
            // swallowed here would be gone. Only the keys that answer wait.
            let state = ComposerState {
                empty: answer.is_empty(),
                at_first_row: true,
                at_last_row: true,
                walking: false,
                cursor: false,
                busy: false,
            };
            if action_for(&key, Focus::Question, state) == Action::Edit
                && !answer.readline(&key)
                && let KeyCode::Char(character) = key.code
                && !control
                && !alt
            {
                answer.insert(character);
            }
            self.open = Some((question, answer, opened));
            return;
        }
        match key.code {
            KeyCode::Enter => {
                self.open = Some((question, answer, opened));
                self.answer_open();
                return;
            }
            KeyCode::Char(character) if !control && !alt => answer.insert(character),
            _ => {
                answer.readline(&key);
            }
        }
        self.open = Some((question, answer, opened));
    }

    /// A paste: text for the composer with its line breaks kept, or for a question's answer line,
    /// which reads one line, with them as spaces. Nothing is sent until Enter.
    fn handle_paste(&mut self, pasted: &str) {
        match &mut self.open {
            Some((_, answer, _opened)) => {
                // A paste is text for the answer line like typed text: it shows in the line
                // and is taken nowhere until Enter, grace or no grace.
                answer.insert_paste(pasted, false);
            }
            None => match screen::pasted_image_path(pasted) {
                // A single path to an image file attaches the file, as it does on the screen:
                // a drag from a file manager lands as the path.
                Some(path) => self.attach_pasted_image(path),
                None => self.editor.insert_paste(pasted, true),
            },
        }
        self.dirty = true;
    }

    /// Attach the image at `path` to the next prompt, through the same door the screen's chip
    /// takes, so the limits and the format rules are one set. Read here rather than off the
    /// composer's thread: the append renderer's lines are short, and a paste-sized file is read
    /// between keys whatever it costs.
    fn attach_pasted_image(&mut self, path: PathBuf) {
        if let Err(refusal) = self.record.refuse_images(1) {
            self.reply(refusal.to_string());
            return;
        }
        let label = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let attached = std::fs::read(&path)
            .map_err(|error| format!("Cannot read '{}': {error}", path.display()))
            .and_then(|bytes| {
                meka_base::image::prepare_image_source(
                    meka_base::image::classify_bytes(&bytes),
                    &bytes,
                )
                .map(|source| Attachment {
                    source,
                    label: label.clone(),
                    picture: draw::Picture::from_bytes(&bytes),
                })
                .map_err(|error| format!("Cannot attach the image: {error}"))
            });
        match attached {
            Ok(attachment) => self.attachments.push(attachment),
            Err(error) => self.reply(error),
        }
    }

    fn resize(&mut self, columns: u16) {
        self.width = usize::from(columns).max(MIN_OUTPUT_WIDTH);
        self.console.set_width(self.width);
        self.dirty = true;
    }

    /// What every tick is for: log lines, the next question, the working row's clock and the rows
    /// the cursor sits on.
    fn tick(&mut self) {
        self.drain_logs();
        self.open_question();
        self.tick_working();
        self.refresh();
    }

    /// Log lines the user's own filter shows print beside the conversation, one row each. Every
    /// line goes into the ring whether it printed or not, so `/log` has the wider filter's lines
    /// too.
    fn drain_logs(&mut self) {
        let width = self.width;
        let padding = self.launch.transcript.prompt_padding();
        let directory = self.directory();
        let mut rows = Vec::new();
        while let Some(line) = self.launch.logs.try_recv() {
            if line.shown {
                let entry = Entry {
                    id: 0,
                    item: log_item(line.clone()),
                    expanded: false,
                    revision: 0,
                    compaction: None,
                    left_to_replay: false,
                };
                rows.extend(draw::lines_to_ansi(&entry_rows(
                    &entry, width, &directory, padding,
                )));
            }
            self.log_ring.push_back(line);
            while self.log_ring.len() > LOG_RING_LINES {
                self.log_ring.pop_front();
            }
        }
        if !rows.is_empty() {
            self.console.log(&rows);
            self.dirty = true;
        }
    }
}

/// Read keys and session events until the user leaves, printing rows as they come.
pub(crate) async fn run_append(
    launch: ScreenLaunch,
    held: &mut Held,
    interruptions: &mut Interruptions,
) -> anyhow::Result<()> {
    let raw = RawMode::enter()?;
    let mut state = Append::new(launch, held);
    state.open();
    state.refresh();
    #[cfg(windows)]
    let mut events = super::vt_input::RawVtSource::new();
    #[cfg(not(windows))]
    let mut events = crossterm::event::EventStream::new();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while !state.leaving {
        tokio::select! {
            event = events.next() => match event {
                Some(Ok(Event::Key(key))) => state.handle_key(key),
                Some(Ok(Event::Paste(pasted))) => state.handle_paste(&pasted),
                Some(Ok(Event::Resize(columns, _))) => state.resize(columns),
                Some(Ok(_)) => {}
                Some(Err(error)) => {
                    tracing::warn!("failed to read the terminal: {error}");
                    state.hang_up();
                }
                None => state.hang_up(),
            },
            heard = interruptions.next() => match heard {
                Interruption::Press => state.press(true),
                Interruption::Signal => state.hang_up(),
            },
            event = state.launch.ui_receiver.recv() => match event {
                Some(event) => state.handle_ui(event),
                None => state.leaving = true,
            },
            _ = tick.tick() => state.tick(),
        }
        state.refresh();
    }
    state.console.finish();
    drop(raw);
    Ok(())
}

/// The line being typed at the prompt: the text, where in it the cursor is, and the walk through
/// what was sent before.
#[derive(Default)]
struct LineEditor {
    text: String,
    cursor: usize,
    walk: Option<Walk>,
    /// What the last cut took, for `Ctrl+Y`. The editor's own, never the system clipboard.
    killed: String,
    /// The lines before each edit, newest last, for `Ctrl+_` and `Ctrl+Z`.
    undo: Vec<(String, usize)>,
    /// The last edit was a typed character, so the next one joins its undo step.
    typing: bool,
}

/// One walk up through the recall entries: what was being typed when it began, and where in the
/// entries it now stands. `index == entries.len()` is the draft again.
struct Walk {
    draft: String,
    entries: Vec<String>,
    index: usize,
}

impl LineEditor {
    fn text(&self) -> &str {
        &self.text
    }

    fn cursor(&self) -> usize {
        self.cursor
    }

    fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
        self.walk = None;
        self.undo.clear();
        self.typing = false;
    }

    /// Keep the line as it stands before an edit, so undo can return to it. A run of typed
    /// characters is one step, as in a shell.
    fn record(&mut self, typing: bool) {
        if !(typing && self.typing) {
            self.undo.push((self.text.clone(), self.cursor));
        }
        self.typing = typing;
        self.walk = None;
    }

    fn insert(&mut self, ch: char) {
        self.record(true);
        self.text.insert(self.cursor, ch);
        self.cursor += ch.len_utf8();
    }

    /// A paste at the cursor. A line break is kept as the `\n` it is when `multiline`, so the
    /// prompt is sent as pasted; a one-line field takes it as a space. A terminal pastes the
    /// carriage return Enter sends, and a tab or any other control character is not text.
    fn insert_paste(&mut self, pasted: &str, multiline: bool) {
        let unified = pasted.replace("\r\n", "\n").replace('\r', "\n");
        let text: String = unified
            .chars()
            .filter_map(|ch| match ch {
                '\n' if multiline => Some('\n'),
                '\n' | '\t' => Some(' '),
                ch if ch.is_control() => None,
                ch => Some(ch),
            })
            .collect();
        self.record(false);
        self.text.insert_str(self.cursor, &text);
        self.cursor += text.len();
    }

    fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        self.record(false);
        let step = self.text[..self.cursor]
            .chars()
            .next_back()
            .map_or(0, char::len_utf8);
        self.cursor -= step;
        self.text.remove(self.cursor);
    }

    fn delete(&mut self) {
        if self.cursor < self.text.len() {
            self.record(false);
            self.text.remove(self.cursor);
        }
    }

    fn left(&mut self) {
        self.typing = false;
        self.cursor = self.text[..self.cursor]
            .chars()
            .next_back()
            .map_or(self.cursor, |ch| self.cursor - ch.len_utf8());
    }

    fn right(&mut self) {
        self.typing = false;
        self.cursor = self.text[self.cursor..]
            .chars()
            .next()
            .map_or(self.cursor, |ch| self.cursor + ch.len_utf8());
    }

    fn home(&mut self) {
        self.typing = false;
        self.cursor = 0;
    }

    fn end(&mut self) {
        self.typing = false;
        self.cursor = self.text.len();
    }

    /// Where the word behind `from` starts: past the spaces, then the word, or the punctuation
    /// when it is all there is.
    fn word_start(&self, from: usize) -> usize {
        let trimmed = self.text[..from].trim_end_matches(char::is_whitespace);
        let word = trimmed.trim_end_matches(is_word_char);
        if word.len() < trimmed.len() {
            return word.len();
        }
        trimmed.trim_end_matches(is_punctuation).len()
    }

    /// Where the word ahead of `from` ends, the mirror of [`Self::word_start`].
    fn word_end(&self, from: usize) -> usize {
        let after = self.text[from..].trim_start_matches(char::is_whitespace);
        let word = after.trim_start_matches(is_word_char);
        let rest = if word.len() < after.len() {
            word
        } else {
            after.trim_start_matches(is_punctuation)
        };
        self.text.len() - rest.len()
    }

    fn word_left(&mut self) {
        self.typing = false;
        self.cursor = self.word_start(self.cursor);
    }

    fn word_right(&mut self) {
        self.typing = false;
        self.cursor = self.word_end(self.cursor);
    }

    /// Cut `range` out of the line and keep it for [`Self::yank`].
    /// Replace `range` with `value` as one undo step, leaving the cursor after it.
    fn replace_range(&mut self, range: std::ops::Range<usize>, value: &str) {
        if self.text.get(range.clone()).is_none() {
            return;
        }
        self.record(false);
        self.text.replace_range(range.clone(), value);
        self.cursor = range.start + value.len();
    }

    fn cut(&mut self, range: std::ops::Range<usize>) {
        if range.is_empty() {
            return;
        }
        self.record(false);
        self.killed = self.text[range.clone()].to_string();
        self.cursor = range.start;
        self.text.replace_range(range, "");
    }

    fn kill_to_end(&mut self) {
        self.cut(self.cursor..self.text.len());
    }

    fn kill_to_start(&mut self) {
        self.cut(0..self.cursor);
    }

    /// The word behind the cursor: the spaces before it, then the word itself.
    fn kill_word_back(&mut self) {
        self.cut(self.word_start(self.cursor)..self.cursor);
    }

    /// The word ahead of the cursor: the spaces before it, then the word itself.
    fn kill_word_forward(&mut self) {
        self.cut(self.cursor..self.word_end(self.cursor));
    }

    /// Put back what the last cut took.
    fn yank(&mut self) {
        if self.killed.is_empty() {
            return;
        }
        self.record(false);
        let killed = std::mem::take(&mut self.killed);
        self.text.insert_str(self.cursor, &killed);
        self.cursor += killed.len();
        self.killed = killed;
    }

    /// Take back the last edit.
    fn undo(&mut self) {
        if let Some((text, cursor)) = self.undo.pop() {
            self.text = text;
            self.cursor = cursor;
            self.typing = false;
            self.walk = None;
        }
    }

    /// The editing keys every shell answers to, shared by the composer and a question's answer
    /// line. Returns whether the key was one of them. Enter, the recall walk and the keys that
    /// mean something to the run itself (Ctrl+C, Ctrl+D) are the caller's.
    fn readline(&mut self, key: &KeyEvent) -> bool {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match (key.code, control, alt) {
            (KeyCode::Char('a'), true, _) | (KeyCode::Home, ..) => self.home(),
            (KeyCode::Char('e'), true, _) | (KeyCode::End, ..) => self.end(),
            (KeyCode::Char('f'), false, true)
            | (KeyCode::Right, true, _)
            | (KeyCode::Right, _, true) => {
                self.word_right();
            }
            (KeyCode::Char('b'), false, true)
            | (KeyCode::Left, true, _)
            | (KeyCode::Left, _, true) => {
                self.word_left();
            }
            (KeyCode::Char('f'), true, _) | (KeyCode::Right, ..) => self.right(),
            (KeyCode::Char('b'), true, _) | (KeyCode::Left, ..) => self.left(),
            (KeyCode::Char('k'), true, _) => self.kill_to_end(),
            (KeyCode::Char('u'), true, _) => self.kill_to_start(),
            (KeyCode::Char('w'), true, _) | (KeyCode::Backspace, _, true) => self.kill_word_back(),
            (KeyCode::Char('d'), false, true) => self.kill_word_forward(),
            (KeyCode::Char('d'), true, _) | (KeyCode::Delete, ..) => self.delete(),
            (KeyCode::Char('h'), true, _) | (KeyCode::Backspace, ..) => self.backspace(),
            (KeyCode::Char('y'), true, _) => self.yank(),
            (KeyCode::Char('_' | 'z'), true, _) => self.undo(),
            _ => return false,
        }
        true
    }

    /// The line sent before this one. The first call opens a walk with `entries`, oldest first.
    fn previous(&mut self, entries: &[String]) {
        if entries.is_empty() && self.walk.is_none() {
            return;
        }
        let draft = self.text.clone();
        let walk = self.walk.get_or_insert_with(|| Walk {
            draft,
            entries: entries.to_vec(),
            index: entries.len(),
        });
        if walk.index > 0 {
            walk.index -= 1;
            self.text = walk.entries.get(walk.index).cloned().unwrap_or_default();
            self.cursor = self.text.len();
        }
    }

    /// Back toward the draft, past what was sent before. The draft itself is what the walk ends
    /// on; the walk stays open so the next [`Self::previous`] picks up where this left off.
    fn next(&mut self) {
        let Some(walk) = &mut self.walk else {
            return;
        };
        if walk.index < walk.entries.len() {
            walk.index += 1;
            self.text = if walk.index == walk.entries.len() {
                walk.draft.clone()
            } else {
                walk.entries.get(walk.index).cloned().unwrap_or_default()
            };
            self.cursor = self.text.len();
        }
    }
}

/// Where a word stops: a space, or a letter's edge against punctuation.
/// The longest prefix every value starts with, cut at a character boundary.
fn common_prefix<'a>(mut values: impl Iterator<Item = &'a str>) -> String {
    let Some(first) = values.next() else {
        return String::new();
    };
    let mut shared = first.to_string();
    for value in values {
        let len = shared
            .chars()
            .zip(value.chars())
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a.len_utf8())
            .sum::<usize>();
        shared.truncate(len);
    }
    shared
}

fn is_word_break(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '/' | '\\' | ':' | ',' | '.')
}

fn is_word_char(ch: char) -> bool {
    !is_word_break(ch)
}

/// A word break that is not a space: what a word motion crosses when no word is in reach.
fn is_punctuation(ch: char) -> bool {
    is_word_break(ch) && !ch.is_whitespace()
}

/// Where the cursor belongs on the row `lead` and `text` draw: the visible slice of `text`,
/// scrolled so the cursor is in it, and the column the cursor sits in.
fn fit_input(lead_cols: usize, text: &str, cursor: usize, width: usize) -> (String, usize) {
    let cut = cursor.min(text.len());
    let before = &text[..cut];
    let after = &text[cut..];
    let budget = width.saturating_sub(lead_cols).max(1);
    if text::display_width(text) <= budget {
        return (text.to_string(), text::display_width(before));
    }
    // The cursor is kept one column off the right edge: the tail of what is typed before it fits
    // to there, and what follows fills the rest of the row.
    let mut shown_before = String::new();
    let mut used = 0;
    for ch in before.chars().rev() {
        let wide = text::display_width(&ch.to_string());
        if used + wide > budget.saturating_sub(1) {
            break;
        }
        shown_before.insert(0, ch);
        used += wide;
    }
    let mut shown_after = String::new();
    for ch in after.chars() {
        let wide = text::display_width(&ch.to_string());
        if used + wide > budget {
            break;
        }
        shown_after.push(ch);
        used += wide;
    }
    let cursor_col = text::display_width(&shown_before);
    (format!("{shown_before}{shown_after}"), cursor_col)
}

/// The rows the composer's input takes for `text` when it shows at most `max` of them: each line
/// of the text on a row of its own, and the window of those rows that holds the cursor. Returns
/// the window's lines, the cursor's row within it, and the cursor's byte offset in its line.
fn composer_lines(text: &str, cursor: usize, max: usize) -> (Vec<&str>, usize, usize) {
    let cut = cursor.min(text.len());
    let lines: Vec<&str> = text.split('\n').collect();
    let line = text[..cut].matches('\n').count();
    let line_start = text[..cut].rfind('\n').map_or(0, |at| at + 1);
    let size = max.max(1).min(lines.len());
    // The window ends on the cursor's line when the text runs past it, so the line typed on is
    // always in view; the lines above it are what gives way.
    let start = (line + 1).saturating_sub(size);
    let window: Vec<&str> = lines.iter().skip(start).take(size).copied().collect();
    (window, line - start, cut - line_start)
}

/// How many input rows the composer may take: the terminal's rows less the status row under the
/// input and the row above the block, so the block always fits on the screen.
fn composer_row_cap() -> usize {
    let rows = crossterm::terminal::size().map_or(24, |(_, rows)| usize::from(rows));
    rows.saturating_sub(2).max(1)
}

/// The composer block the cursor sits on: the input rows (`lead` on the first, then the text
/// typed after it, one row per line, with the cursor where it was left) and the screen's status
/// row under them. The rows are transient chrome the console rewrites in place and erases whole,
/// so each row is cut to the terminal's columns rather than allowed to wrap. The bytes are queued
/// into the console's buffer, leaving for the terminal with the prints around them. Returns
/// whether anything was drawn.
#[allow(
    clippy::too_many_arguments,
    reason = "the parts of one transient block; a struct of the same seven fields would say no more"
)]
fn draw_composer(
    out: &mut Vec<u8>,
    lead: &str,
    lines: &[&str],
    cursor_row: usize,
    cursor_at: usize,
    hints: &[Line<'_>],
    working: Option<&Line<'_>>,
    status: &Line<'_>,
    width: usize,
) -> bool {
    let lead_cols = text::display_width(lead);
    let pad = " ".repeat(lead_cols);
    let mut column = lead_cols;
    let mut done = crossterm::queue!(out, crossterm::cursor::MoveToColumn(0));
    // The chip lines of the images waiting on the next prompt sit above everything else.
    for line in hints {
        done = done.and_then(|()| {
            crossterm::queue!(
                out,
                crossterm::terminal::Clear(crossterm::terminal::ClearType::UntilNewLine),
                crossterm::style::Print(draw::line_to_ansi(line)),
                crossterm::style::Print("\r\n"),
            )
        });
    }
    // The working row, when the turn runs, sits above the input rows.
    if let Some(line) = working {
        done = done.and_then(|()| {
            crossterm::queue!(
                out,
                crossterm::terminal::Clear(crossterm::terminal::ClearType::UntilNewLine),
                crossterm::style::Print(draw::line_to_ansi(line)),
                crossterm::style::Print("\r\n"),
            )
        });
    }
    for (row, text) in lines.iter().enumerate() {
        if row > 0 {
            done = done.and_then(|()| crossterm::queue!(out, crossterm::style::Print("\r\n")));
        }
        // Only the cursor's row is cut around the cursor; the rows above and below show their
        // start, which is what a line typed earlier has in view.
        let cursor_here = if row == cursor_row { cursor_at } else { 0 };
        let (shown, cursor_col) = fit_input(lead_cols, text, cursor_here, width);
        if row == cursor_row {
            column = lead_cols + cursor_col;
        }
        // The first row carries the lead; the rows under it are indented to the text's column.
        let prefix = if row == 0 { lead } else { pad.as_str() };
        let line = Line::from(vec![
            Span::styled(prefix.to_string(), Style::default().fg(draw::DIM_ON_SHADE)),
            Span::styled(shown, Style::default().fg(draw::WHITE)),
        ]);
        done = done.and_then(|()| {
            crossterm::queue!(
                out,
                crossterm::cursor::MoveToColumn(0),
                crossterm::terminal::Clear(crossterm::terminal::ClearType::UntilNewLine),
                crossterm::style::Print(draw::line_to_ansi(&line)),
            )
        });
    }
    let rows = lines.len();
    let column = u16::try_from(column).unwrap_or(u16::MAX);
    let done = done.and_then(|()| {
        crossterm::queue!(
            out,
            // The status row under the input rows, as the screen keeps it under the composer.
            // The newline scrolls only when the block sits on the terminal's last row and
            // needs room made; a redraw overwrites its rows in place and moves nothing.
            crossterm::style::Print("\r\n"),
            crossterm::terminal::Clear(crossterm::terminal::ClearType::UntilNewLine),
            crossterm::style::Print(fit_status(status, width)),
            // Rows a taller block drew before this one are blank from here down.
            crossterm::terminal::Clear(crossterm::terminal::ClearType::FromCursorDown),
            crossterm::cursor::MoveUp((rows - cursor_row) as u16),
            crossterm::cursor::MoveToColumn(column),
        )
    });
    match done {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!("failed to draw the composer: {error}");
            false
        }
    }
}

/// The status row as bytes to print and forget, cut to the terminal's columns: each span applies
/// its own styles and closes them, and the first span to reach the edge ends the row.
fn fit_status(status: &Line<'_>, width: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for span in &status.spans {
        if used >= width {
            break;
        }
        let content = text::truncate_to_width(span.content.as_ref(), width - used);
        used += text::display_width(&content);
        out.push_str(&draw::line_to_ansi(&Line::from(Span::styled(
            content, span.style,
        ))));
    }
    out
}

/// An answer the approval prompt takes, as the decision behind it.
fn approval_answer(answer: &str) -> Option<ApprovalDecision> {
    match answer.trim().to_ascii_lowercase().as_str() {
        "y" | "allow" => Some(ApprovalDecision::Allow),
        "a" | "always" | "allow for the session" => Some(ApprovalDecision::AllowAlways),
        "n" | "deny" => Some(ApprovalDecision::Deny),
        "never" | "deny for the session" => Some(ApprovalDecision::DenyAlways),
        _ => None,
    }
}

/// An answer the URL consent flow takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UrlAnswer {
    Open,
    Skip,
    Decline,
}

fn url_answer(answer: &str) -> Option<UrlAnswer> {
    match answer.trim().to_ascii_lowercase().as_str() {
        "y" | "open" => Some(UrlAnswer::Open),
        "s" | "skip" => Some(UrlAnswer::Skip),
        "n" | "decline" => Some(UrlAnswer::Decline),
        _ => None,
    }
}

/// The choices line an approval prompt prints, from the screen's own vocabulary.
fn approval_choices() -> String {
    APPROVAL_CHOICES
        .iter()
        .map(|(label, key, _)| match key {
            Some(key) => format!("{label} ({key})"),
            None => (*label).to_string(),
        })
        .collect::<Vec<_>>()
        .join(" / ")
}

/// The choices line a URL consent prompt prints.
fn url_choices() -> String {
    URL_CHOICES
        .iter()
        .map(|(label, key)| match key {
            Some(key) => format!("{label} ({key})"),
            None => (*label).to_string(),
        })
        .collect::<Vec<_>>()
        .join(" / ")
}

/// The rows an approval prompt prints: the call, its args the way a collapsed call shows them,
/// and the answers taken. They print where the screen's copy model puts their text.
fn approval_rows(request: &ApprovalRequest, width: usize) -> Vec<String> {
    let name = one_line(&request.tool_name, 64);
    let mut lines = vec![draw::tool_row(&name, Vec::new(), Vec::new(), width)];
    lines.extend(draw::approval_rows(&name, &request.input, width));
    let inner = width.max(MIN_OUTPUT_WIDTH);
    lines.extend(draw::edge_rows(draw::plain_lines(
        &approval_choices(),
        inner,
        Style::default(),
    )));
    draw::lines_to_ansi(&draw::flush_text_rows(lines))
}

/// The rows a URL consent flow prints: what the server says, the URL it points at, and the
/// answers taken. The mark leads the notice itself, since the gutter's is what the status line it
/// becomes takes as its mark.
fn elicitation_rows(prompt: &ElicitationPrompt, width: usize) -> Vec<String> {
    let inner = width.max(MIN_OUTPUT_WIDTH);
    let notice = format!(
        "{}: {}",
        one_line(&prompt.server_name, 64),
        one_line(&prompt.message, 120)
    );
    let mut lines =
        draw::glyph_text_rows(draw::ACT_GLYPH, draw::gray(), &notice, draw::gray(), width);
    if let ElicitationKind::Url { url, .. } = &prompt.kind {
        lines.extend(draw::edge_rows(draw::plain_lines(url, inner, draw::gray())));
    }
    lines.extend(draw::edge_rows(draw::plain_lines(
        &url_choices(),
        inner,
        Style::default(),
    )));
    draw::lines_to_ansi(&draw::flush_text_rows(lines))
}

/// One entry's rows as the append renderer prints them. The screen's vocabulary is the base, but
/// three shapes are this renderer's own, since printed rows never redraw: a prompt prints as a
/// status line over its words, where the screen keeps the block the composer is; an image prints
/// as its `• image` note rather than the picture the screen draws in one's place; and a compaction
/// prints opened (its row with the headline and departures under it), since no one can open it
/// later. Every shape prints where the screen's copy model puts its text, with what the gutter
/// said kept as status lines.
fn entry_rows(
    entry: &Entry,
    width: usize,
    working_directory: &std::path::Path,
    prompt_padding: PromptPadding,
) -> Vec<Line<'static>> {
    match &entry.item {
        Item::Prompt {
            text,
            class,
            delivered,
            ran_under,
            ..
        } => {
            return prompt_rows(text, *class, *delivered, *ran_under, width);
        }
        Item::Image(_) => {
            let rows =
                draw::glyph_text_rows(draw::ACT_GLYPH, draw::gray(), "image", draw::gray(), width);
            return draw::flush_text_rows(rows);
        }
        _ => {}
    }
    // A compaction prints opened (its row with the headline and departures under it), since no
    // one can open it later.
    let opened;
    let entry = match &entry.item {
        Item::Compaction { .. } => {
            opened = Entry {
                expanded: true,
                ..entry.clone()
            };
            &opened
        }
        _ => entry,
    };
    let (lines, mut copies) = view::entry_rows(entry, width, working_directory, prompt_padding);
    // An item whose rows say nothing about how they copy, copies as text: the copy model's word
    // for every item but the few [`view::entry_rows`] names.
    copies.resize(lines.len(), draw::RowCopy::Text);
    draw::flush_rows(lines.into_iter().zip(copies).collect())
}

/// A prompt as the append renderer prints it: one status line that states in words what the
/// screen's bar down the prompt's edge says in color (the level it ran under and the class it
/// rode in as), then its words at column 0 in the block's gray. The bar copies as nothing; its
/// color goes on the status line's mark, and the gray is a background: a selection keeps the
/// words and leaves the color behind.
fn prompt_rows(
    text: &str,
    class: Option<InboxClass>,
    delivered: bool,
    ran_under: RanUnder,
    width: usize,
) -> Vec<Line<'static>> {
    let inner = width.saturating_sub(draw::RIGHT_MARGIN).max(1);
    // The same gray the screen's prompt block wears, the words in white rather than the terminal's
    // foreground so they stand out of it.
    let block = Style::default()
        .fg(draw::WHITE)
        .bg(input::COMPOSER_BACKGROUND);
    let mut parts = Vec::new();
    if let Some(level) = ran_under_word(ran_under) {
        parts.push(level.to_string());
    }
    if let Some(class) = class_word(class, delivered) {
        parts.push(class);
    }
    let label = if parts.is_empty() {
        "prompt".to_string()
    } else {
        format!("prompt ({})", parts.join(" · "))
    };
    let mut lines = vec![Line::from(vec![
        // The prompt's own mark, the lead it always carried, wearing the bar's color: what ran
        // the prompt, said where a print can say it.
        Span::styled(
            "> ".to_string(),
            Style::default().fg(view::ran_under_color(ran_under)),
        ),
        Span::styled(label, draw::gray()),
    ])];
    for source in text.lines() {
        // The user's own words, sanitized as an answer is: the joiners that build an
        // emoji or a conjunct stay, where the one-row sanitizer for a server's strings
        // would drop them.
        let source = text::expand_tabs(&text::sanitize_stream_text(source));
        for row in text::wrap_to_width(&source, inner, usize::MAX) {
            lines.push(Line::from(Span::styled(row, block)));
        }
    }
    lines
}

/// The level word a prompt's status line states, or none while the log says no level: a turn that
/// has not opened yet, or one written before turns were recorded.
fn ran_under_word(ran_under: RanUnder) -> Option<&'static str> {
    match ran_under {
        RanUnder::Level(level) => Some(level.name()),
        RanUnder::Shell => Some("shell"),
        RanUnder::Unrecorded | RanUnder::Pending => None,
    }
}

/// The class word a prompt's status line states: the class it rode in as, and whether the turn it
/// was aimed at has taken it.
fn class_word(class: Option<InboxClass>, delivered: bool) -> Option<String> {
    let class = class?;
    let word = match class {
        InboxClass::Steer => "steer",
        InboxClass::Followup => "followup",
        InboxClass::Interrupt => "interrupt",
    };
    Some(if delivered {
        word.to_string()
    } else {
        format!("{word}, waiting")
    })
}

/// Raw mode, bracketed paste and, where the terminal speaks it, the kitty keyboard protocol's
/// disambiguated keys: the whole of what the append renderer takes from the terminal, with no
/// alternate screen, no mouse capture and no clipboard. Bracketed paste is what lets a pasted
/// paragraph arrive as one paste rather than as lines each ended by the Enter that sends one; the
/// keyboard protocol is what lets Shift+Enter be told from Enter. Dropped in whatever ends the
/// run, including a panic.
struct RawMode;

/// Whether the keyboard protocol's flags are pushed, which the panic hook has to know to pop.
static KEYBOARD_ENHANCED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Give the terminal back: the keyboard flags popped, bracketed paste off, line editing and echo
/// on. A mode is given back once, so the panic hook and the drop can both call it.
fn restore_terminal() {
    if KEYBOARD_ENHANCED.swap(false, std::sync::atomic::Ordering::SeqCst)
        && let Err(error) = crossterm::execute!(
            std::io::stdout(),
            crossterm::event::PopKeyboardEnhancementFlags
        )
    {
        tracing::debug!("failed to disable the keyboard enhancement: {error}");
    }
    if let Err(error) =
        crossterm::execute!(std::io::stdout(), crossterm::event::DisableBracketedPaste)
    {
        tracing::debug!("failed to disable bracketed paste: {error}");
    }
    if let Err(error) = crossterm::terminal::disable_raw_mode() {
        tracing::debug!("failed to give the terminal back: {error}");
    }
}

impl RawMode {
    fn enter() -> std::io::Result<Self> {
        crossterm::terminal::enable_raw_mode()?;
        if let Err(error) =
            crossterm::execute!(std::io::stdout(), crossterm::event::EnableBracketedPaste)
        {
            tracing::debug!("failed to enable bracketed paste: {error}");
        }
        // Asked for only where the terminal says it speaks the protocol; the legacy codes stay
        // everywhere else, and a terminal that never answers is treated as one that does not.
        // Asked before the event stream exists, which would otherwise read the answer.
        match crossterm::terminal::supports_keyboard_enhancement() {
            Ok(true) => match crossterm::execute!(
                std::io::stdout(),
                crossterm::event::PushKeyboardEnhancementFlags(
                    crossterm::event::KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES
                )
            ) {
                Ok(()) => KEYBOARD_ENHANCED.store(true, std::sync::atomic::Ordering::SeqCst),
                Err(error) => {
                    tracing::debug!("failed to enable the keyboard enhancement: {error}");
                }
            },
            Ok(false) => {}
            Err(error) => {
                tracing::debug!("failed to ask about the keyboard enhancement: {error}");
            }
        }
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal();
            previous(info);
        }));
        Ok(Self)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        restore_terminal();
    }
}

/// The terminal width rows are composed for.
fn output_width() -> usize {
    crossterm::terminal::size()
        .map(|(columns, _)| usize::from(columns))
        .unwrap_or(80)
        .max(MIN_OUTPUT_WIDTH)
}

#[cfg(test)]
mod tests;
