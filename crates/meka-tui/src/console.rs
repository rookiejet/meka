//! The terminal of an append-mode run: the one writer for everything it prints, and the one rule
//! for the space between two things it prints.
//!
//! Every block (an answer paragraph, a tool row, a notice, a turn's closing row) is set off from
//! the one before it by a single blank line, and the first prints flush under the row the prompt
//! was typed on. `RowState` exists because a blank line only makes a gap when the cursor is at
//! column zero: the composer parks the cursor mid-row on purpose, and whatever prints next erases
//! that row first. The blank above an erased row stays where it is, so the row's replacement owes
//! none. A paragraph of a streamed answer is a block like any other, which is what lets the
//! composer park in the gap below one without the next paragraph adding a second gap.
//!
//! The answer is the one block kind that streams: its settled paragraphs print whole, while a
//! thinking block is a collapsed row of its own. Every row is written whole, so the cursor is
//! never left mid-row by a stream.

#![allow(
    clippy::indexing_slicing,
    reason = "the block splitter works in byte offsets into one streamed buffer"
)]

use meka_host::render;

/// What ends a row. A run reads keys in raw mode, which takes the terminal's newline translation
/// with it, so the writer carries the carriage return the cooked terminal used to add.
const EOL: &str = "\r\n";

/// What occupies the row the cursor is sitting on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowState {
    /// Column zero of a row nothing has written to. Anything may print immediately.
    Empty,
    /// In-place rows the writer expects to overwrite or erase: the composer and the status row
    /// under it, the question being asked. Not content, so Meka's own output replaces the block
    /// rather than following it.
    Transient,
}

/// Something that happens to the console, as a value, so the decision it forces can be tested
/// without a terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    /// A `tracing` line is about to print. It takes a row of its own, because the row it would land
    /// on may be a status line about to be erased, and it is not a block, so no blank is spent.
    AnnounceLog,
    /// A block is about to print.
    Block,
    /// An in-place status line is about to be drawn.
    OpenTransient,
    /// Keep the transient line by writing the newline its writer withheld.
    CommitTransient,
    /// Discard the transient line, because something is about to render in its place.
    EraseTransient,
}

/// What has to happen to the current row before anything else prints on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settle {
    Nothing,
    /// End the row, keeping what is on it.
    Terminate,
    /// Blank the row and return to column zero, discarding what is on it.
    Erase,
}

/// Everything an action writes before its own content, and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Emit {
    pub(crate) settle: Settle,
    /// The blank that sets a block off from the one above it.
    pub(crate) separator_blank: bool,
}

/// The console's state, separated from the console so [`step`] can be a pure function of it.
#[derive(Clone, Copy)]
pub(crate) struct State {
    pub(crate) row: RowState,
    /// Whether a block has printed and nothing has yet been set off from it: the next block owes
    /// a blank above. Cleared when the blank is spent on a transient row, which keeps it when the
    /// row is erased, so its replacement does not add a second.
    owes_separator: bool,
}

impl State {
    fn new(row: RowState) -> Self {
        Self {
            row,
            owes_separator: false,
        }
    }
}

/// The whole decision, as a pure function.
///
/// Every blank line an append-mode run prints is the one in [`Emit`], and this is the only place it
/// is decided. Split out from the printing because, in a dispatch that mixes the two, the only way
/// to see a wrong answer is to run a terminal and look at it.
pub(crate) fn step(state: State, action: Action) -> (Emit, State) {
    let mut next = state;
    match action {
        Action::AnnounceLog => {
            let settle = settle_row(&mut next);
            (
                Emit {
                    settle,
                    separator_blank: false,
                },
                next,
            )
        }
        Action::Block => {
            let settle = settle_row(&mut next);
            let separator_blank = state.owes_separator;
            next.owes_separator = true;
            (
                Emit {
                    settle,
                    separator_blank,
                },
                next,
            )
        }
        Action::OpenTransient => {
            // A redraw overwrites its own row, so nothing has to be moved past; the first draw
            // takes the blank the block above is owed, and the row is not a block until it is
            // committed.
            let separator_blank = state.owes_separator;
            next.owes_separator = false;
            next.row = RowState::Transient;
            (
                Emit {
                    settle: Settle::Nothing,
                    separator_blank,
                },
                next,
            )
        }
        Action::CommitTransient => {
            let settle = if state.row == RowState::Transient {
                Settle::Terminate
            } else {
                Settle::Nothing
            };
            next.row = RowState::Empty;
            next.owes_separator = true;
            (
                Emit {
                    settle,
                    separator_blank: false,
                },
                next,
            )
        }
        Action::EraseTransient => {
            let settle = if state.row == RowState::Transient {
                Settle::Erase
            } else {
                Settle::Nothing
            };
            next.row = RowState::Empty;
            (
                Emit {
                    settle,
                    separator_blank: false,
                },
                next,
            )
        }
    }
}

/// Settle the row so the next thing printed starts at column zero of a row of its own.
fn settle_row(next: &mut State) -> Settle {
    let settle = match next.row {
        RowState::Empty => Settle::Nothing,
        RowState::Transient => Settle::Erase,
    };
    next.row = RowState::Empty;
    settle
}

/// A streamed answer in progress: the text that has arrived but not settled into a block yet.
///
/// Markdown is rendered one settled block at a time (a paragraph, a whole table, a closed fence),
/// because rendering the running text would re-wrap what has already printed every time a word
/// lands. A block settles at its blank line; the tail is held back until the block closes and then
/// printed whole. Each settled block is printed as a block of its own, through
/// [`Action::Block`], so the blank between two of them is the one rule and a
/// composer parked in the gap spends it rather than doubling it.
struct TextStream {
    /// Arrived but not yet a settled block.
    buffer: String,
}

impl TextStream {
    fn new() -> Self {
        Self {
            buffer: String::new(),
        }
    }

    /// Take `text` in. The first delta of a stream drops the blank lines an answer opens with, so
    /// its first words are the first words printed.
    fn push(&mut self, text: &str) {
        if self.buffer.is_empty() {
            let trimmed = text.trim_start_matches('\n');
            if !trimmed.is_empty() {
                self.buffer.push_str(trimmed);
            }
        } else {
            self.buffer.push_str(text);
        }
    }

    /// The blocks settled so far, in order, leaving only the one still arriving.
    fn settled(&mut self) -> Vec<String> {
        let mut blocks = Vec::new();
        while let Some(cut) = block_boundary(&self.buffer) {
            let rest = self.buffer.split_off(cut);
            let block = std::mem::take(&mut self.buffer);
            self.buffer = rest.trim_start_matches('\n').to_string();
            if !block.trim().is_empty() {
                blocks.push(block);
            }
        }
        blocks
    }

    /// The block still arriving, for the moment the answer closes.
    fn finish(&mut self) -> Option<String> {
        let tail = std::mem::take(&mut self.buffer);
        (!tail.trim().is_empty()).then_some(tail)
    }

    /// The rows of one block: its markdown rendered at `width` (the width the console composes
    /// at), cut at the gutter the copy model cuts, [`render::tui::flush_rows`] reshaping what the
    /// gutter said.
    fn block_rows(block: &str, width: usize) -> Vec<String> {
        let inner = width.max(render::MIN_OUTPUT_WIDTH);
        let rows = render::tui::markdown_rows(block.trim_end_matches('\n'), inner);
        render::tui::lines_to_ansi(&render::tui::flush_rows(render::tui::edge_copy_rows(rows)))
    }
}

/// Where the first settled block in `buffer` ends, or `None` while it is still arriving.
///
/// A block ends at its blank line, consuming the blank run with it. Inside a fenced code block no
/// blank line ends anything: the fence is one block until it closes. A blank line whose next
/// content continues a block (a list item's sibling, an indented line, a quote) does not split
/// either, because a numbered list renumbers from one per document.
fn block_boundary(buffer: &str) -> Option<usize> {
    let mut offset = 0;
    let mut fenced = false;
    for line in buffer.split_inclusive('\n') {
        offset += line.len();
        if is_fence_line(line) {
            fenced = !fenced;
            continue;
        }
        if fenced || !line.trim().is_empty() {
            continue;
        }
        let rest = &buffer[offset..];
        let blanks = rest.len() - rest.trim_start_matches('\n').len();
        let Some(next) = rest.lines().find(|next| !next.trim().is_empty()) else {
            // The blank line settled the block; whatever arrives after it starts the next one.
            return Some(offset + blanks);
        };
        if continues_block(next) {
            continue;
        }
        return Some(offset + blanks);
    }
    None
}

/// Whether `line` opens or closes a fenced code block.
fn is_fence_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with("```") || trimmed.starts_with("~~~")
}

/// Whether the content after a blank line belongs to the block above it.
fn continues_block(line: &str) -> bool {
    let trimmed = line.trim_start();
    line.starts_with(' ')
        || trimmed.starts_with('>')
        || trimmed.starts_with("- ")
        || trimmed.starts_with("* ")
        || trimmed.starts_with("+ ")
        || trimmed.split_once(". ").is_some_and(|(number, _)| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
        || trimmed.split_once(") ").is_some_and(|(number, _)| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// The single writer for everything an append-mode run prints.
pub(crate) struct Console {
    state: State,
    /// The answer being streamed. Open across consecutive deltas; closed by any other block, and
    /// by the end of the turn.
    stream: Option<TextStream>,
    /// The terminal width rows are composed for. Refreshed on a resize.
    width: usize,
    /// How many rows the open transient block takes: the row the cursor rests on and the chrome
    /// rows drawn under it, which are rewritten in place and erased as one.
    transient_rows: usize,
    /// Which of the transient block's rows the cursor rests on, counted from its top row. A
    /// multi-line composer parks the cursor on the row it is typing in, not on the first.
    transient_cursor_row: usize,
    /// Everything written since the last [`Self::flush`]. Nothing reaches the terminal before it:
    /// an erase and the rows that replace it leave as one write, so the terminal paints one state
    /// rather than the half-drawn ones in between (which read as flicker: the composer's `>`
    /// blinking out and the cursor sitting at column zero until the redraw lands).
    out: Vec<u8>,
}

impl Console {
    pub(crate) fn new(width: usize) -> Self {
        Self {
            state: State::new(RowState::Empty),
            stream: None,
            width: width.max(render::MIN_OUTPUT_WIDTH),
            transient_rows: 1,
            transient_cursor_row: 0,
            out: Vec::new(),
        }
    }

    pub(crate) fn set_width(&mut self, width: usize) {
        self.width = width.max(render::MIN_OUTPUT_WIDTH);
    }

    fn act(&mut self, action: Action) {
        let (emit, next) = step(self.state, action);
        self.state = next;
        match emit.settle {
            Settle::Nothing => {}
            Settle::Terminate => self.put(EOL),
            Settle::Erase => self.erase_block(),
        }
        if emit.separator_blank {
            self.put(EOL);
        }
    }

    /// Queue `text` for the terminal. Nothing reaches it until [`Self::flush`], so a print and the
    /// redraw after it are one write and one paint.
    fn put(&mut self, text: &str) {
        self.out.extend_from_slice(text.as_bytes());
    }

    /// Hand the terminal everything queued since the last flush, as one write, framed by
    /// [`painted_as_one`] so it paints one state. A failure here is logged and otherwise ignored:
    /// the writer is a terminal with nowhere to report to, and the run is about to notice on its
    /// own.
    pub(crate) fn flush(&mut self) {
        if self.out.is_empty() {
            return;
        }
        let batch = std::mem::take(&mut self.out);
        if let Err(error) = render::write_stdout(painted_as_one(&batch)) {
            tracing::warn!("failed to write to the terminal: {error}");
        }
    }

    /// Blank the transient block and park the cursor at its top row, discarding what is on the
    /// rows: what prints next replaces the block. Attributes are reset first: the erase reuses
    /// the current ones, so a stray escape that reached the terminal must not make everything
    /// printed next invisible.
    fn erase_block(&mut self) {
        let rows = self.transient_rows.max(1);
        // The cursor may rest below the block's top row: climb to the top before clearing down.
        self.climb_to_block_top();
        let out = &mut self.out;
        let mut done = crossterm::queue!(
            out,
            crossterm::style::ResetColor,
            crossterm::style::SetAttribute(crossterm::style::Attribute::Reset),
            crossterm::cursor::MoveToColumn(0),
            crossterm::terminal::Clear(crossterm::terminal::ClearType::UntilNewLine),
        );
        for _ in 1..rows {
            if done.is_err() {
                break;
            }
            done = crossterm::queue!(
                out,
                crossterm::cursor::MoveDown(1),
                crossterm::terminal::Clear(crossterm::terminal::ClearType::UntilNewLine),
            );
        }
        if done.is_ok() && rows > 1 {
            done = crossterm::queue!(out, crossterm::cursor::MoveUp((rows - 1) as u16));
        }
        if let Err(error) = done {
            tracing::warn!("failed to clear the row: {error}");
        }
    }

    /// Move the cursor from the row it rests on up to the transient block's top row.
    fn climb_to_block_top(&mut self) {
        let up = self.transient_cursor_row;
        if up == 0 {
            return;
        }
        let out = &mut self.out;
        if let Err(error) = crossterm::queue!(out, crossterm::cursor::MoveUp(up as u16)) {
            tracing::warn!("failed to move to the block's top row: {error}");
        }
    }

    /// Blank the transient block's rows under the one the cursor rests on and return it there,
    /// keeping what is on that row: the chrome under the composer's input row is redrawn and
    /// must not survive into the scrollback when the row is kept.
    fn erase_rows_below(&mut self) {
        let below = self
            .transient_rows
            .saturating_sub(1 + self.transient_cursor_row);
        if below == 0 {
            return;
        }
        let out = &mut self.out;
        let mut done = crossterm::queue!(out, crossterm::cursor::MoveToColumn(0));
        for _ in 0..below {
            if done.is_err() {
                break;
            }
            done = crossterm::queue!(
                out,
                crossterm::cursor::MoveDown(1),
                crossterm::terminal::Clear(crossterm::terminal::ClearType::UntilNewLine),
            );
        }
        if done.is_ok() {
            done = crossterm::queue!(out, crossterm::cursor::MoveUp(below as u16));
        }
        if let Err(error) = done {
            tracing::warn!("failed to clear the rows: {error}");
        }
    }

    /// Begin the run's output, given what is on the row the cursor sits on.
    pub(crate) fn start(&mut self, row: RowState) {
        self.state = State::new(row);
    }

    /// End the output: flush the open block, and erase the transient block left drawn, which is
    /// not content and must not survive into the shell's prompt.
    pub(crate) fn finish(&mut self) {
        self.close_stream();
        self.act(Action::EraseTransient);
        self.flush();
    }

    /// Print log rows beside the conversation: each takes a row of its own, none is a block, and
    /// an open streaming block is not disturbed by chatter. See [`Action::AnnounceLog`].
    pub(crate) fn log(&mut self, rows: &[String]) {
        if rows.is_empty() {
            return;
        }
        self.act(Action::AnnounceLog);
        self.write_rows(rows);
    }

    /// Print a block of rows, one per row. The rows are whole: a caller that wraps at the terminal
    /// width hands over what each row says and nothing else.
    pub(crate) fn block(&mut self, rows: &[String]) {
        if rows.is_empty() {
            return;
        }
        self.close_stream();
        self.act(Action::Block);
        self.write_rows(rows);
    }

    /// A streamed answer's delta. Blocks print as they settle; the tail waits for
    /// [`Self::close_stream`].
    pub(crate) fn text_delta(&mut self, text: &str) {
        let sanitized = meka_base::text::sanitize_stream_text(text);
        if sanitized.is_empty() {
            return;
        }
        let width = self.width;
        let stream = self.stream.get_or_insert_with(TextStream::new);
        stream.push(&sanitized);
        let blocks = stream.settled();
        for block in blocks {
            self.act(Action::Block);
            let rows = TextStream::block_rows(&block, width);
            self.write_rows(&rows);
        }
    }

    /// Flush the block still arriving, so block types don't interleave.
    pub(crate) fn close_stream(&mut self) {
        let Some(mut stream) = self.stream.take() else {
            return;
        };
        if let Some(tail) = stream.finish() {
            self.act(Action::Block);
            let rows = TextStream::block_rows(&tail, self.width);
            self.write_rows(&rows);
        }
    }

    fn write_rows(&mut self, rows: &[String]) {
        for row in rows {
            self.put(row);
            self.put(EOL);
        }
    }

    /// Draw an in-place block of `rows` rows, returning whether anything reached the terminal.
    /// The draw writes the rows downward from the row the cursor is on, which is the block's top
    /// row, and leaves the cursor on its row `cursor_row`, counted from the top; a redraw
    /// overwrites its own rows and moves nothing past them. The draw queues its bytes into the
    /// console's buffer (the same one the prints use), so the two leave for the terminal together
    /// on [`Self::flush`]. The block is not content until [`Self::commit_transient`] keeps the
    /// cursor's row, and every other print erases the block whole.
    pub(crate) fn transient(
        &mut self,
        rows: usize,
        cursor_row: usize,
        draw: impl FnOnce(&mut Vec<u8>) -> bool,
    ) -> bool {
        // A redraw starts from the block's top row, so a block whose cursor rests lower climbs
        // back to it first; the rows are then written over, not beside the ones already drawn.
        if self.state.row == RowState::Transient && self.transient_cursor_row > 0 {
            self.climb_to_block_top();
        }
        self.transient_rows = rows.max(1);
        self.transient_cursor_row = cursor_row.min(self.transient_rows - 1);
        self.act(Action::OpenTransient);
        let drawn = draw(&mut self.out);
        if !drawn {
            self.state.row = RowState::Empty;
        }
        drawn
    }

    /// Blank the transient block's rows above the one the cursor rests on, keeping what is on
    /// that row: a working row drawn over the answer line sits above it, and the chrome over
    /// the answer must not survive alongside it into the scrollback.
    fn erase_rows_above(&mut self) {
        let above = self
            .transient_cursor_row
            .min(self.transient_rows.saturating_sub(1));
        if above == 0 {
            return;
        }
        let out = &mut self.out;
        if let Err(error) = crossterm::queue!(
            out,
            crossterm::cursor::MoveToColumn(0),
            crossterm::cursor::MoveUp(above as u16),
        ) {
            tracing::warn!("failed to move to the block's first row: {error}");
            return;
        }
        let mut done = crossterm::queue!(
            out,
            crossterm::terminal::Clear(crossterm::terminal::ClearType::UntilNewLine),
        );
        for _ in 1..above {
            if done.is_err() {
                break;
            }
            done = crossterm::queue!(
                out,
                crossterm::cursor::MoveDown(1),
                crossterm::terminal::Clear(crossterm::terminal::ClearType::UntilNewLine),
            );
        }
        if done.is_ok() {
            done = crossterm::queue!(out, crossterm::cursor::MoveDown(above as u16));
        }
        if let Err(error) = done {
            tracing::warn!("failed to clear the rows: {error}");
        }
    }

    /// Keep the row the cursor rests on: the answer line its writer withheld the newline of.
    /// The chrome rows above it (a working row) and under it are discarded: they are redrawn,
    /// and must not survive into the scrollback beside the kept row.
    pub(crate) fn commit_transient(&mut self) {
        if self.state.row == RowState::Transient {
            self.erase_rows_below();
            self.erase_rows_above();
        }
        self.act(Action::CommitTransient);
    }

    /// Discard the transient block, for the one case where something is about to render in its
    /// place.
    pub(crate) fn erase_transient(&mut self) {
        self.act(Action::EraseTransient);
    }
}

/// The batch as it reaches the terminal: one synchronized update with the cursor hidden for its
/// duration and shown again where the batch leaves it.
///
/// Every batch walks the cursor through the rows it rewrites (the erase climbs to the transient
/// block's top row and clears down it, the redraw walks down to the status row and back up to the
/// composer), and a terminal that paints as the bytes arrive shows that walk: the cursor reads as
/// blinking down to the status row and back on every redraw, ten times a second while a spinner
/// frame turns. The walk is not information; the cursor rests on the composer row throughout. The
/// synchronized update holds a terminal that honors one to the state the batch ends in, as the
/// screen holds a frame; the hidden cursor takes the walk off every other terminal.
fn painted_as_one(batch: &[u8]) -> String {
    let mut out = Vec::with_capacity(batch.len() + 32);
    let mut done = crossterm::queue!(
        &mut out,
        crossterm::terminal::BeginSynchronizedUpdate,
        crossterm::cursor::Hide,
    );
    out.extend_from_slice(batch);
    done = done.and_then(|()| {
        crossterm::queue!(
            &mut out,
            crossterm::cursor::Show,
            crossterm::terminal::EndSynchronizedUpdate,
        )
    });
    if let Err(error) = done {
        tracing::warn!("failed to frame the batch: {error}");
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
impl Console {
    /// Whether an answer is still streaming: anything else printing closes it.
    fn has_open_stream(&self) -> bool {
        self.stream.is_some()
    }

    /// Put the row into a state a test cannot reach through the drawing API: the transient paths
    /// write to the terminal, which a test process has none of.
    fn force_row(&mut self, row: RowState) {
        self.state.row = row;
    }

    /// What the cursor is sitting on, for the same tests.
    fn row(&self) -> RowState {
        self.state.row
    }

    /// Everything queued for the terminal, for the same tests: what an append run printed.
    pub(super) fn queued(&self) -> &[u8] {
        &self.out
    }
}

#[cfg(test)]
mod tests;
