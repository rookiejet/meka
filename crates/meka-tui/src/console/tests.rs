use super::*;

/// Replay a sequence from a fresh console, returning what each action emitted.
fn run(actions: &[Action]) -> Vec<Emit> {
    let mut state = State::new(RowState::Empty);
    actions
        .iter()
        .map(|action| {
            let (emit, next) = step(state, *action);
            state = next;
            emit
        })
        .collect()
}

/// The first block prints flush under the shell's command line; every later one is set off
/// from the one above by one blank, whatever kind either is.
#[test]
fn every_block_after_the_first_is_set_off_by_one_blank() {
    let emits = run(&[Action::Block, Action::Block, Action::Block]);
    assert!(!emits[0].separator_blank, "nothing above the first");
    assert!(emits[1].separator_blank);
    assert!(emits[2].separator_blank);
    assert!(
        emits.iter().all(|emit| emit.settle == Settle::Nothing),
        "an empty row needs no settling"
    );
}

/// A blank line only makes a gap from column zero. An in-place status line is discarded rather
/// than terminated, because its row is not content, and the blank spent above it serves the
/// block that replaces it.
#[test]
fn a_transient_row_is_erased_by_whatever_prints_next_and_its_blank_is_kept() {
    let emits = run(&[
        Action::Block,
        Action::OpenTransient,
        Action::OpenTransient,
        Action::Block,
    ]);
    assert!(
        emits[1].separator_blank,
        "the first draw is set off from the block above"
    );
    assert!(!emits[2].separator_blank, "a redraw overwrites its own row");
    assert_eq!(emits[3].settle, Settle::Erase);
    assert!(
        !emits[3].separator_blank,
        "the blank above the erased row already sets the block off"
    );
    let erased = run(&[
        Action::Block,
        Action::OpenTransient,
        Action::EraseTransient,
        Action::Block,
    ]);
    assert_eq!(erased[2].settle, Settle::Erase);
    assert!(!erased[3].separator_blank);
}

/// A committed status line is a block: the next one is set off from it.
#[test]
fn committing_a_transient_line_keeps_it_and_sets_the_next_block_off() {
    let emits = run(&[
        Action::OpenTransient,
        Action::CommitTransient,
        Action::Block,
    ]);
    assert_eq!(emits[1].settle, Settle::Terminate);
    assert!(emits[2].separator_blank);
    let nothing = run(&[Action::CommitTransient, Action::EraseTransient]);
    assert!(
        nothing.iter().all(|emit| emit.settle == Settle::Nothing),
        "with no transient row drawn there is nothing to keep or discard"
    );
}

/// A transient block remembers how tall it is drawn, so what prints next erases the block
/// whole (the row the cursor rests on and the chrome rows under it), and a commit keeps that
/// row alone. The erases queue into the buffer like everything else; this is the state they
/// read.
#[test]
fn a_transient_block_remembers_the_rows_it_occupies() {
    let mut console = Console::new(80);
    assert!(console.transient(2, 0, |_| true));
    assert_eq!(console.state.row, RowState::Transient);
    assert_eq!(console.transient_rows, 2, "the block is two rows tall");
    console.commit_transient();
    assert_eq!(console.state.row, RowState::Empty);
    assert_eq!(console.transient_rows, 2, "and its shape outlives it");
}

/// A composer of several lines parks the cursor on one of its rows below the top: the cursor
/// row is remembered, and the commit keeps that row and clears only the rows under it.
#[test]
fn a_transient_block_remembers_which_of_its_rows_the_cursor_is_on() {
    let mut console = Console::new(80);
    assert!(console.transient(4, 1, |_| true));
    assert_eq!(console.transient_cursor_row, 1);
    assert_eq!(console.transient_rows, 4);
    assert!(console.transient(2, 9, |_| true));
    assert_eq!(
        console.transient_cursor_row, 1,
        "a cursor row past the block is held on its last row"
    );
}

/// Committing a question's answer line, with a working row drawn above it and a status row
/// under it, keeps the answer row alone: the chrome above the kept row is cleared like the
/// chrome below it, so neither survives into the scrollback beside the answer.
#[test]
fn committing_a_transient_line_clears_the_chrome_above_the_kept_row() {
    let mut console = Console::new(80);
    console.start(RowState::Empty);
    assert!(
        console.transient(3, 1, |_| true),
        "a working row, the answer line, a status row"
    );
    let drawn = console.out.len();
    console.commit_transient();
    let batch = String::from_utf8_lossy(&console.out[drawn..]).into_owned();
    assert_eq!(console.state.row, RowState::Empty);
    assert!(
        batch.ends_with(EOL),
        "the kept row is terminated: {batch:?}"
    );
    let clears = batch.matches("\x1b[K").count();
    assert_eq!(
        clears, 2,
        "one row above and one below the kept row are cleared: {batch:?}"
    );
}

/// A log line takes a row of its own: the row it would land on may be a status line about to
/// be erased. It is not a block, so it spends no blank.
#[test]
fn a_log_line_settles_its_row_and_spends_no_blank() {
    let emits = run(&[Action::Block, Action::OpenTransient, Action::AnnounceLog]);
    assert_eq!(emits[2].settle, Settle::Erase);
    assert!(!emits[2].separator_blank);
    let flush = run(&[Action::AnnounceLog, Action::Block]);
    assert!(
        !flush[1].separator_blank,
        "a warning at startup earns the first block no blank"
    );
}

/// Everything a print and the redraw after it write is queued as one batch and reaches the
/// terminal together on a flush, so the terminal paints one state (never the erase without
/// the rows that replace it, which is the flicker the composer's `>` blinking out and the
/// cursor sitting at column zero is made of).
#[test]
fn prints_and_draws_queue_as_one_batch_until_flush() {
    let mut console = Console::new(80);
    console.start(RowState::Empty);
    console.block(&["first".to_string(), "second".to_string()]);
    let after_print = console.out.len();
    assert!(after_print > 0, "the rows are queued, not written");
    assert!(console.transient(1, 0, |out| {
        out.extend_from_slice(b"composer");
        true
    }));
    assert!(
        console.out.len() > after_print,
        "the redraw joins the same batch as the prints above it"
    );
    console.flush();
    assert!(console.out.is_empty(), "the batch drains on flush");
}

/// A batch paints as one state with the cursor hidden for its travel: the synchronized update
/// keeps a terminal that honors one from showing the states in between, and the hidden cursor
/// keeps every other terminal from showing the walk (the cursor blinking down to the status
/// row and back on every redraw, once per spinner frame while a turn runs).
#[test]
fn a_batch_paints_with_the_cursor_hidden_inside_one_synchronized_update() {
    assert_eq!(
        painted_as_one(b"rows"),
        "\x1b[?2026h\x1b[?25lrows\x1b[?25h\x1b[?2026l",
        "the update opens with the cursor hidden and closes with it shown where it rests"
    );
}

/// Finishing erases the status line left drawn and flushes the block still arriving; finishing
/// twice is finishing once.
#[test]
fn finishing_erases_a_leftover_status_line() {
    let mut console = Console::new(80);
    console.start(RowState::Empty);
    console.text_delta("half an answer");
    assert!(console.has_open_stream(), "the paragraph is held back");
    console.force_row(RowState::Transient);
    console.finish();
    assert!(!console.has_open_stream());
    assert_eq!(console.row(), RowState::Empty);
    console.finish();
    assert_eq!(console.row(), RowState::Empty);
}

/// Blocks settle at a blank line and are printed as they settle; the tail of a paragraph is
/// held until the block closes, so nothing re-wraps what has already printed.
#[test]
fn a_streamed_answer_prints_each_block_when_its_blank_line_settles_it() {
    let mut stream = TextStream::new();
    stream.push("First paragraph.");
    assert!(stream.settled().is_empty(), "the paragraph is held");
    stream.push("\n\nSecond one.\n\n");
    let blocks = stream.settled();
    assert_eq!(blocks.len(), 2, "both paragraphs settled: {blocks:?}");
    assert!(blocks[0].contains("First paragraph."), "{blocks:?}");
    assert!(blocks[1].contains("Second one."), "{blocks:?}");
    assert!(stream.settled().is_empty(), "nothing is left");
}

/// A fenced code block is one block until it closes, blank lines inside it notwithstanding.
#[test]
fn a_fence_holds_its_blank_lines_until_it_closes() {
    let mut stream = TextStream::new();
    stream.push("```\nfirst\n\nsecond\n```\n\nAfter.\n\n");
    let blocks = stream.settled();
    assert_eq!(blocks.len(), 2, "{blocks:?}");
    assert!(
        blocks[0].contains("first") && blocks[0].contains("second"),
        "{blocks:?}"
    );
    assert!(blocks[1].contains("After."), "{blocks:?}");
}

/// A list whose items the source separates with blank lines is one block: a numbered list
/// renumbers from one per document, and splitting it would print two ones.
#[test]
fn a_loose_list_is_one_block() {
    let block = block_boundary("1. First\n\n2. Second\n\nAfter.\n\n").expect("a boundary");
    assert_eq!(
        &"1. First\n\n2. Second\n\nAfter.\n\n"[..block],
        "1. First\n\n2. Second\n\n"
    );
}

/// The tail of an unfinished paragraph is the last block, handed over when the answer closes.
#[test]
fn the_tail_is_handed_over_when_the_answer_closes() {
    let mut stream = TextStream::new();
    stream.push("One.\n\nTwo.");
    let settled = stream.settled();
    assert_eq!(settled.len(), 1, "{settled:?}");
    assert!(settled[0].contains("One."), "{settled:?}");
    let tail = stream.finish().expect("the tail");
    assert!(tail.contains("Two."), "{tail}");
    assert!(stream.finish().is_none(), "finishing is once");
}

/// The composer parks in the gap below a streamed paragraph, and the next paragraph prints
/// where the composer stood: one blank between the paragraphs, whatever drew in it.
#[test]
fn a_paragraph_printed_past_a_parked_composer_adds_no_second_blank() {
    let emits = run(&[
        Action::Block,
        Action::OpenTransient,
        Action::Block,
        Action::Block,
    ]);
    assert!(emits[1].separator_blank, "the composer's gap");
    assert_eq!(emits[2].settle, Settle::Erase, "the composer is replaced");
    assert!(
        !emits[2].separator_blank,
        "the gap the composer parked in sets the paragraph off"
    );
    assert!(emits[3].separator_blank, "the one blank between paragraphs");
}

/// The visible text of a printed row: what the terminal shows, escapes aside.
fn visible(row: &str) -> String {
    let mut out = String::new();
    let mut chars = row.chars();
    while let Some(character) = chars.next() {
        if character == '\u{1b}' {
            for character in chars.by_ref() {
                if character.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(character);
        }
    }
    out
}

/// A streamed block prints at column 0, its rows cut where the copy model cuts them.
#[test]
fn a_streamed_block_prints_at_the_column_zero() {
    let shown = TextStream::block_rows("hello", 80)
        .iter()
        .map(|row| visible(row))
        .collect::<Vec<_>>();
    assert_eq!(shown, vec!["hello"]);
}
