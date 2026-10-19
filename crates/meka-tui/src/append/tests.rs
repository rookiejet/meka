use super::*;

#[test]
fn typing_edits_the_line_where_the_cursor_is() {
    let mut editor = LineEditor::default();
    editor.insert('h');
    editor.insert('i');
    assert_eq!(editor.text(), "hi");
    assert_eq!(editor.cursor(), 2);
    editor.left();
    editor.insert('a');
    assert_eq!(editor.text(), "hai", "the cursor is between the letters");
    editor.backspace();
    assert_eq!(editor.text(), "hi");
    editor.home();
    editor.delete();
    assert_eq!(editor.text(), "i");
    editor.end();
    editor.kill_to_start();
    assert!(editor.is_empty());
}

#[test]
fn a_paste_keeps_its_line_breaks_in_the_composer_and_flattens_them_in_an_answer() {
    let mut editor = LineEditor::default();
    editor.insert('>');
    editor.insert_paste("one\r\ntwo\rthree\x1b\tx", true);
    assert_eq!(editor.text(), ">one\ntwo\nthree x");
    assert_eq!(editor.cursor(), editor.text().len());
    let mut answer = LineEditor::default();
    answer.insert_paste("a\nb", false);
    assert_eq!(answer.text(), "a b");
}

#[test]
fn ctrl_k_and_ctrl_u_cut_to_the_end_and_to_the_start() {
    let mut editor = LineEditor::default();
    for ch in "one two three".chars() {
        editor.insert(ch);
    }
    editor.cursor = 8;
    editor.kill_to_end();
    assert_eq!(editor.text(), "one two ");
    editor.kill_word_back();
    assert_eq!(editor.text(), "one ");
}

#[test]
fn tab_fills_in_what_the_matches_share() {
    assert_eq!(common_prefix(["/permission", "/profile"].into_iter()), "/p");
    assert_eq!(common_prefix(["/mcp list"].into_iter()), "/mcp list");
    assert_eq!(common_prefix(std::iter::empty()), "");
    assert_eq!(common_prefix(["héllo", "hélp"].into_iter()), "hél");
}

#[test]
fn replacing_a_word_is_one_undo_step() {
    let mut editor = typed("/per");
    editor.replace_range(0..4, "/permission ");
    assert_eq!(editor.text(), "/permission ");
    assert_eq!(editor.cursor(), "/permission ".len());
    editor.undo();
    assert_eq!(editor.text(), "/per");
}

fn press(editor: &mut LineEditor, code: KeyCode, modifiers: KeyModifiers) -> bool {
    editor.readline(&KeyEvent::new(code, modifiers))
}

fn typed(text: &str) -> LineEditor {
    let mut editor = LineEditor::default();
    for ch in text.chars() {
        editor.insert(ch);
    }
    editor
}

#[test]
fn the_readline_keys_move_by_character_and_by_word() {
    let ctrl = KeyModifiers::CONTROL;
    let alt = KeyModifiers::ALT;
    let mut editor = typed("one two/three");
    press(&mut editor, KeyCode::Char('b'), alt);
    assert_eq!(&editor.text()[editor.cursor()..], "three");
    press(&mut editor, KeyCode::Char('b'), alt);
    assert_eq!(&editor.text()[editor.cursor()..], "/three");
    press(&mut editor, KeyCode::Left, ctrl);
    assert_eq!(&editor.text()[editor.cursor()..], "two/three");
    press(&mut editor, KeyCode::Char('f'), alt);
    assert_eq!(&editor.text()[editor.cursor()..], "/three");
    press(&mut editor, KeyCode::Char('b'), ctrl);
    assert_eq!(&editor.text()[editor.cursor()..], "o/three");
    press(&mut editor, KeyCode::Char('f'), ctrl);
    assert_eq!(&editor.text()[editor.cursor()..], "/three");
    press(&mut editor, KeyCode::Char('a'), ctrl);
    assert_eq!(editor.cursor(), 0);
    press(&mut editor, KeyCode::Char('e'), ctrl);
    assert_eq!(editor.cursor(), editor.text().len());
    assert!(!press(&mut editor, KeyCode::Char('x'), KeyModifiers::NONE));
}

#[test]
fn the_readline_keys_cut_yank_and_undo() {
    let ctrl = KeyModifiers::CONTROL;
    let alt = KeyModifiers::ALT;
    let mut editor = typed("one two three");
    press(&mut editor, KeyCode::Char('w'), ctrl);
    assert_eq!(editor.text(), "one two ");
    press(&mut editor, KeyCode::Char('y'), ctrl);
    assert_eq!(editor.text(), "one two three");
    press(&mut editor, KeyCode::Char('_'), ctrl);
    assert_eq!(editor.text(), "one two ");
    press(&mut editor, KeyCode::Char('z'), ctrl);
    assert_eq!(
        editor.text(),
        "one two three",
        "undo takes the typing back whole"
    );
    editor.cursor = 4;
    press(&mut editor, KeyCode::Char('d'), alt);
    assert_eq!(editor.text(), "one  three");
    press(&mut editor, KeyCode::Backspace, alt);
    assert_eq!(editor.text(), " three");
    press(&mut editor, KeyCode::Char('h'), ctrl);
    assert_eq!(editor.text(), " three");
    editor.cursor = 1;
    press(&mut editor, KeyCode::Char('h'), ctrl);
    assert_eq!(editor.text(), "three");
}

#[test]
fn a_word_motion_crosses_punctuation_when_no_word_is_in_reach() {
    let mut editor = typed("dir/");
    editor.kill_word_back();
    assert_eq!(editor.text(), "dir");
    editor.kill_word_back();
    assert_eq!(editor.text(), "");
}

#[test]
fn up_and_down_walk_the_recall_entries_and_end_on_the_draft() {
    let entries = vec!["first".to_string(), "second".to_string()];
    let mut editor = LineEditor::default();
    editor.insert('x');
    editor.previous(&entries);
    assert_eq!(editor.text(), "second");
    editor.previous(&entries);
    assert_eq!(editor.text(), "first");
    editor.previous(&entries);
    assert_eq!(editor.text(), "first", "the walk stops at the oldest");
    editor.next();
    assert_eq!(editor.text(), "second");
    editor.next();
    assert_eq!(editor.text(), "x", "the draft comes back");
}

#[test]
fn a_line_longer_than_the_row_keeps_the_cursor_in_view() {
    let text = "abcdefghij";
    let (shown, column) = fit_input(2, text, 10, 6);
    assert_eq!(
        shown, "hij",
        "the tail is what fits, with the cursor's column kept"
    );
    assert_eq!(column, 3);
    let (shown, column) = fit_input(2, text, 0, 6);
    assert_eq!(column, 0, "the cursor at the start is at the start");
    assert!(shown.starts_with('a'), "{shown}");
    let (whole, column) = fit_input(2, text, 5, 20);
    assert_eq!(whole, text);
    assert_eq!(column, 5);
}

#[test]
fn each_line_of_the_composer_takes_a_row_and_the_cursor_is_on_its_own() {
    let text = "one\ntwo\nthree";
    let (lines, row, at) = composer_lines(text, text.len(), 8);
    assert_eq!(lines, vec!["one", "two", "three"]);
    assert_eq!((row, at), (2, 5), "the cursor ends on the last line");
    let (lines, row, at) = composer_lines(text, 5, 8);
    assert_eq!(lines.len(), 3, "the rows do not change with the cursor");
    assert_eq!((row, at), (1, 1), "the cursor after `t` in the second line");
    let (lines, row, at) = composer_lines("", 0, 8);
    assert_eq!(
        (lines, row, at),
        (vec![""], 0, 0),
        "an empty composer is one row"
    );
}

#[test]
fn a_composer_taller_than_the_screen_shows_the_lines_around_its_cursor() {
    let text = "a\nb\nc\nd\ne";
    let (lines, row, _) = composer_lines(text, text.len(), 3);
    assert_eq!(
        lines,
        vec!["c", "d", "e"],
        "the window ends on the cursor's line"
    );
    assert_eq!(row, 2);
    let (lines, row, _) = composer_lines(text, 0, 3);
    assert_eq!(
        lines,
        vec!["a", "b", "c"],
        "the top of the text is shown from the top"
    );
    assert_eq!(row, 0);
    let (lines, row, _) = composer_lines(text, 6, 3);
    assert_eq!(lines, vec!["b", "c", "d"]);
    assert_eq!(row, 2, "the cursor on `d` is on the window's last row");
}

#[test]
fn an_answer_takes_the_keys_and_the_words_behind_them() {
    assert_eq!(approval_answer("y"), Some(ApprovalDecision::Allow));
    assert_eq!(
        approval_answer("ALWAYS"),
        Some(ApprovalDecision::AllowAlways)
    );
    assert_eq!(
        approval_answer("deny for the session"),
        Some(ApprovalDecision::DenyAlways)
    );
    assert_eq!(approval_answer("sure"), None);
    assert_eq!(url_answer("open"), Some(UrlAnswer::Open));
    assert_eq!(url_answer("s"), Some(UrlAnswer::Skip));
    assert_eq!(url_answer("later"), None);
}

#[test]
fn the_choices_line_is_the_screens_own_vocabulary() {
    assert_eq!(
        approval_choices(),
        "Allow (y) / Allow for the session (a) / Deny (n) / Deny for the session"
    );
    assert_eq!(
        url_choices(),
        "Open in the browser (y) / Skip (s) / Decline (n)"
    );
}

/// A prompt's status line states in words what the bar down its edge says in color: the level
/// it ran under, and the class it rode in as and whether it was taken. Its words print at
/// column 0.
#[test]
fn a_prompt_states_its_level_and_class() {
    let rows = prompt_rows(
        "hello",
        Some(InboxClass::Steer),
        false,
        RanUnder::Level(Permission::Workspace),
        80,
    );
    let text: Vec<String> = rows
        .iter()
        .map(|line| {
            line.spans
                .iter()
                .map(|span| span.content.as_ref())
                .collect()
        })
        .collect();
    assert_eq!(text, vec!["> prompt (workspace · steer, waiting)", "hello"]);
}

/// An entry prints where the copy model puts its text: a note's mark becomes its status line's
/// mark, and no row keeps the gutter. An item whose rows say nothing about how they copy
/// prints like the ones that do.
#[test]
fn an_entry_prints_where_the_copy_model_puts_its_text() {
    let entry = Entry {
        id: 1,
        item: Item::note("something happened"),
        expanded: false,
        revision: 0,
        compaction: None,
        left_to_replay: false,
    };
    let rows = entry_rows(
        &entry,
        80,
        std::path::Path::new("/tmp"),
        PromptPadding::Half,
    );
    let text: Vec<String> = rows
        .iter()
        .map(|line| {
            line.spans
                .iter()
                .map(|span| span.content.as_ref())
                .collect()
        })
        .collect();
    assert_eq!(text, vec!["• Something happened"]);
}

/// No printed row overflows the width it prints at: a status row's words are laid out on the
/// mark's own budget, so the mark it opens with cannot push its first row past the last
/// column and spill its tail onto the row under it.
#[test]
fn a_printed_row_fits_the_width_it_prints_at() {
    let width_of = |row: &Line<'static>| {
        row.spans
            .iter()
            .map(|span| text::display_width(span.content.as_ref()))
            .sum::<usize>()
    };
    let long = "word ".repeat(60);
    for item in [
        Item::note(long.clone()),
        Item::Error(format!("boom {long}")),
        Item::TurnEnd(format!("Finished {long}")),
    ] {
        let entry = Entry {
            id: 1,
            item,
            expanded: false,
            revision: 0,
            compaction: None,
            left_to_replay: false,
        };
        for row in entry_rows(
            &entry,
            80,
            std::path::Path::new("/tmp"),
            PromptPadding::Half,
        ) {
            assert!(width_of(&row) <= 80, "a row prints past the edge: {row:?}");
        }
    }
    for row in prompt_rows(&long, None, false, RanUnder::Pending, 80) {
        assert!(width_of(&row) <= 80, "a row prints past the edge: {row:?}");
    }
    // The notice shape the shared vocabulary leads with a mark, as a URL consent prints it.
    for row in draw::flush_text_rows(draw::glyph_text_rows(
        draw::ACT_GLYPH,
        draw::gray(),
        &long,
        draw::gray(),
        80,
    )) {
        assert!(width_of(&row) <= 80, "a row prints past the edge: {row:?}");
    }
}
