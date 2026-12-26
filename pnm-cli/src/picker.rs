//! A searchable, scrolling picker for long lists, such as the identities the
//! messaging console may open as.
//!
//! A search line at the top filters the list as you type: every
//! space-separated term must appear, case-insensitively, somewhere in the item's
//! text. The list renders only the rows that fit on screen, so a list of
//! thousands scrolls as fast as one of ten.
//!
//! Keys: type to search, Backspace to edit, Up/Down, PgUp/PgDn, Home/End to
//! move, `*` to star or unstar the highlighted item, Enter to choose, Esc or
//! Ctrl-C to cancel.
//!
//! One item may be starred. While the search is empty the starred item is
//! pinned to the top and preselected; the caller persists the star.
//!
//! Items may carry text the search matches but the row does not show (a long
//! DID the row shortens), and a section: a dim header line is drawn above the
//! first visible row of each section. Headers are drawn, never items, so they
//! cannot be selected.

use std::io::IsTerminal;

use ratatui::{
    DefaultTerminal, Frame,
    crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    layout::{Constraint, Layout},
    style::{Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph},
};

/// Why [`pick`] returned no item.
#[derive(Debug)]
pub enum PickError {
    /// The user pressed Esc or Ctrl-C.
    Cancelled,
    /// stdin or stdout is not a terminal, so nobody can be asked.
    NotATerminal,
    /// Reading the terminal failed.
    Io(std::io::Error),
}

impl std::fmt::Display for PickError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PickError::Cancelled => write!(f, "cancelled"),
            PickError::NotATerminal => write!(
                f,
                "several choices and no terminal to ask on: narrow the choice with an option"
            ),
            PickError::Io(e) => write!(f, "terminal: {e}"),
        }
    }
}

impl std::error::Error for PickError {}

impl From<std::io::Error> for PickError {
    fn from(e: std::io::Error) -> Self {
        PickError::Io(e)
    }
}

/// One row of the picker.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Item {
    /// What the row shows.
    pub text: String,
    /// What the search also matches without it being shown, such as the full
    /// form of something `text` shortens.
    pub hidden: String,
    /// The section the row belongs to, drawn as a dim header line. Rows of one
    /// section are expected to be adjacent.
    pub section: Option<String>,
}

impl Item {
    /// A row that shows all it is searched by, in no section.
    #[cfg(test)]
    pub fn plain(text: impl Into<String>) -> Self {
        Item {
            text: text.into(),
            ..Item::default()
        }
    }

    fn matches(&self, terms: &[String]) -> bool {
        let text = self.text.to_lowercase();
        let hidden = self.hidden.to_lowercase();
        terms
            .iter()
            .all(|t| text.contains(t.as_str()) || hidden.contains(t.as_str()))
    }
}

/// The indices of `items` that match `query`: every whitespace-separated term
/// of the query is a case-insensitive substring of the item's text or its
/// hidden text. An empty query matches everything. Order is kept.
pub fn filter(items: &[Item], query: &str) -> Vec<usize> {
    let terms: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    items
        .iter()
        .enumerate()
        .filter(|(_, item)| item.matches(&terms))
        .map(|(i, _)| i)
        .collect()
}

/// The order to show `matches` in: the starred item first when the search is
/// empty, the rest in their own order. A star not among the matches changes
/// nothing.
pub fn order(mut matches: Vec<usize>, query: &str, starred: Option<usize>) -> Vec<usize> {
    if query.trim().is_empty()
        && let Some(star) = starred
        && let Some(at) = matches.iter().position(|&i| i == star)
    {
        let star = matches.remove(at);
        matches.insert(0, star);
    }
    matches
}

/// The byte ranges of `item` where a term of `query` matches, merged and in
/// order, for highlighting. Case-insensitive; empty for an empty query.
fn highlights(item: &str, query: &str) -> Vec<(usize, usize)> {
    // Lowercasing can change byte lengths outside ASCII; highlight only when it
    // does not, so the ranges stay valid in `item`.
    let lower = item.to_lowercase();
    if lower.len() != item.len() {
        return Vec::new();
    }
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for term in query.split_whitespace().map(str::to_lowercase) {
        let mut from = 0;
        while let Some(at) = lower[from..].find(&term) {
            let start = from + at;
            let end = start + term.len();
            if !item.is_char_boundary(start) || !item.is_char_boundary(end) {
                break;
            }
            ranges.push((start, end));
            from = end;
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in ranges {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    merged
}

fn highlighted(item: &str, query: &str) -> Line<'static> {
    let mut spans = Vec::new();
    let mut at = 0;
    for (s, e) in highlights(item, query) {
        if s > at {
            spans.push(Span::raw(item[at..s].to_string()));
        }
        spans.push(Span::styled(
            item[s..e].to_string(),
            Style::new().add_modifier(Modifier::BOLD).yellow(),
        ));
        at = e;
    }
    if at < item.len() {
        spans.push(Span::raw(item[at..].to_string()));
    }
    Line::from(spans)
}

/// The picker's state, apart from the terminal.
struct Picker<'a> {
    items: &'a [Item],
    query: String,
    matches: Vec<usize>,
    state: ListState,
    /// Rows the list showed last frame, for PgUp/PgDn.
    page: usize,
    /// The starred item, if any.
    starred: Option<usize>,
}

enum Step {
    Continue,
    Chosen(usize),
    Cancelled,
}

impl<'a> Picker<'a> {
    fn new(items: &'a [Item], default: usize, starred: Option<usize>) -> Self {
        let starred = starred.filter(|&s| s < items.len());
        let matches = order((0..items.len()).collect(), "", starred);
        let mut state = ListState::default();
        if !matches.is_empty() {
            // The star wins: it is what the user asked to start on.
            let at = if starred.is_some() {
                0
            } else {
                matches.iter().position(|&i| i == default).unwrap_or(0)
            };
            state.select(Some(at));
        }
        Picker {
            items,
            query: String::new(),
            matches,
            state,
            page: 10,
            starred,
        }
    }

    fn refilter(&mut self) {
        self.matches = order(filter(self.items, &self.query), &self.query, self.starred);
        self.state = ListState::default();
        if !self.matches.is_empty() {
            self.state.select(Some(0));
        }
    }

    fn move_by(&mut self, delta: isize) {
        if self.matches.is_empty() {
            return;
        }
        let last = self.matches.len() as isize - 1;
        let at = self.state.selected().unwrap_or(0) as isize;
        self.state
            .select(Some((at + delta).clamp(0, last) as usize));
    }

    fn key(&mut self, key: KeyEvent) -> Step {
        if key.kind != KeyEventKind::Press {
            return Step::Continue;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => return Step::Cancelled,
            KeyCode::Char('c') if ctrl => return Step::Cancelled,
            KeyCode::Enter => {
                if let Some(i) = self.state.selected().and_then(|s| self.matches.get(s)) {
                    return Step::Chosen(*i);
                }
            }
            KeyCode::Up => self.move_by(-1),
            KeyCode::Down => self.move_by(1),
            KeyCode::Char('p') if ctrl => self.move_by(-1),
            KeyCode::Char('n') if ctrl => self.move_by(1),
            KeyCode::PageUp => self.move_by(-(self.page.max(1) as isize)),
            KeyCode::PageDown => self.move_by(self.page.max(1) as isize),
            KeyCode::Home => self.move_by(isize::MIN / 2),
            KeyCode::End => self.move_by(isize::MAX / 2),
            KeyCode::Backspace => {
                if self.query.pop().is_some() {
                    self.refilter();
                }
            }
            KeyCode::Char('*') => {
                if let Some(&i) = self.state.selected().and_then(|s| self.matches.get(s)) {
                    self.starred = if self.starred == Some(i) {
                        None
                    } else {
                        Some(i)
                    };
                }
            }
            KeyCode::Char('u') if ctrl => {
                self.query.clear();
                self.refilter();
            }
            KeyCode::Char(c) if !ctrl => {
                self.query.push(c);
                self.refilter();
            }
            _ => {}
        }
        Step::Continue
    }

    /// The section of the row at position `at` of the matches: the pinned
    /// star is its own section, so its usual one is not split around it.
    fn section_at(&self, at: usize) -> Option<&str> {
        let i = *self.matches.get(at)?;
        if at == 0 && self.query.trim().is_empty() && self.starred == Some(i) {
            return Some("starred");
        }
        self.items[i].section.as_deref()
    }

    /// The header drawn above the row at `at` when the window starts at
    /// `offset`: the first visible row always names its section, and a row
    /// whose section differs from the one above starts a new one. None when
    /// the window has fewer than two rows, where a header would leave no room.
    fn header_at(&self, at: usize, offset: usize, rows: usize) -> Option<&str> {
        let section = self.section_at(at)?;
        (rows >= 2 && (at == offset || self.section_at(at - 1) != Some(section))).then_some(section)
    }

    /// How many matches, from `offset`, fit in `rows` lines with their
    /// headers; at least one while there is a match and a line.
    fn fit(&self, offset: usize, rows: usize) -> usize {
        let mut used = 0;
        let mut count = 0;
        for at in offset..self.matches.len() {
            let need = 1 + usize::from(self.header_at(at, offset, rows).is_some());
            if used + need > rows {
                break;
            }
            used += need;
            count += 1;
        }
        if count == 0 && rows > 0 && offset < self.matches.len() {
            1
        } else {
            count
        }
    }

    fn draw(&mut self, prompt: &str, frame: &mut Frame) {
        let [search, list, help] = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .areas(frame.area());

        let title = format!(" {prompt} ");
        let count = format!(" {}/{} ", self.matches.len(), self.items.len());
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::raw("Search: ").dim(),
                Span::raw(self.query.clone()),
                Span::raw("▏").dim(),
            ]))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(title)
                    .title_bottom(Line::from(count).right_aligned()),
            ),
            search,
        );

        // Only the visible window becomes ListItems: the offset is ours, and
        // List gets just the rows that fit, section headers included.
        let rows = list.height.saturating_sub(2) as usize;
        self.page = rows;
        let selected = self.state.selected().unwrap_or(0);
        let mut offset = self.state.offset().min(selected);
        while offset < selected && selected >= offset + self.fit(offset, rows) {
            offset += 1;
        }
        *self.state.offset_mut() = offset;
        let mut items: Vec<ListItem> = Vec::new();
        let mut window = ListState::default();
        for at in offset..offset + self.fit(offset, rows) {
            if let Some(section) = self.header_at(at, offset, rows) {
                items.push(ListItem::new(Line::from(format!("── {section}")).dim()));
            }
            if at == selected {
                window.select(Some(items.len()));
            }
            let i = self.matches[at];
            let mut line = highlighted(&self.items[i].text, &self.query);
            let mark = if self.starred == Some(i) {
                "★ "
            } else {
                "  "
            };
            line.spans
                .insert(0, Span::styled(mark, Style::new().yellow()));
            items.push(ListItem::new(line));
        }
        let body = if self.matches.is_empty() {
            List::new(vec![ListItem::new(Line::from("no match").dim())])
        } else {
            List::new(items)
        };
        frame.render_stateful_widget(
            body.block(Block::default().borders(Borders::ALL))
                .highlight_style(Style::new().add_modifier(Modifier::REVERSED))
                .highlight_symbol("› "),
            list,
            &mut window,
        );
        frame.render_widget(
            Paragraph::new(
                "type to search · ↑↓ PgUp PgDn Home End move · * star (default next time) · Enter choose · Esc cancel",
            )
            .dim(),
            help,
        );
    }

    fn run(&mut self, prompt: &str, terminal: &mut DefaultTerminal) -> Result<usize, PickError> {
        // Loops until a choice or a cancel; the star is read off `self` after.
        loop {
            terminal.draw(|f| self.draw(prompt, f))?;
            if let Event::Key(key) = event::read()? {
                match self.key(key) {
                    Step::Continue => {}
                    Step::Chosen(i) => return Ok(i),
                    Step::Cancelled => return Err(PickError::Cancelled),
                }
            }
        }
    }
}

/// Restores the terminal however [`pick`] ends. `ratatui::init` also restores
/// it on a panic, through the panic hook it installs.
struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        ratatui::restore();
    }
}

/// What [`pick`] ended with.
#[derive(Debug)]
pub struct Picked {
    /// The chosen item's index, or why there is none.
    pub choice: Result<usize, PickError>,
    /// The starred item when the picker closed, cancelled or not.
    pub starred: Option<usize>,
}

/// Ask the user to pick one of `items`, starting on `default` (or on
/// `starred`, pinned to the top). Refuses with [`PickError::NotATerminal`] off
/// a terminal.
pub fn pick(prompt: &str, items: &[Item], default: usize, starred: Option<usize>) -> Picked {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Picked {
            choice: Err(PickError::NotATerminal),
            starred,
        };
    }
    let mut terminal = ratatui::init();
    let _restore = Restore;
    if let Err(e) = clear_screen(&mut terminal) {
        return Picked {
            choice: Err(PickError::Io(e)),
            starred,
        };
    }
    pick_on(&mut terminal, prompt, items, default, starred)
}

/// [`pick`] on a terminal the caller already holds in raw mode on the
/// alternate screen (see [`clear_screen`]), and leaves it there: a caller that
/// goes on to another full-screen view keeps one screen throughout.
pub fn pick_on(
    terminal: &mut DefaultTerminal,
    prompt: &str,
    items: &[Item],
    default: usize,
    starred: Option<usize>,
) -> Picked {
    let mut picker = Picker::new(items, default, starred);
    let choice = picker.run(prompt, terminal);
    Picked {
        choice,
        starred: picker.starred,
    }
}

/// Erase the alternate screen in the terminal's own background. ratatui
/// writes only the cells that differ from a blank one, so spaces, and rows a
/// narrowed list no longer covers, are never drawn: without this they keep
/// whatever the alternate screen started as (black in some terminals), beside
/// text drawn in the theme's background. Call it once after `ratatui::init`.
pub fn clear_screen(terminal: &mut DefaultTerminal) -> std::io::Result<()> {
    terminal.clear()
}

/// One centred line of status, such as "connecting …", on a full screen.
pub fn show_status(terminal: &mut DefaultTerminal, title: &str, message: &str) {
    let _ = terminal.draw(|frame| {
        let area = frame.area();
        let [_, middle, _] = Layout::vertical([
            Constraint::Fill(1),
            Constraint::Length(3),
            Constraint::Fill(1),
        ])
        .areas(area);
        frame.render_widget(
            Paragraph::new(Line::from(message.to_string()).centered()).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" {title} ")),
            ),
            middle,
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items() -> Vec<Item> {
        [
            "Admin context  (did:webvh:abc:example.com:admin)",
            "Payments  (did:key:z6MkPay — context payments)",
            "this pnm session  (did:key:z6MkSession)",
            "ADMIN backup  (did:web:backup.example.com)",
        ]
        .map(Item::plain)
        .to_vec()
    }

    #[test]
    fn an_empty_query_matches_everything_in_order() {
        assert_eq!(filter(&items(), ""), vec![0, 1, 2, 3]);
        assert_eq!(filter(&items(), "   "), vec![0, 1, 2, 3]);
    }

    #[test]
    fn a_substring_matches_anywhere_ignoring_case() {
        assert_eq!(filter(&items(), "admin"), vec![0, 3]);
        assert_eq!(filter(&items(), "AdMiN"), vec![0, 3]);
        assert_eq!(filter(&items(), "z6mk"), vec![1, 2]);
        assert_eq!(filter(&items(), "example.com"), vec![0, 3]);
    }

    #[test]
    fn every_term_must_match() {
        assert_eq!(filter(&items(), "admin webvh"), vec![0]);
        assert_eq!(filter(&items(), "webvh admin"), vec![0]);
        assert_eq!(filter(&items(), "admin payments"), Vec::<usize>::new());
    }

    #[test]
    fn no_match_is_empty() {
        assert!(filter(&items(), "nothing-like-this").is_empty());
    }

    #[test]
    fn highlights_merge_and_ignore_case() {
        assert_eq!(highlights("Admin admin", "ADMIN"), vec![(0, 5), (6, 11)]);
        assert_eq!(highlights("abcdef", "bc cd"), vec![(1, 4)]);
        assert!(highlights("abc", "").is_empty());
    }

    #[test]
    fn keys_move_filter_choose_and_cancel() {
        let items = items();
        let mut p = Picker::new(&items, 0, None);
        let press = |c| KeyEvent::new(c, KeyModifiers::NONE);
        for c in "admin".chars() {
            p.key(press(KeyCode::Char(c)));
        }
        assert_eq!(p.matches, vec![0, 3]);
        p.key(press(KeyCode::Down));
        p.key(press(KeyCode::Down)); // clamps at the last match
        assert!(matches!(p.key(press(KeyCode::Enter)), Step::Chosen(3)));
        p.key(press(KeyCode::Home));
        assert!(matches!(p.key(press(KeyCode::Enter)), Step::Chosen(0)));
        for _ in 0..5 {
            p.key(press(KeyCode::Backspace));
        }
        assert_eq!(p.matches.len(), 4);
        assert!(matches!(p.key(press(KeyCode::Esc)), Step::Cancelled));
        assert!(matches!(
            p.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            Step::Cancelled
        ));
    }

    #[test]
    fn enter_with_no_match_does_nothing() {
        let items = items();
        let mut p = Picker::new(&items, 0, None);
        for c in "zzz".chars() {
            p.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        assert!(matches!(
            p.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            Step::Continue
        ));
    }

    #[test]
    fn the_star_is_pinned_first_only_while_the_search_is_empty() {
        assert_eq!(order(vec![0, 1, 2, 3], "", Some(2)), vec![2, 0, 1, 3]);
        assert_eq!(order(vec![0, 1, 2, 3], "  ", Some(2)), vec![2, 0, 1, 3]);
        assert_eq!(order(vec![0, 3], "admin", Some(3)), vec![0, 3]);
        assert_eq!(order(vec![0, 1], "", None), vec![0, 1]);
        // A star that is not among the matches changes nothing.
        assert_eq!(order(vec![0, 1], "", Some(7)), vec![0, 1]);
    }

    #[test]
    fn the_star_is_preselected_and_toggles() {
        let items = items();
        let mut p = Picker::new(&items, 0, Some(2));
        assert_eq!(p.matches, vec![2, 0, 1, 3]);
        let press = |c| KeyEvent::new(c, KeyModifiers::NONE);
        assert!(matches!(p.key(press(KeyCode::Enter)), Step::Chosen(2)));
        // Star another: one star, which moves.
        p.key(press(KeyCode::Down));
        p.key(press(KeyCode::Char('*')));
        assert_eq!(p.starred, Some(0));
        // Unstar it.
        p.key(press(KeyCode::Char('*')));
        assert_eq!(p.starred, None);
        // A star out of range is ignored.
        assert_eq!(Picker::new(&items, 1, Some(99)).starred, None);
    }

    #[test]
    fn hidden_text_is_searched_but_not_highlighted() {
        let items = vec![Item {
            text: "Rooms · did:webvh:Qm…:room-dids:1".into(),
            hidden: "did:webvh:QmLongScid:rooms.example.com:room-dids:1".into(),
            section: None,
        }];
        assert_eq!(filter(&items, "longscid"), vec![0]);
        assert_eq!(filter(&items, "rooms longscid"), vec![0]);
        assert!(highlights(&items[0].text, "longscid").is_empty());
    }

    #[test]
    fn section_headers_take_a_line_but_are_never_rows() {
        let item = |text: &str, section: &str| Item {
            section: Some(section.into()),
            ..Item::plain(text)
        };
        let items = vec![
            item("a1", "admins"),
            item("a2", "admins"),
            item("r1", "rooms"),
            item("r2", "rooms"),
        ];
        let mut p = Picker::new(&items, 0, None);
        // A header above the first row and above the first room.
        assert_eq!(p.header_at(0, 0, 10), Some("admins"));
        assert_eq!(p.header_at(1, 0, 10), None);
        assert_eq!(p.header_at(2, 0, 10), Some("rooms"));
        // Six lines for four rows and two headers; three lines hold two rows.
        assert_eq!(p.fit(0, 6), 4);
        assert_eq!(p.fit(0, 3), 2);
        // Scrolled, the first visible row names its section again.
        assert_eq!(p.header_at(3, 3, 10), Some("rooms"));
        // One line: no headers, one row.
        assert_eq!(p.header_at(0, 0, 1), None);
        assert_eq!(p.fit(0, 1), 1);
        // Moving goes row to row: headers are not in the matches.
        let press = |c| KeyEvent::new(c, KeyModifiers::NONE);
        p.key(press(KeyCode::Down));
        p.key(press(KeyCode::Down));
        assert!(matches!(p.key(press(KeyCode::Enter)), Step::Chosen(2)));
        // The pinned star is its own section, so the next row starts its own.
        let p = Picker::new(&items, 0, Some(3));
        assert_eq!(p.header_at(0, 0, 10), Some("starred"));
        assert_eq!(p.header_at(1, 0, 10), Some("admins"));
        assert_eq!(p.header_at(3, 0, 10), Some("rooms"));
    }
}
