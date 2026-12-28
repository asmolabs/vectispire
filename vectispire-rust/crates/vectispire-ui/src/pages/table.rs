//! Sorting and paging a list the page already holds whole: the header a reader clicks, the pager under the
//! table, and the state both share. A list the server pages sorts on the server instead (`BacklogFilter::sort`):
//! sorting one page of it would put the wrong rows in order.

use crate::i18n::{Lang, Text, fill};
use dioxus::prelude::*;
use std::cmp::Ordering;

/// Rows a page shows, unless the reader picks another size.
pub const PAGE_SIZES: [usize; 3] = [25, 50, 100];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Ascending,
    Descending,
}

/// What a column sorts by. A missing value goes last whichever the direction: an empty cell first in a
/// descending list reads as the top of the list, which it is not.
#[derive(Debug, Clone, PartialEq, PartialOrd)]
pub enum SortKey {
    Text(String),
    Number(i64),
    Decimal(f64),
    Missing,
}

impl SortKey {
    /// Text compared as a reader does, case aside.
    #[must_use]
    pub fn text(value: &str) -> Self {
        if value.trim().is_empty() {
            Self::Missing
        } else {
            Self::Text(value.to_lowercase())
        }
    }

    #[must_use]
    pub fn number(value: Option<i64>) -> Self {
        value.map_or(Self::Missing, Self::Number)
    }

    #[must_use]
    pub fn decimal(value: Option<f64>) -> Self {
        value.map_or(Self::Missing, Self::Decimal)
    }

    /// A moment, the earliest first when ascending.
    #[must_use]
    pub fn instant(value: Option<vectispire_kernel::instant::Instant>) -> Self {
        Self::number(value.map(vectispire_kernel::instant::Instant::unix_millis))
    }

    fn compare(&self, other: &Self, direction: Direction) -> Ordering {
        let ordered = |o: Ordering| match direction {
            Direction::Ascending => o,
            Direction::Descending => o.reverse(),
        };
        match (self, other) {
            (Self::Missing, Self::Missing) => Ordering::Equal,
            (Self::Missing, _) => Ordering::Greater,
            (_, Self::Missing) => Ordering::Less,
            (Self::Text(a), Self::Text(b)) => ordered(a.cmp(b)),
            (Self::Number(a), Self::Number(b)) => ordered(a.cmp(b)),
            (Self::Decimal(a), Self::Decimal(b)) => ordered(a.total_cmp(b)),
            // A column holds one kind; were it to mix them, the numbers come before the words.
            (Self::Text(_), _) => Ordering::Greater,
            (_, Self::Text(_)) => Ordering::Less,
            (Self::Number(_), Self::Decimal(_)) | (Self::Decimal(_), Self::Number(_)) => {
                Ordering::Equal
            }
        }
    }
}

/// The column a table is sorted by, if any — none keeps the server's order — the page shown and its size.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Table {
    sorted: Signal<Option<(&'static str, Direction)>>,
    page: Signal<usize>,
    size: Signal<usize>,
    /// The sizes the pager offers, smallest first.
    sizes: &'static [usize],
}

/// A table's state, kept while the page is open.
pub fn use_table() -> Table {
    use_table_sized(&PAGE_SIZES, PAGE_SIZES[0])
}

/// A table whose pager offers `sizes` (smallest first), showing `default` rows until the reader picks another —
/// for a list read beside a panel, where a short page keeps the row and its detail on one screen.
pub fn use_table_sized(sizes: &'static [usize], default: usize) -> Table {
    Table {
        sorted: use_signal(|| None),
        page: use_signal(|| 0),
        size: use_signal(|| crate::theme::page_size(sizes, default)),
        sizes,
    }
}

impl Table {
    /// The direction `column` is sorted in, if it is the one.
    #[must_use]
    pub fn direction(&self, column: &str) -> Option<Direction> {
        (self.sorted)()
            .filter(|(c, _)| *c == column)
            .map(|(_, d)| d)
    }

    /// A click on a header: ascending first, then descending, then the server's order again.
    pub fn toggle(&mut self, column: &'static str) {
        let next = match self.direction(column) {
            None => Some((column, Direction::Ascending)),
            Some(Direction::Ascending) => Some((column, Direction::Descending)),
            Some(Direction::Descending) => None,
        };
        self.sorted.set(next);
        self.page.set(0);
    }

    /// The rows in the order asked, cut to the page shown. A page past the end — rows gone since — shows the
    /// last one.
    pub fn arrange<T: Clone>(&self, rows: &[T], key: impl Fn(&T, &str) -> SortKey) -> Vec<T> {
        let mut ordered: Vec<T> = rows.to_vec();
        if let Some((column, direction)) = (self.sorted)() {
            // Stable: rows equal on the column keep the server's order between them.
            ordered.sort_by(|a, b| key(a, column).compare(&key(b, column), direction));
        }
        let size = (self.size)().max(1);
        let last = ordered.len().saturating_sub(1) / size;
        let page = (self.page)().min(last);
        ordered.into_iter().skip(page * size).take(size).collect()
    }
}

/// A header that sorts its column: a button inside the `th`, which says its order to a screen reader.
#[component]
pub fn SortHeader(
    table: Table,
    column: &'static str,
    label: String,
    #[props(default)] class: Option<&'static str>,
) -> Element {
    let mut table = table;
    let direction = table.direction(column);
    let sort = match direction {
        Some(Direction::Ascending) => "ascending",
        Some(Direction::Descending) => "descending",
        None => "none",
    };
    rsx! {
        th { class, aria_sort: sort,
            button { r#type: "button", class: "sort", onclick: move |_| table.toggle(column),
                "{label}" span { class: "sort-mark", "aria-hidden": "true" } }
        }
    }
}

/// A header that sorts a list the server pages: a click asks the next order of the server — `column`, then
/// `-column`, then none — and the page reads the list again from its first row. `default` is the direction the
/// server reads this column in when asked nothing: such a column flips between its two directions, the default
/// one sent as no sort at all.
#[component]
pub fn ServerSortHeader(
    label: String,
    column: &'static str,
    current: Option<String>,
    #[props(default)] default: Option<Direction>,
    on_sort: EventHandler<Option<String>>,
    #[props(default)] class: Option<&'static str>,
) -> Element {
    let descending = format!("-{column}");
    let shown = match current.as_deref() {
        Some(c) if c == column => Some(Direction::Ascending),
        Some(c) if c == descending => Some(Direction::Descending),
        None => default,
        _ => None,
    };
    let wanted = match (shown, default) {
        (Some(Direction::Ascending), _) => Some(Direction::Descending),
        (Some(Direction::Descending), Some(_)) | (None, _) => Some(Direction::Ascending),
        (Some(Direction::Descending), None) => None,
    };
    let next = match wanted {
        _ if wanted.is_some() && wanted == default => None,
        Some(Direction::Ascending) => Some(column.to_owned()),
        Some(Direction::Descending) => Some(descending),
        None => None,
    };
    let sort = match shown {
        Some(Direction::Ascending) => "ascending",
        Some(Direction::Descending) => "descending",
        None => "none",
    };
    rsx! {
        th { class, aria_sort: sort,
            button { r#type: "button", class: "sort",
                onclick: move |event: MouseEvent| { event.stop_propagation(); on_sort.call(next.clone()); },
                "{label}" span { class: "sort-mark", "aria-hidden": "true" } }
        }
    }
}

/// The pager under a whole list: the rows shown against the total, the size, the way back and on. Nothing for a
/// list that fits on the smallest page.
#[component]
pub fn TablePager(lang: Lang, table: Table, total: usize) -> Element {
    let l = lang;
    let Table {
        mut page,
        mut size,
        sizes,
        ..
    } = table;
    if total <= sizes.first().copied().unwrap_or(PAGE_SIZES[0]) {
        return rsx! {};
    }
    let per = size().max(1);
    let last = total.saturating_sub(1) / per;
    let current = page().min(last);
    let from = current * per + 1;
    let to = ((current + 1) * per).min(total);
    rsx! {
        div { class: "pager",
            span { {fill(Text::CommonPageRange.get(l), &[("from", &from.to_string()), ("to", &to.to_string()), ("total", &total.to_string())])} }
            select { aria_label: Text::CommonPageSize.get(l),
                onchange: move |e| {
                    if let Ok(n) = e.value().parse::<usize>() {
                        crate::theme::keep_page_size(n);
                        size.set(n);
                        page.set(0);
                    }
                },
                for n in sizes.iter().copied() {
                    option { key: "{n}", value: "{n}", selected: n == per, {fill(Text::CommonPerPage.get(l), &[("count", &n.to_string())])} }
                }
            }
            button { r#type: "button", disabled: current == 0, onclick: move |_| page.set(current.saturating_sub(1)),
                {Text::CommonPrevious.get(l)} }
            button { r#type: "button", disabled: current >= last, onclick: move |_| page.set(current + 1),
                {Text::CommonNext.get(l)} }
        }
    }
}

/// The size a list the server pages starts with: the one this browser last picked, else `default`.
#[must_use]
pub fn remembered_server_size(default: u32) -> u32 {
    let size = crate::theme::page_size(&PAGE_SIZES, default as usize);
    u32::try_from(size).unwrap_or(default)
}

/// The pager of a list the server pages, shown above the list and under it: the rows shown — against the total
/// when the server counts it —, the size, the way back and on. A long list once had its pager under a frame of its
/// own height that scrolled apart from the page: two scrollbars, and the way on out of sight.
///
/// With no total, a page shorter than asked is the last: the routes never answer less than they were asked.
#[component]
pub fn ServerPager(
    lang: Lang,
    offset: u32,
    size: u32,
    shown: usize,
    #[props(default)] total: Option<u64>,
    on_offset: EventHandler<u32>,
    #[props(default)] on_size: Option<EventHandler<u32>>,
) -> Element {
    let l = lang;
    let shown_u32 = u32::try_from(shown).unwrap_or(u32::MAX);
    let from = offset + 1;
    let to = offset.saturating_add(shown_u32);
    let more = match total {
        Some(total) => u64::from(to) < total,
        None => shown_u32 >= size,
    };
    // A list that fits on its first page has nothing to turn, above it or under it.
    if offset == 0 && !more {
        return rsx! {};
    }
    let range = match total {
        Some(total) => fill(
            Text::CommonPageRange.get(l),
            &[
                ("from", &from.to_string()),
                ("to", &to.to_string()),
                ("total", &total.to_string()),
            ],
        ),
        None => fill(
            Text::CommonPageShown.get(l),
            &[("from", &from.to_string()), ("to", &to.to_string())],
        ),
    };
    rsx! {
        nav { class: "pager",
            span { class: "muted", "{range}" }
            if let Some(on_size) = on_size {
                select { aria_label: Text::CommonPageSize.get(l),
                    onchange: move |e| {
                        if let Ok(n) = e.value().parse::<u32>() { crate::theme::keep_page_size(n as usize); on_size.call(n); }
                    },
                    for n in PAGE_SIZES.iter().copied() {
                        option { key: "{n}", value: "{n}", selected: n == size as usize,
                            {fill(Text::CommonPerPage.get(l), &[("count", &n.to_string())])} }
                    }
                }
            }
            button { r#type: "button", disabled: offset == 0,
                onclick: move |_| on_offset.call(offset.saturating_sub(size)), {Text::CommonPrevious.get(l)} }
            button { r#type: "button", disabled: !more,
                onclick: move |_| on_offset.call(offset + size), {Text::CommonNext.get(l)} }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Direction, SortKey};

    fn sorted(mut keys: Vec<SortKey>, direction: Direction) -> Vec<SortKey> {
        keys.sort_by(|a, b| a.compare(b, direction));
        keys
    }

    #[test]
    fn an_empty_cell_goes_last_whichever_the_direction() {
        let keys = vec![
            SortKey::number(None),
            SortKey::number(Some(2)),
            SortKey::number(Some(9)),
        ];
        assert_eq!(
            sorted(keys.clone(), Direction::Ascending),
            [SortKey::Number(2), SortKey::Number(9), SortKey::Missing]
        );
        assert_eq!(
            sorted(keys, Direction::Descending),
            [SortKey::Number(9), SortKey::Number(2), SortKey::Missing]
        );
    }

    #[test]
    fn text_sorts_as_a_reader_does_case_aside() {
        let keys = vec![
            SortKey::text("beta"),
            SortKey::text("Alpha"),
            SortKey::text("  "),
        ];
        assert_eq!(
            sorted(keys, Direction::Ascending),
            [
                SortKey::text("alpha"),
                SortKey::text("beta"),
                SortKey::Missing
            ]
        );
    }
}
