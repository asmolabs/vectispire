//! One rule for every list that pages on request — Java's `ListWindow`.
//!
//! A `limit` past 500, an `offset` between two pages or one without a `limit` is a 400, never a
//! shorter page: a client silently given less than it asked for reads it as the end of the list.

/// A page of a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListWindow {
    limit: u32,
    offset: u32,
}

/// Why a window was refused; the message is the 400's detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidWindow {
    #[error("The limit is between 1 and 500.")]
    Limit,
    #[error("The offset is zero or a multiple of the limit.")]
    Offset,
    #[error("An offset is read with a limit; without either, the whole list is answered.")]
    OffsetWithoutLimit,
}

impl ListWindow {
    pub const MAX_LIMIT: u32 = 500;
    /// The first row alone — what a read of "the newest" asks a statement for.
    pub const FIRST: Self = Self {
        limit: 1,
        offset: 0,
    };

    pub fn new(limit: i64, offset: i64) -> Result<Self, InvalidWindow> {
        let limit = u32::try_from(limit)
            .ok()
            .filter(|l| (1..=Self::MAX_LIMIT).contains(l))
            .ok_or(InvalidWindow::Limit)?;
        let offset = u32::try_from(offset)
            .ok()
            .filter(|o| o % limit == 0)
            .ok_or(InvalidWindow::Offset)?;
        Ok(Self { limit, offset })
    }

    /// For lists that always page: the default limit when none is asked.
    pub fn with_default(
        limit: Option<i64>,
        offset: Option<i64>,
        default_limit: u32,
    ) -> Result<Self, InvalidWindow> {
        Self::new(
            limit.unwrap_or(i64::from(default_limit)),
            offset.unwrap_or(0),
        )
    }

    /// For lists that page on request: `None` answers the whole list, as before paging existed.
    pub fn requested(
        limit: Option<i64>,
        offset: Option<i64>,
    ) -> Result<Option<Self>, InvalidWindow> {
        match (limit, offset) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err(InvalidWindow::OffsetWithoutLimit),
            (Some(limit), offset) => Self::new(limit, offset.unwrap_or(0)).map(Some),
        }
    }

    #[must_use]
    pub const fn limit(self) -> u32 {
        self.limit
    }

    #[must_use]
    pub const fn offset(self) -> u32 {
        self.offset
    }

    /// Cuts an already-filtered list. The visibility is applied **before** the cut, or a page
    /// would come back short by what the caller may not see — and that gap is itself a leak.
    #[must_use]
    pub fn cut<T: Clone>(self, rows: &[T]) -> Vec<T> {
        let start = (self.offset as usize).min(rows.len());
        let end = start.saturating_add(self.limit as usize).min(rows.len());
        rows[start..end].to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_what_is_not_a_page() {
        assert_eq!(ListWindow::new(0, 0), Err(InvalidWindow::Limit));
        assert_eq!(ListWindow::new(501, 0), Err(InvalidWindow::Limit));
        assert_eq!(ListWindow::new(10, 5), Err(InvalidWindow::Offset));
        assert_eq!(ListWindow::new(10, -10), Err(InvalidWindow::Offset));
        assert_eq!(
            ListWindow::requested(None, Some(0)),
            Err(InvalidWindow::OffsetWithoutLimit)
        );
        assert_eq!(ListWindow::requested(None, None), Ok(None));
    }

    #[test]
    fn cuts_past_the_end_to_nothing() {
        let window = ListWindow::new(2, 4).expect("valid");
        assert_eq!(window.cut(&[1, 2, 3, 4, 5]), vec![5]);
        assert!(
            ListWindow::new(2, 6)
                .expect("valid")
                .cut(&[1, 2, 3])
                .is_empty()
        );
    }
}
