//! Maven's version order and its ranges — Java's `MavenVersion` (Maven's `ComparableVersion`) and
//! `MavenVersionRange`, what a `component_versions` rule allows on a `pkg:maven/` package.
//!
//! **ASCII digits only.** Java reads any Unicode decimal digit (`Character.isDigit`, `BigInteger`); no
//! Maven version is written in another script's digits, so one here reads as a qualifier — recorded in
//! `ARCHITECTURE.md`.

use super::Invalid;
use super::text::clip;
use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    /// Digits without their leading zeros (`BigInteger`'s value), compared by length then text.
    Int(String),
    Text(String),
    List(Vec<Self>),
}

const QUALIFIERS: [&str; 7] = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
const RELEASE: &str = "5";

fn comparable(qualifier: &str) -> String {
    QUALIFIERS.iter().position(|q| *q == qualifier).map_or_else(
        || format!("{}-{qualifier}", QUALIFIERS.len()),
        |i| i.to_string(),
    )
}

fn text_item(value: &str, followed_by_digit: bool) -> Item {
    let shorthand = if followed_by_digit && value.chars().count() == 1 {
        match value {
            "a" => "alpha",
            "b" => "beta",
            "m" => "milestone",
            other => other,
        }
    } else {
        value
    };
    let alias = match shorthand {
        "ga" | "final" | "release" => "",
        "cr" => "rc",
        other => other,
    };
    Item::Text(alias.to_owned())
}

fn int_item(digits: &str) -> Item {
    let trimmed = digits.trim_start_matches('0');
    Item::Int(if trimmed.is_empty() { "0" } else { trimmed }.to_owned())
}

impl Item {
    fn is_null(&self) -> bool {
        match self {
            Self::Int(value) => value == "0",
            Self::Text(value) => comparable(value) == RELEASE,
            Self::List(items) => items.is_empty(),
        }
    }

    /// `compareTo(null)` for `None`.
    fn compare(&self, other: Option<&Self>) -> Ordering {
        match (self, other) {
            (Self::Int(_), None) => {
                if self.is_null() {
                    Ordering::Equal
                } else {
                    Ordering::Greater
                }
            }
            (Self::Int(a), Some(Self::Int(b))) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
            (Self::Int(_), Some(_)) => Ordering::Greater,
            (Self::Text(value), None) => comparable(value).cmp(&RELEASE.to_owned()),
            (Self::Text(_), Some(Self::Int(_) | Self::List(_))) => Ordering::Less,
            (Self::Text(a), Some(Self::Text(b))) => comparable(a).cmp(&comparable(b)),
            (Self::List(items), None) => items
                .iter()
                .map(|item| item.compare(None))
                .find(|o| o.is_ne())
                .unwrap_or(Ordering::Equal),
            (Self::List(_), Some(Self::Int(_))) => Ordering::Less,
            (Self::List(_), Some(Self::Text(_))) => Ordering::Greater,
            (Self::List(left), Some(Self::List(right))) => {
                let length = left.len().max(right.len());
                for i in 0..length {
                    let result = match (left.get(i), right.get(i)) {
                        (None, None) => Ordering::Equal,
                        (None, Some(r)) => r.compare(None).reverse(),
                        (Some(l), r) => l.compare(r),
                    };
                    if result.is_ne() {
                        return result;
                    }
                }
                Ordering::Equal
            }
        }
    }
}

/// Removes the trailing null items of a list, stopping at the first that is neither null nor a list.
fn normalize(items: &mut Vec<Item>) {
    let mut index = items.len();
    while index > 0 {
        index -= 1;
        if items[index].is_null() {
            items.remove(index);
        } else if !matches!(items[index], Item::List(_)) {
            break;
        }
    }
}

/// A list being built, and the path of sub-lists from the root to the one being added to.
struct Builder {
    root: Vec<Item>,
    /// Indices of the open sub-lists, each the last element of its parent.
    path: Vec<usize>,
}

impl Builder {
    fn current(&mut self) -> &mut Vec<Item> {
        let mut list = &mut self.root;
        for _ in 0..self.path.len() {
            let last = list.len() - 1;
            let Some(Item::List(sub)) = list.get_mut(last) else {
                unreachable!("an open sub-list is the last element of its parent")
            };
            list = sub;
        }
        list
    }

    fn add(&mut self, item: Item) {
        self.current().push(item);
    }

    fn open(&mut self) {
        self.current().push(Item::List(Vec::new()));
        self.path.push(0);
    }

    /// Normalises every open list from the innermost out, as Java pops its stack.
    fn finish(mut self) -> Vec<Item> {
        while !self.path.is_empty() {
            normalize(self.current());
            self.path.pop();
        }
        normalize(&mut self.root);
        self.root
    }
}

fn item(digit: bool, text: &str) -> Item {
    if digit {
        int_item(text)
    } else {
        text_item(text, false)
    }
}

/// A version in Maven's order.
#[derive(Debug, Clone)]
pub struct MavenVersion {
    written: String,
    items: Item,
}

impl MavenVersion {
    #[must_use]
    pub fn of(version: &str) -> Self {
        let lower = vectispire_kernel::text::java_strip(version).to_lowercase();
        let chars: Vec<char> = lower.chars().collect();
        let mut list = Builder {
            root: Vec::new(),
            path: Vec::new(),
        };
        let mut digit = false;
        let mut start = 0;
        let slice = |from: usize, to: usize| chars[from..to].iter().collect::<String>();
        for (index, c) in chars.iter().enumerate() {
            match c {
                '.' => {
                    list.add(if index == start {
                        Item::Int("0".to_owned())
                    } else {
                        item(digit, &slice(start, index))
                    });
                    start = index + 1;
                }
                '-' => {
                    list.add(if index == start {
                        Item::Int("0".to_owned())
                    } else {
                        item(digit, &slice(start, index))
                    });
                    start = index + 1;
                    list.open();
                }
                c if c.is_ascii_digit() => {
                    if !digit && index > start {
                        if !list.current().is_empty() {
                            list.open();
                        }
                        list.add(text_item(&slice(start, index), true));
                        start = index;
                        list.open();
                    }
                    digit = true;
                }
                _ => {
                    if digit && index > start {
                        list.add(item(true, &slice(start, index)));
                        start = index;
                        list.open();
                    }
                    digit = false;
                }
            }
        }
        if chars.len() > start {
            if !digit && !list.current().is_empty() {
                list.open();
            }
            list.add(item(digit, &slice(start, chars.len())));
        }
        Self {
            written: version.to_owned(),
            items: Item::List(list.finish()),
        }
    }
}

impl PartialEq for MavenVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for MavenVersion {}

impl PartialOrd for MavenVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MavenVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.items.compare(Some(&other.items))
    }
}

impl std::fmt::Display for MavenVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.written)
    }
}

#[derive(Debug, Clone)]
struct Restriction {
    lower: Option<MavenVersion>,
    lower_inclusive: bool,
    upper: Option<MavenVersion>,
    upper_inclusive: bool,
}

impl Restriction {
    fn contains(&self, version: &MavenVersion) -> bool {
        if let Some(lower) = &self.lower {
            let order = version.cmp(lower);
            if order.is_lt() || (order.is_eq() && !self.lower_inclusive) {
                return false;
            }
        }
        self.upper.as_ref().is_none_or(|upper| {
            let order = version.cmp(upper);
            order.is_lt() || (order.is_eq() && self.upper_inclusive)
        })
    }
}

/// A Maven range: `[1.17,2.0)`, `[1.17.7]`, `(,2.0)`, a comma union of them.
#[derive(Debug, Clone)]
pub struct MavenVersionRange {
    restrictions: Vec<Restriction>,
}

fn refused(spec: &str, why: &str) -> Invalid {
    Invalid(format!(
        "The version range \"{}\" does not read: {why}.",
        clip(spec, 60)
    ))
}

impl MavenVersionRange {
    #[must_use]
    pub fn looks_like_range(spec: &str) -> bool {
        let text = vectispire_kernel::text::java_strip(spec);
        text.starts_with('[') || text.starts_with('(')
    }

    /// # Errors
    /// [`Invalid`] naming why it does not read.
    pub fn parse(spec: &str) -> Result<Self, Invalid> {
        let text = vectispire_kernel::text::java_strip(spec);
        if !Self::looks_like_range(text) {
            return Err(refused(text, "a range opens with [ or ("));
        }
        let mut restrictions: Vec<Restriction> = Vec::new();
        let mut rest = text;
        while rest.starts_with('[') || rest.starts_with('(') {
            let close = match (rest.find(']'), rest.find(')')) {
                (None, None) => return Err(refused(text, "a range closes with ] or )")),
                (Some(a), None) | (None, Some(a)) => a,
                (Some(a), Some(b)) => a.min(b),
            };
            let restriction = restriction(text, &rest[..=close])?;
            if let Some(previous) = restrictions.last() {
                let (Some(upper), Some(lower)) = (&previous.upper, &restriction.lower) else {
                    return Err(refused(
                        text,
                        "its ranges overlap — an unbounded side can only be the first range's lower or the last one's upper",
                    ));
                };
                let order = upper.cmp(lower);
                if order.is_gt()
                    || (order.is_eq() && previous.upper_inclusive && restriction.lower_inclusive)
                {
                    return Err(refused(
                        text,
                        "its ranges overlap or are out of order — write them from the lowest up",
                    ));
                }
            }
            restrictions.push(restriction);
            rest = vectispire_kernel::text::java_strip(&rest[close + 1..]);
            if let Some(after) = rest.strip_prefix(',') {
                rest = vectispire_kernel::text::java_strip(after);
                if rest.is_empty() {
                    return Err(refused(
                        text,
                        "a comma between ranges is followed by another range",
                    ));
                }
            }
        }
        if !rest.is_empty() {
            return Err(refused(
                text,
                &format!(
                    "\"{}\" follows the ranges — a version allowed on its own is a separate entry of the list",
                    clip(rest, 40)
                ),
            ));
        }
        Ok(Self { restrictions })
    }

    /// A range when it reads as one; `None` otherwise.
    #[must_use]
    pub fn read(spec: &str) -> Option<Self> {
        Self::looks_like_range(spec)
            .then(|| Self::parse(spec).ok())
            .flatten()
    }

    #[must_use]
    pub fn contains(&self, version: &str) -> bool {
        let candidate = MavenVersion::of(version);
        self.restrictions.iter().any(|r| r.contains(&candidate))
    }
}

fn restriction(whole: &str, spec: &str) -> Result<Restriction, Invalid> {
    let lower_inclusive = spec.starts_with('[');
    let upper_inclusive = spec.ends_with(']');
    let inner = vectispire_kernel::text::java_strip(&spec[1..spec.len() - 1]);
    let Some(comma) = inner.find(',') else {
        if !lower_inclusive || !upper_inclusive {
            return Err(refused(
                whole,
                "a single version is written in square brackets, [1.0]",
            ));
        }
        let only = bound(whole, inner)?.ok_or_else(|| refused(whole, "[] names no version"))?;
        return Ok(Restriction {
            lower: Some(only.clone()),
            lower_inclusive: true,
            upper: Some(only),
            upper_inclusive: true,
        });
    };
    let lower = bound(whole, &inner[..comma])?;
    let upper = bound(whole, &inner[comma + 1..])?;
    if (lower.is_none() && lower_inclusive) || (upper.is_none() && upper_inclusive) {
        return Err(refused(
            whole,
            "an unbounded side is written with a parenthesis, (,2.0) or [1.0,)",
        ));
    }
    if lower.is_none() && upper.is_none() {
        return Err(refused(
            whole,
            "it bounds nothing and admits every version — bind component_present to ask for the package whatever its version",
        ));
    }
    if let (Some(l), Some(u)) = (&lower, &upper) {
        let order = l.cmp(u);
        if order.is_gt() {
            return Err(refused(
                whole,
                &format!("its lower bound {l} is above its upper bound {u}"),
            ));
        }
        if order.is_eq() && !(lower_inclusive && upper_inclusive) {
            return Err(refused(
                whole,
                &format!("it admits no version — one version is written [{l}]"),
            ));
        }
    }
    Ok(Restriction {
        lower,
        lower_inclusive,
        upper,
        upper_inclusive,
    })
}

fn bound(whole: &str, text: &str) -> Result<Option<MavenVersion>, Invalid> {
    let bound = vectispire_kernel::text::java_strip(text);
    if bound.is_empty() {
        return Ok(None);
    }
    if bound.contains(',')
        || bound.chars().any(|c| {
            matches!(c, '[' | ']' | '(' | ')')
                || vectispire_kernel::text::is_java_whitespace(c)
                || crate::plugins::has_control(&c.to_string())
        })
    {
        return Err(refused(
            whole,
            &format!("\"{}\" is not a version", clip(bound, 40)),
        ));
    }
    Ok(Some(MavenVersion::of(bound)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(a: &str, b: &str) -> Ordering {
        MavenVersion::of(a).cmp(&MavenVersion::of(b))
    }

    #[test]
    fn maven_order() {
        assert_eq!(order("1.0", "1"), Ordering::Equal);
        assert_eq!(order("1.0-alpha-1", "1.0"), Ordering::Less);
        assert_eq!(order("1.0-SNAPSHOT", "1.0-rc1"), Ordering::Greater);
        assert_eq!(order("1.0-ga", "1.0"), Ordering::Equal);
        assert_eq!(order("1.0-sp", "1.0"), Ordering::Greater);
        assert_eq!(order("2.10", "2.9"), Ordering::Greater);
        assert_eq!(order("1.0a1", "1.0-alpha-1"), Ordering::Equal);
    }

    #[test]
    fn ranges() {
        let range = MavenVersionRange::parse("[1.17,2.0)").expect("a range");
        assert!(range.contains("1.17.7"));
        assert!(!range.contains("2.0"));
        assert!(MavenVersionRange::parse("(,)").is_err());
        assert!(MavenVersionRange::parse("[2.0,1.0]").is_err());
        assert!(MavenVersionRange::parse("[1.0,2.0),[1.5,3.0)").is_err());
        assert!(MavenVersionRange::parse("[1.0] 2.0").is_err());
    }
}
