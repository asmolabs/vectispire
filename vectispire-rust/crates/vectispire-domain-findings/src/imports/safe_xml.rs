//! An uploaded XML document read as a stream of elements, **resolving nothing** — Java's `SafeXml` in
//! its `NAMED_ONLY` mode, the one the coverage and test reports use.
//!
//! **No entity is ever defined, and no DTD is ever loaded.** `quick-xml` has no DTD support at all: a
//! DOCTYPE is handed over as text and acted on by nobody. JaCoCo and Cobertura open their reports with
//! one that names its DTD, so that form is tolerated — and never fetched, which a `SYSTEM "http://…"`
//! would otherwise make a request from this host on the uploader's behalf. A DOCTYPE carrying an
//! internal subset (`[ … ]`, where entities are declared — `<!ENTITY x SYSTEM "file:///etc/passwd">`, a
//! billion laughs) is refused outright. A reference to anything but XML's five entities and character
//! references is refused in text; in an attribute of a document naming a DTD it reads as nothing, as
//! the JDK leaves it (a count then reads as no count and is refused), and without a DTD the document is
//! not well-formed.
//!
//! **Bounds**: nesting at 64, attributes at 64 per element (namespace declarations are not attributes),
//! and the element count against a [`Budget`] shared by every document of one upload — a zip of five
//! thousand files is one budget. The bytes are the caller's ceiling.
//!
//! The document is UTF-8 — what every coverage and test report writer emits; one in another encoding
//! is refused as not well-formed rather than decoded.

use super::InvalidReport;
use quick_xml::XmlVersion;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

pub const MAX_DEPTH: usize = 64;
pub const MAX_ATTRIBUTES: usize = 64;

/// How many elements an upload may still hold, whatever the number of documents in it.
#[derive(Debug)]
pub struct Budget {
    max: u64,
    left: u64,
    /// The upload as its sender knows it — "The coverage report", "The test report".
    whole: &'static str,
}

impl Budget {
    #[must_use]
    pub const fn new(max: u64, whole: &'static str) -> Self {
        Self {
            max,
            left: max,
            whole,
        }
    }

    fn spend(&mut self) -> bool {
        match self.left.checked_sub(1) {
            Some(left) => {
                self.left = left;
                true
            }
            None => false,
        }
    }
}

/// An element as it starts: its local name, its depth (the root is 1), its attributes by local name.
#[derive(Debug)]
pub struct Element {
    pub name: String,
    pub depth: usize,
    attributes: Vec<(String, String)>,
}

impl Element {
    /// The attribute's value, matched by its local name in any namespace; `None` when absent.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// What a reader does as the elements go by.
pub trait Handler {
    fn start(&mut self, element: &Element) -> Result<(), InvalidReport>;
    fn end(&mut self, _name: &str, _depth: usize) -> Result<(), InvalidReport> {
        Ok(())
    }
    /// Character data inside an element, its references resolved — in pieces, as it comes: a text
    /// broken by a reference arrives as several calls. Nothing by default: the reports read attributes.
    fn text(&mut self, _text: &str) -> Result<(), InvalidReport> {
        Ok(())
    }
}

/// What a DOCTYPE does to a document: tolerated when it only names its DTD (JaCoCo and Cobertura open
/// with one), or refused outright (`SafeXml.Doctype.REFUSED` — a workbook part never carries one, so
/// one that does was edited by hand to carry it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doctype {
    NamedOnly,
    Refused,
}

/// Reads one document to its end, calling `handler` on every element. `what` is the document as its
/// producer knows it — "The JaCoCo report", "Entry TEST-a.xml".
pub fn read(
    document: &[u8],
    what: &str,
    budget: &mut Budget,
    handler: &mut impl Handler,
) -> Result<(), InvalidReport> {
    read_with(document, what, budget, handler, Doctype::NamedOnly)
}

/// [`read`], with the DOCTYPE treated as `doctype` says.
pub fn read_with(
    document: &[u8],
    what: &str,
    budget: &mut Budget,
    handler: &mut impl Handler,
    doctype: Doctype,
) -> Result<(), InvalidReport> {
    let mut reader = Reader::from_reader(document);
    let config = reader.config_mut();
    config.check_end_names = true;
    config.check_comments = true;
    config.allow_unmatched_ends = false;
    config.allow_dangling_amp = false;
    config.expand_empty_elements = false;
    config.trim_text(false);

    let malformed = |reader: &Reader<&[u8]>| {
        let at = usize::try_from(reader.buffer_position())
            .unwrap_or(document.len())
            .min(document.len());
        let before = &document[..at];
        let line = before.iter().filter(|b| **b == b'\n').count() + 1;
        let start = before
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |newline| newline + 1);
        let column = String::from_utf8_lossy(&before[start..]).chars().count() + 1;
        InvalidReport(format!(
            "{what} is not well-formed XML (line {line}, column {column})."
        ))
    };

    let mut depth = 0_usize;
    let mut seen_root = false;
    let mut named_dtd = false;
    let mut open: Vec<String> = Vec::new();
    loop {
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => return Err(malformed(&reader)),
        };
        match event {
            Event::DocType(_) if doctype == Doctype::Refused => {
                return Err(InvalidReport(format!(
                    "{what} carries a DOCTYPE, which this document never needs; it is not read."
                )));
            }
            Event::DocType(declaration) => {
                // A public identifier cannot hold `[`: its presence is the subset's opening bracket.
                if declaration.contains('[') || declaration.contains("<!") {
                    return Err(InvalidReport(format!(
                        "{what} declares an internal DTD subset, where entities are declared; it is not read. A DOCTYPE that only names its DTD is accepted, and the DTD is never loaded."
                    )));
                }
                named_dtd = true;
            }
            Event::Start(start) | Event::Empty(start) if depth == 0 && seen_root => {
                drop(start);
                return Err(malformed(&reader));
            }
            Event::Start(start) => {
                depth += 1;
                let element = element(&start, depth, what, budget, named_dtd)
                    .map_err(|refusal| refusal.unwrap_or_else(|| malformed(&reader)))?;
                seen_root = true;
                handler.start(&element)?;
                open.push(element.name);
            }
            Event::Empty(start) => {
                depth += 1;
                let element = element(&start, depth, what, budget, named_dtd)
                    .map_err(|refusal| refusal.unwrap_or_else(|| malformed(&reader)))?;
                seen_root = true;
                handler.start(&element)?;
                handler.end(&element.name, depth)?;
                depth -= 1;
            }
            Event::End(_) => {
                let Some(name) = open.pop() else {
                    return Err(malformed(&reader));
                };
                handler.end(&name, depth)?;
                depth -= 1;
            }
            Event::Text(text) => {
                if depth == 0 {
                    if !text.chars().all(|c| matches!(c, ' ' | '\t' | '\n' | '\r')) {
                        return Err(malformed(&reader));
                    }
                } else {
                    // Line ends normalised as XML 1.0 says, as the JDK's reader hands them on.
                    handler.text(&text.xml10_content())?;
                }
            }
            Event::CData(data) => {
                if depth == 0 {
                    return Err(malformed(&reader));
                }
                handler.text(&data.xml10_content())?;
            }
            Event::GeneralRef(reference) => {
                if depth == 0 {
                    return Err(malformed(&reader));
                }
                if reference.is_char_ref() {
                    let Ok(Some(character)) = reference.resolve_char_ref() else {
                        return Err(malformed(&reader));
                    };
                    handler.text(character.encode_utf8(&mut [0; 4]))?;
                } else if let Some(entity) = resolve_predefined_entity(&reference) {
                    handler.text(entity)?;
                } else {
                    if !named_dtd {
                        return Err(malformed(&reader));
                    }
                    return Err(InvalidReport(format!(
                        "{what} refers to the entity &{}; — entities are not expanded.",
                        &*reference
                    )));
                }
            }
            Event::Eof => {
                if depth != 0 || !seen_root {
                    return Err(malformed(&reader));
                }
                return Ok(());
            }
            // The declaration, comments, processing instructions: nothing any reader takes a value from.
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
        }
    }
}

/// The element's bounds checked and its attributes read. `Err(None)`: not well-formed (the caller
/// knows where); `Err(Some(_))`: refused in words.
fn element(
    start: &BytesStart<'_>,
    depth: usize,
    what: &str,
    budget: &mut Budget,
    named_dtd: bool,
) -> Result<Element, Option<InvalidReport>> {
    if depth > MAX_DEPTH {
        return Err(Some(InvalidReport(format!(
            "{what} nests elements deeper than {MAX_DEPTH}."
        ))));
    }
    let mut attributes = Vec::new();
    let mut raw = start.attributes();
    raw.with_checks(true);
    for attribute in raw {
        let attribute = attribute.map_err(|_| None)?;
        let key = attribute.key.as_ref();
        if key == "xmlns" || key.starts_with("xmlns:") {
            continue;
        }
        // Attribute-value normalisation (a line break or a tab is a space), XML's five entities and the
        // character references; an undeclared entity reads as nothing under a named DTD, as the JDK
        // leaves it, and is not well-formed without one.
        let value = if named_dtd {
            attribute.normalized_value_with(XmlVersion::Explicit1_0, 1, |entity| {
                resolve_predefined_entity(entity).or(Some(""))
            })
        } else {
            attribute.normalized_value(XmlVersion::Explicit1_0)
        }
        .map_err(|_| None)?;
        let local = attribute.key.local_name();
        attributes.push((local.as_ref().to_owned(), value.into_owned()));
    }
    if attributes.len() > MAX_ATTRIBUTES {
        return Err(Some(InvalidReport(format!(
            "{what} has an element with more than {MAX_ATTRIBUTES} attributes."
        ))));
    }
    if !budget.spend() {
        return Err(Some(InvalidReport(format!(
            "{} holds more than {} XML elements.",
            budget.whole, budget.max
        ))));
    }
    Ok(Element {
        name: start.local_name().as_ref().to_owned(),
        depth,
        attributes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Names(Vec<(String, usize, Option<String>)>);

    impl Handler for Names {
        fn start(&mut self, element: &Element) -> Result<(), InvalidReport> {
            self.0.push((
                element.name.clone(),
                element.depth,
                element.attribute("name").map(str::to_owned),
            ));
            Ok(())
        }
    }

    fn names(document: &str) -> Result<Vec<(String, usize, Option<String>)>, InvalidReport> {
        let mut handler = Names::default();
        read(
            document.as_bytes(),
            "The report",
            &mut Budget::new(1_000, "The upload"),
            &mut handler,
        )
        .map(|()| handler.0)
    }

    fn refused(document: &str) -> String {
        names(document).expect_err("refused").0
    }

    #[test]
    fn elements_go_by_with_their_local_names_and_attributes() {
        let read = names(
            "<?xml version=\"1.0\"?><!-- x --><r:report xmlns:r=\"urn:x\" r:name=\"a &amp; b&#33;\n\tc\"><p name='x'/></r:report>",
        )
        .expect("read");
        assert_eq!(
            read,
            [
                ("report".to_owned(), 1, Some("a & b!  c".to_owned())),
                ("p".to_owned(), 2, Some("x".to_owned()))
            ]
        );
    }

    #[test]
    fn a_named_dtd_is_tolerated_and_an_internal_subset_refused() {
        assert!(
            names(
                "<!DOCTYPE report PUBLIC \"-//JACOCO//DTD Report 1.1//EN\" \"report.dtd\"><report/>"
            )
            .is_ok()
        );
        assert!(names("<?xml version=\"1.0\"?><!DOCTYPE coverage SYSTEM \"http://127.0.0.1:1/coverage-04.dtd\"><coverage/>").is_ok());
        let xxe = refused(
            "<?xml version=\"1.0\"?><!DOCTYPE report [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><report name=\"&xxe;\"/>",
        );
        assert!(xxe.contains("internal DTD subset"), "{xxe}");
        assert!(!xxe.contains("passwd"));
        let mut laughs = String::from("<!ENTITY l0 \"lol\">");
        for i in 1..10 {
            laughs.push_str(&format!(
                "<!ENTITY l{i} \"{}\">",
                format!("&l{};", i - 1).repeat(10)
            ));
        }
        assert!(
            refused(&format!(
                "<?xml version=\"1.0\"?><!DOCTYPE report [{laughs}]><report name=\"&l9;\"/>"
            ))
            .contains("internal DTD subset")
        );
    }

    #[test]
    fn an_undeclared_entity_is_refused_in_text_and_reads_as_nothing_in_an_attribute_under_a_named_dtd()
     {
        let dtd = "<?xml version=\"1.0\"?><!DOCTYPE coverage SYSTEM \"http://127.0.0.1:1/c.dtd\">";
        assert!(
            refused(&format!("{dtd}<coverage>&injected;</coverage>"))
                .contains("entities are not expanded")
        );
        assert_eq!(
            names(&format!("{dtd}<coverage name=\"&injected;\"/>")).expect("read")[0]
                .2
                .as_deref(),
            Some("")
        );
        assert!(refused("<coverage name=\"&injected;\"/>").contains("not well-formed"));
        assert!(refused("<coverage>&injected;</coverage>").contains("not well-formed"));
    }

    #[test]
    fn what_is_not_well_formed() {
        for document in [
            "<report><counter",
            "<testsuite name=\"s\"><testcase name=\"a\">",
            "<a></b>",
            "<a/><b/>",
            "text<a/>",
            "",
            "<a x=\"1\" x=\"2\"/>",
            "<a>&</a>",
        ] {
            assert!(
                refused(document).contains("is not well-formed XML (line "),
                "{document}"
            );
        }
        assert_eq!(
            refused("<a>\n  <b>\n</a>"),
            "The report is not well-formed XML (line 3, column 5)."
        );
    }

    #[test]
    fn the_bounds() {
        let deep = format!("{}{}", "<g>".repeat(65), "</g>".repeat(65));
        assert!(refused(&deep).contains("deeper than 64"));
        assert!(names(&format!("{}{}", "<g>".repeat(64), "</g>".repeat(64))).is_ok());
        let attributes: String = (0..65).map(|i| format!(" a{i}=\"x\"")).collect();
        assert!(refused(&format!("<a{attributes}/>")).contains("more than 64 attributes"));
        let mut budget = Budget::new(2, "The upload");
        let outcome = read(
            b"<a><b/><c/></a>",
            "The report",
            &mut budget,
            &mut Names::default(),
        );
        assert_eq!(
            outcome.unwrap_err().0,
            "The upload holds more than 2 XML elements."
        );
    }
}
