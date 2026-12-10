//! A repository's OWASP report as a document — Java's `OwaspReportPdf` and `OwaspReportWords`, served by
//! `GET /api/v1/repositories/{id}/owasp-review/export.pdf`.
//!
//! **The provenance and the caveat come first**: the page is forwarded away from the screen that carried
//! them, and a reader who takes model prose for scanner output acts on a sentence nobody verified. **The
//! grid comes before the prose**: what the rules say of each category, so the model's "not evidenced" can be
//! checked against the evidence. **The document's own words follow the reader's language; the model's text
//! is printed as written**, from the blocks the screen shows — Markdown is never interpreted twice.

use super::{
    BOLD_9, BOLD_10, BOLD_12, BOLD_16, Brand, Document, LINE, REGULAR_9, REGULAR_10, Rgb, Step,
    stamp,
};
use crate::advisor::AdviceLanguage;
use crate::owasp::coverage::{CoverageLine, Grid, State};
use crate::owasp::markdown::{self, Kind};
use vectispire_kernel::instant::Instant;

const INK: Rgb = Rgb(0x1F, 0x2A, 0x37);
const ACCENT: Rgb = Rgb(0x9A, 0x3F, 0x3F);
const MUTED: Rgb = Rgb(0x6B, 0x72, 0x80);
const BAND: Rgb = Rgb(0xF3, 0xF4, 0xF6);

/// What the report is about and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject<'a> {
    pub target_name: &'a str,
    pub branch: &'a str,
    pub project_version: Option<&'a str>,
    /// Recorded on the page: two reports by different models are not comparable unawares.
    pub model: &'a str,
    pub scan_id: i64,
    pub scan_at: Option<Instant>,
    /// When the report was written — the stored review's creation, not the export's.
    pub generated_at: Instant,
    pub open_issues: i64,
    pub brand: &'a Brand,
    /// The model was handed each finding's category; an older report was placed by the model itself.
    pub placed_by_rule: bool,
}

/// The document's own words, in English and in French — `OwaspReportWords`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Words {
    Title,
    Version,
    OpenFindings,
    BuiltFrom,
    ScannedAt,
    WrittenBy,
    Generated,
    HowToRead,
    ReadFacts,
    ReadPlacedByRule,
    ReadPlacedByModel,
    ReadCaveat,
    BodyAsWritten,
    GridTitle,
    GridIntro,
    GridFigures,
    StateFindings,
    StateNotMeasured,
    StateNotCovered,
    StateNoFinding,
    EmptyReport,
    Footer,
}

impl Words {
    /// The template, `%s` and `%d` standing for the values [`Self::with`] puts in.
    const fn template(self, language: AdviceLanguage) -> &'static str {
        let french = matches!(language, AdviceLanguage::French);
        match self {
            Self::Title if french => "OWASP Top 10:2021 — rapport de posture",
            Self::Title => "OWASP Top 10:2021 — posture report",
            Self::Version => "version %s",
            Self::OpenFindings if french => "Constats ouverts au moment de la rédaction : %d",
            Self::OpenFindings => "Open findings at the time of writing: %d",
            Self::BuiltFrom if french => "Établi à partir du scan #%d",
            Self::BuiltFrom => "Built from scan #%d",
            Self::ScannedAt if french => " du %s",
            Self::ScannedAt => " of %s",
            Self::WrittenBy if french => "Rédigé par %s",
            Self::WrittenBy => "Written by %s",
            Self::Generated if french => "Généré le %s",
            Self::Generated => "Generated %s",
            Self::HowToRead if french => "Comment le lire",
            Self::HowToRead => "How to read this",
            Self::ReadFacts if french => {
                "Chaque fait ci-dessous provient d'un scanner automatisé. "
            }
            Self::ReadFacts => "Every fact below comes from an automated scanner. ",
            Self::ReadPlacedByRule if french => {
                "Chaque constat figure sous la catégorie OWASP où le placent les règles de Vectispire — le même placement que la grille de couverture OWASP — et un constat qu'elles ne placent nulle part est listé à part. Un modèle de langage les a regroupés et a rédigé le texte ; "
            }
            Self::ReadPlacedByRule => {
                "Each finding sits under the OWASP category Vectispire's own rules place it in — the same placement as the OWASP coverage grid — and a finding they place nowhere is listed apart. A language model grouped them and wrote the prose; "
            }
            Self::ReadPlacedByModel if french => {
                "Un modèle de langage a regroupé ces constats sous les catégories OWASP et a rédigé le texte ; "
            }
            Self::ReadPlacedByModel => {
                "A language model grouped those findings under the OWASP categories and wrote the prose; "
            }
            Self::ReadCaveat if french => {
                "il n'a rien détecté lui-même, et rien de ce qu'il dit ne devient une issue ni n'atteint une barrière. Une catégorie sans constat n'est pas un certificat de bonne santé : soit aucun scanner d'ici ne peut l'examiner, soit aucun n'est réglé pour, soit l'un d'eux a examiné la part qu'il peut voir et n'y a rien trouvé d'ouvert. La grille de couverture OWASP ci-dessous dit lequel."
            }
            Self::ReadCaveat => {
                "it detected nothing itself, and nothing it says becomes an issue or reaches a build gate. A category with no finding is not a clean bill of health: either no scanner here can examine it, or none is set to, or one examined the part it can see and found nothing open. The OWASP coverage grid below says which."
            }
            // Said only where the labels are not English: the model is asked in English and its language
            // is not recorded, so the line says the text is as written rather than naming a language.
            Self::BodyAsWritten if french => {
                "Le texte rédigé par le modèle, après la grille, est reproduit tel qu'il l'a écrit et dans sa langue : seuls les libellés de ce document sont traduits."
            }
            Self::BodyAsWritten => "",
            Self::GridTitle if french => "Couverture de l'OWASP Top 10:2021, par règle",
            Self::GridTitle => "OWASP Top 10:2021 coverage, by rule",
            Self::GridIntro if french => {
                "Calculée pour ce dépôt par les règles de Vectispire à la génération de ce document — non par le modèle, et non à la date du scan dont le rapport est tiré."
            }
            Self::GridIntro => {
                "Computed for this repository by Vectispire's rules when this document was generated — not by the model, and not as of the scan the report was written from."
            }
            Self::GridFigures if french => {
                "%d catégories sur 10 qu'un scanner d'ici peut voir  ·  %d avec des constats ouverts  ·  %d couvertes mais non mesurées"
            }
            Self::GridFigures => {
                "%d of 10 categories any scanner here can see  ·  %d with open findings  ·  %d covered but unmeasured"
            }
            Self::StateFindings if french => "Constats (%d)",
            Self::StateFindings => "Findings (%d)",
            Self::StateNotMeasured if french => "Non mesurée",
            Self::StateNotMeasured => "Not measured",
            Self::StateNotCovered if french => "Aucun scanner ici",
            Self::StateNotCovered => "No scanner here",
            Self::StateNoFinding if french => "Rien trouvé",
            Self::StateNoFinding => "Nothing found",
            Self::EmptyReport if french => "Le modèle a renvoyé un rapport vide.",
            Self::EmptyReport => "The model returned an empty report.",
            Self::Footer if french => "%s — rapport OWASP Top 10:2021 — %s",
            Self::Footer => "%s — OWASP Top 10:2021 report — %s",
        }
    }

    fn of(self, language: AdviceLanguage) -> String {
        self.template(language).to_owned()
    }

    /// `String.format(Locale.ROOT, template, values)` for the `%s` and `%d` these templates hold, each
    /// value in turn.
    fn with(self, language: AdviceLanguage, values: &[&dyn std::fmt::Display]) -> String {
        let template = self.template(language);
        let mut out = String::with_capacity(template.len() + 16);
        let mut values = values.iter();
        let mut rest = template;
        while let Some(at) = rest.find('%') {
            out.push_str(&rest[..at]);
            let spec = rest.get(at + 1..at + 2).unwrap_or("");
            if matches!(spec, "s" | "d") {
                if let Some(value) = values.next() {
                    out.push_str(&value.to_string());
                }
                rest = &rest[at + 2..];
            } else {
                out.push('%');
                rest = &rest[at + 1..];
            }
        }
        out.push_str(rest);
        out
    }
}

/// A line's state in words, with its count where it has one.
fn state(line: &CoverageLine, language: AdviceLanguage) -> String {
    match line.state {
        State::Findings => Words::StateFindings.with(language, &[&line.findings]),
        State::NotMeasured => Words::StateNotMeasured.of(language),
        State::NotCovered => Words::StateNotCovered.of(language),
        State::NoFinding => Words::StateNoFinding.of(language),
    }
}

/// The cover, the grid, then the model's text; the footer names the report and the repository.
#[must_use]
pub fn document(
    subject: &Subject<'_>,
    report: &str,
    grid: &Grid,
    language: AdviceLanguage,
) -> Document {
    let mut document = Document::default();
    cover(&mut document, subject, language);
    coverage(&mut document, grid, language);
    body(&mut document, report, language);
    document.footer =
        Some(Words::Footer.with(language, &[&subject.brand.as_str(), &subject.target_name]));
    document
}

fn cover(document: &mut Document, subject: &Subject<'_>, language: AdviceLanguage) {
    document.coloured(Words::Title.of(language), BOLD_16, INK);
    document.steps.push(Step::Rule(ACCENT));
    document.gap();

    document.coloured(subject.target_name, BOLD_12, INK);
    let version = subject
        .project_version
        .filter(|v| !vectispire_kernel::text::is_java_blank(v))
        .map_or_else(String::new, |version| {
            format!("  ·  {}", Words::Version.with(language, &[&version]))
        });
    document.coloured(format!("{}{version}", subject.branch), REGULAR_10, MUTED);
    document.gap();

    document.steps.push(Step::Band {
        height: LINE * 4.4,
        color: BAND,
    });
    document.coloured(
        Words::OpenFindings.with(language, &[&subject.open_issues]),
        REGULAR_10,
        INK,
    );
    let scanned = subject.scan_at.map_or_else(String::new, |at| {
        Words::ScannedAt.with(language, &[&stamp(at)])
    });
    document.coloured(
        format!(
            "{}{scanned}",
            Words::BuiltFrom.with(language, &[&subject.scan_id])
        ),
        REGULAR_10,
        INK,
    );
    document.coloured(
        Words::WrittenBy.with(language, &[&subject.model]),
        REGULAR_10,
        INK,
    );
    document.coloured(
        Words::Generated.with(language, &[&stamp(subject.generated_at)]),
        REGULAR_10,
        INK,
    );
    document.gap();
    document.gap();

    // The caveat before the content, and in the document rather than beside it.
    document.coloured(Words::HowToRead.of(language), BOLD_10, INK);
    let placed = if subject.placed_by_rule {
        Words::ReadPlacedByRule
    } else {
        Words::ReadPlacedByModel
    };
    document.paragraph(
        format!(
            "{}{}{}",
            Words::ReadFacts.of(language),
            placed.of(language),
            Words::ReadCaveat.of(language)
        ),
        REGULAR_9,
        0.0,
    );
    if language != AdviceLanguage::English {
        document.gap();
        document.paragraph(Words::BodyAsWritten.of(language), REGULAR_9, 0.0);
    }
    document.gap();
    document.steps.push(Step::Rule(MUTED));
    document.gap();
}

fn coverage(document: &mut Document, grid: &Grid, language: AdviceLanguage) {
    document.coloured(Words::GridTitle.of(language), BOLD_12, INK);
    document.steps.push(Step::Rule(MUTED));
    document.paragraph(Words::GridIntro.of(language), REGULAR_9, 0.0);
    document.paragraph(
        Words::GridFigures.with(
            language,
            &[&grid.covered, &grid.with_findings, &grid.unmeasured],
        ),
        REGULAR_9,
        0.0,
    );
    document.gap();
    for line in &grid.lines {
        document.steps.push(Step::TableRow {
            left: format!("{}  {}", line.id, line.title),
            right: format!(
                "{} — {}",
                state(line, language),
                crate::owasp::reason(&line.because, &line.reason, language)
            ),
            left_width: 160.0,
            fonts: (BOLD_9, REGULAR_9),
            colors: (INK, INK),
        });
    }
    document.gap();
    document.steps.push(Step::Rule(MUTED));
    document.gap();
}

fn body(document: &mut Document, report: &str, language: AdviceLanguage) {
    let blocks = markdown::parse(report);
    if blocks.is_empty() {
        document.paragraph(Words::EmptyReport.of(language), REGULAR_10, 0.0);
        return;
    }
    // Spacing belongs to the page, not to the blocks: the screen has margins, the page millimetres.
    let mut previous: Option<Kind> = None;
    for block in &blocks {
        let list_item = matches!(block.kind, Kind::Bullet | Kind::Numbered);
        if previous == Some(Kind::Paragraph)
            || (!list_item && matches!(previous, Some(Kind::Bullet | Kind::Numbered)))
        {
            document.gap();
        }
        previous = Some(block.kind);

        match block.kind {
            Kind::Category => {
                document.gap();
                document.steps.push(Step::Band {
                    height: LINE * 1.5,
                    color: BAND,
                });
                document.coloured(block.text.as_str(), BOLD_12, ACCENT);
            }
            Kind::Heading => {
                document.gap();
                let major = block.level <= 2;
                document.coloured(
                    block.text.as_str(),
                    if major { BOLD_12 } else { BOLD_10 },
                    INK,
                );
                if major {
                    document.steps.push(Step::Rule(MUTED));
                }
            }
            // The marker apart from the text, so the wrapped remainder lines up under the first word.
            Kind::Bullet => {
                document.coloured("\u{2022}", REGULAR_10, ACCENT);
                document.steps.push(Step::Up);
                document.paragraph(block.text.as_str(), REGULAR_10, 14.0);
            }
            Kind::Numbered => {
                document.coloured(
                    format!("{}.", block.marker.as_deref().unwrap_or_default()),
                    BOLD_10,
                    ACCENT,
                );
                document.steps.push(Step::Up);
                document.paragraph(block.text.as_str(), REGULAR_10, 18.0);
            }
            Kind::Blockquote => {
                document.gap();
                document.steps.push(Step::Callout {
                    text: block.text.clone(),
                    font: REGULAR_9,
                    background: BAND,
                    accent: ACCENT,
                });
            }
            Kind::Table => table(document, block),
            Kind::Paragraph => document.paragraph(block.text.as_str(), REGULAR_10, 0.0),
        }
    }
}

fn table(document: &mut Document, block: &markdown::Block) {
    document.gap();
    if let Some(headers) = block.headers.as_ref().filter(|h| !h.is_empty()) {
        document.steps.push(Step::TableRow {
            left: headers[0].clone(),
            right: headers.get(1).cloned().unwrap_or_default(),
            left_width: 160.0,
            fonts: (BOLD_9, BOLD_9),
            colors: (ACCENT, ACCENT),
        });
        document.steps.push(Step::Rule(MUTED));
    }
    for row in block.rows.iter().flatten() {
        match row.as_slice() {
            [left, right, ..] => document.steps.push(Step::TableRow {
                left: left.clone(),
                right: right.clone(),
                left_width: 160.0,
                fonts: (BOLD_9, REGULAR_9),
                colors: (INK, INK),
            }),
            [only] => document.paragraph(only.as_str(), REGULAR_9, 0.0),
            [] => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_take_their_values_in_order() {
        assert_eq!(
            Words::GridFigures.with(AdviceLanguage::English, &[&3, &1, &0]),
            "3 of 10 categories any scanner here can see  ·  1 with open findings  ·  0 covered but unmeasured"
        );
        assert_eq!(
            Words::Footer.with(AdviceLanguage::French, &[&"Acme", &"repo"]),
            "Acme — rapport OWASP Top 10:2021 — repo"
        );
        assert_eq!(
            Words::BuiltFrom.with(AdviceLanguage::French, &[&32]),
            "Établi à partir du scan #32"
        );
    }
}
