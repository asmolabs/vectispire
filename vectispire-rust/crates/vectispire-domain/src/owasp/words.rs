//! A line's reason in the two languages the interface is read in — Java's `OwaspReportWords.reason`, for
//! the files that leave the server with no screen to translate them (the grid's CSV). The English is the
//! domain's own sentence; the French the interface's words for the same code and values.

use super::coverage::{CoverageReason, Gap, GapCount, ReasonCode};
use crate::advisor::AdviceLanguage;

/// Why a line reads what it reads, in `language`: its `because` in English, its code and values in the
/// interface's French — what the CSV writes, and what the screen shows.
#[must_use]
pub fn reason(because: &str, reason: &CoverageReason, language: AdviceLanguage) -> String {
    if language != AdviceLanguage::French {
        return because.to_owned();
    }
    let types = reason
        .types
        .iter()
        .map(|t| french_type(t))
        .collect::<Vec<_>>()
        .join(", ");
    match reason.code {
        ReasonCode::NoScanner => {
            "Aucun scanner de ce déploiement ne produit de constat dans cette catégorie.".to_owned()
        }
        ReasonCode::CodeAnalysisOff => {
            "L'analyse de code est désactivée, ou seule la règle livrée avec ce produit est installée."
                .to_owned()
        }
        ReasonCode::DetectionOff => format!(
            "La détection est désactivée pour {types} : cette catégorie n'est donc pas mesurée."
        ),
        ReasonCode::DetectionAndCodeAnalysisOff => format!(
            "La détection est désactivée pour {types}, et l'analyse de code est désactivée ou seule la règle livrée avec ce produit est installée : cette catégorie n'est donc pas mesurée."
        ),
        ReasonCode::OpenFindings => "Des constats ouverts sont placés ici par règle.".to_owned(),
        ReasonCode::NothingScanned => {
            "Rien n'a encore été scanné : aucun constat de cette catégorie ne pouvait exister."
                .to_owned()
        }
        ReasonCode::TargetKindNotExamined => format!(
            "Rien ici n'examine ce type de cible pour {types} : le scan d'une image ne lit que ses dépendances."
        ),
        ReasonCode::CodeAnalysisReadsRepositoriesOnly => {
            "Seule l'analyse de code place des constats ici, et elle lit les dépôts, pas les images."
                .to_owned()
        }
        ReasonCode::NoExaminableTargetInScope => format!(
            "Aucune cible de ce périmètre ne peut être examinée pour {types} : le scan d'une image ne lit que ses dépendances, et ce périmètre ne contient aucun dépôt."
        ),
        ReasonCode::NoRepositoryInScope => {
            "Seule l'analyse de code place des constats ici, et ce périmètre ne contient aucun dépôt à lire."
                .to_owned()
        }
        ReasonCode::ExaminedNothingOpen => format!(
            "Examinée par {types} — le dernier scan de chaque cible concernée l'a examinée — sans rien d'ouvert."
        ),
        ReasonCode::CodeExaminedNothingOpen => {
            "Examinée par l'analyse de code — le dernier scan de chaque dépôt concerné l'a examinée — sans rien d'ouvert."
                .to_owned()
        }
        ReasonCode::TargetsNotExamined => unexamined(
            reason.missing,
            reason.applicable,
            &reason.gaps,
            "des cibles concernées",
            ("examinée", "examinées"),
            &types,
        ),
        ReasonCode::RepositoriesNotExamined => unexamined(
            reason.missing,
            reason.applicable,
            &reason.gaps,
            "des dépôts concernés",
            ("examiné", "examinés"),
            "l'analyse de code",
        ),
    }
}

fn unexamined(
    missing: Option<i64>,
    applicable: Option<i64>,
    gaps: &[GapCount],
    which: &str,
    (one, many): (&str, &str),
    by: &str,
) -> String {
    let missing = missing.unwrap_or(0);
    let why = gaps.iter().map(french_gap).collect::<Vec<_>>().join(", ");
    let applicable = applicable.map_or_else(|| "null".to_owned(), |n| n.to_string());
    let verb = if missing == 1 {
        format!("n'a pas été {one}")
    } else {
        format!("n'ont pas été {many}")
    };
    format!(
        "{missing} {which} par cette catégorie ({applicable} au total) {verb} pour elle par {by} ({why}) : un zéro ici ne serait pas un résultat."
    )
}

fn french_gap(gap: &GapCount) -> String {
    let count = gap.targets;
    let words = match gap.gap {
        Gap::NeverScanned if count == 1 => " n'a jamais terminé de scan",
        Gap::NeverScanned => " n'ont jamais terminé de scan",
        Gap::LastScanFailed => " dont le dernier scan a échoué",
        Gap::Unrecorded => " dont le dernier scan précède l'enregistrement de ce qu'il a examiné",
        Gap::StepAbsent => " dont le dernier scan n'a pas terminé cette étape",
        Gap::LanguagesUnrecorded => {
            " dont le dernier scan n'a pas enregistré ses langages, ni ceux de ses règles"
        }
        Gap::NoRuleForItsLanguages => {
            " dans les langages desquels aucune règle installée ne déclare cette catégorie"
        }
    };
    format!("{count}{words}")
}

/// The interface's names of the finding types, lower-cased as they sit in a sentence.
fn french_type(wire: &str) -> &str {
    match wire {
        "vulnerability" => "vulnérabilité",
        "secret" => "secret exposé",
        "iac" => "configuration d'infrastructure",
        "eol" => "fin de support",
        "license" => "licence",
        "sast" => "code vulnérable",
        other => other,
    }
}
