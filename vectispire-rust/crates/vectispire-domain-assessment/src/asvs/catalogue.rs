//! Embedded OWASP ASVS 5.0.0 catalogue in English and French, parsed once from OWASP's official flat
//! JSON exports (`vectispire-rust/security/asvs/asvs-5.0.0.{en,fr}.json`).

use serde::Deserialize;
use std::collections::BTreeSet;
use std::sync::LazyLock;
use vectispire_contracts::asvs::AsvsLevel;

/// The ASVS standard version shipped with this build.
pub const STANDARD_VERSION: &str = "5.0.0";

const EN_JSON: &str = include_str!("../../../../security/asvs/asvs-5.0.0.en.json");
const FR_JSON: &str = include_str!("../../../../security/asvs/asvs-5.0.0.fr.json");

/// Language of the rendered ASVS 5.0 catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CatalogueLang {
    #[default]
    En,
    Fr,
}

impl CatalogueLang {
    #[must_use]
    pub fn parse(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some(v)
                if v.eq_ignore_ascii_case("fr") || v.to_ascii_lowercase().starts_with("fr-") =>
            {
                Self::Fr
            }
            _ => Self::En,
        }
    }

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Fr => "fr",
        }
    }
}

/// One requirement from OWASP ASVS 5.0.0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    pub req_id: String,
    pub chapter_id: String,
    pub chapter_name: String,
    pub section_id: String,
    pub section_name: String,
    pub level: AsvsLevel,
    pub description: String,
}

#[derive(Deserialize)]
struct RawCatalogue {
    requirements: Vec<RawRequirement>,
}

#[derive(Deserialize)]
struct RawRequirement {
    chapter_id: String,
    chapter_name: String,
    section_id: String,
    section_name: String,
    req_id: String,
    req_description: String,
    #[serde(rename = "L")]
    level: String,
}

fn load(raw: &str) -> Vec<Requirement> {
    let Ok(parsed) = serde_json::from_str::<RawCatalogue>(raw) else {
        return Vec::new();
    };
    parsed
        .requirements
        .into_iter()
        .filter_map(|row| {
            let level = match row.level.trim() {
                "1" => AsvsLevel::L1,
                "2" => AsvsLevel::L2,
                "3" => AsvsLevel::L3,
                _ => return None,
            };
            Some(Requirement {
                req_id: row.req_id,
                chapter_id: row.chapter_id,
                chapter_name: row.chapter_name,
                section_id: row.section_id,
                section_name: row.section_name,
                level,
                description: row.req_description,
            })
        })
        .collect()
}

static EN: LazyLock<Vec<Requirement>> = LazyLock::new(|| load(EN_JSON));
static FR: LazyLock<Vec<Requirement>> = LazyLock::new(|| load(FR_JSON));
static IDS: LazyLock<BTreeSet<String>> =
    LazyLock::new(|| EN.iter().map(|r| r.req_id.clone()).collect());

/// Every ASVS 5.0.0 requirement in `lang`, in standard chapter/section order.
#[must_use]
pub fn all(lang: CatalogueLang) -> &'static [Requirement] {
    match lang {
        CatalogueLang::En => &EN,
        CatalogueLang::Fr => &FR,
    }
}

/// Requirements included at `level` (cumulative: L2 includes L1; L3 includes L1, L2 and L3).
pub fn for_level(
    lang: CatalogueLang,
    level: AsvsLevel,
) -> impl Iterator<Item = &'static Requirement> {
    let ceiling = level.number();
    all(lang)
        .iter()
        .filter(move |req| req.level.number() <= ceiling)
}

/// Whether `req_id` is a valid OWASP ASVS 5.0.0 requirement identifier (`V1.1.1`…`V17.3.x`).
#[must_use]
pub fn is_valid_req_id(req_id: &str) -> bool {
    IDS.contains(req_id)
}
