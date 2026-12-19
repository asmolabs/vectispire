//! The OWASP screens' words — the grid, its weekly record, a category's declaration, a repository's
//! model-written report, and the model endpoint's test — in English and in French (the French from
//! Angular's `owasp_grid.*` and `owasp.*`). **Each word is written with both languages or not at all.** A
//! line's reason is the domain's, in either language ([`vectispire_contracts::owasp::reason`]): the CSV and the
//! screen say the same thing.

use super::Lang;
use vectispire_contracts::owasp::State;

words! {
    /// A word of the OWASP screens.
    pub enum Words {
        Menu => "OWASP Top 10", "OWASP Top 10";
        // The repositories' row link, its visible word first (WCAG 2.5.3): two rows' "OWASP" told apart.
        ReportAria => "OWASP of {{name}}", "OWASP de {{name}}";
        Loading => "Loading…", "Chargement…";
        Title => "OWASP Top 10:2021 coverage", "Couverture de l'OWASP Top 10:2021";
        Subtitle => "Each category by rule, with why it reads what it reads — and what nothing here can see.",
            "Chaque catégorie par règle, avec la raison de son état — et ce que rien ici ne peut voir.";
        ScopeLabel => "Computed over", "Calculée sur";
        ScopeEstate => "Everything you see", "Tout ce que vous voyez";
        ScopeProject => "Project {{name}}", "Projet {{name}}";
        ScopeSolution => "Solution {{name}}", "Solution {{name}}";
        ScopePartial => "Part of this scope is hidden from you: these figures cover the {{count}} target(s) you see.",
            "Une partie de ce périmètre vous est masquée : ces chiffres couvrent les {{count}} cible(s) que vous voyez.";
        Figures => "{{covered}} of 10 categories a scanner here can see · {{findings}} with open findings · {{unmeasured}} covered but unmeasured",
            "{{covered}} catégories sur 10 qu'un scanner d'ici peut voir · {{findings}} avec des constats ouverts · {{unmeasured}} couvertes mais non mesurées";
        Unplaced => "{{count}} open code finding(s) no category holds: their rule declares no 2021 category and no CWE the standard maps.",
            "{{count}} constat(s) de code ouvert(s) qu'aucune catégorie ne contient : leur règle ne déclare ni catégorie 2021 ni CWE que le standard place.";
        // Since the SARIF plugins and the CI imports place their findings, a category is fed three ways, none of
        // them a model's: saying only "install rules" sent the reader to the one route a fresh instance lacks.
        Feeds => "A category without a scanner here is fed by Semgrep rules (Rule sets — the OWASP pack under rules/owasp-pack), by a SARIF plugin tagging OWASP 2021 or CWE (Plugins), or by SARIF 2.1.0 reports imported from CI. No model is involved.",
            "Une catégorie sans scanner ici s'alimente par des règles Semgrep (Jeux de règles — le pack OWASP sous rules/owasp-pack), par un plugin SARIF qui marque OWASP 2021 ou CWE (Plugins), ou par des rapports SARIF 2.1.0 importés depuis la CI. Aucun modèle n'intervient.";
        Csv => "Download as CSV", "Télécharger en CSV";
        ColCategory => "Category", "Catégorie";
        ColState => "State", "État";
        ColWhy => "Why", "Pourquoi";
        ColDeclaration => "Declaration", "Déclaration";
        KpiFindings => "With open findings", "Avec constats ouverts";
        KpiClean => "Measured, nothing open", "Mesurées, rien d'ouvert";
        KpiUnmeasured => "Not measured", "Non mesurées";
        KpiUnmeasuredNote => "a scanner covers it, no scan has looked", "un scanner la couvre, aucun scan n'a regardé";
        KpiUncovered => "No scanner here", "Sans scanner ici";
        StateFindings => "Findings ({{count}})", "Constats ({{count}})";
        StateNotMeasured => "Not measured", "Non mesurée";
        StateNotCovered => "No scanner here", "Aucun scanner ici";
        StateNoFinding => "Nothing found", "Rien trouvé";
        StateUnknown => "Not recorded", "Non enregistré";
        NotDeclared => "Nothing declared", "Rien de déclaré";
        DeclaredBy => "{{applicability}}, evidenced {{source}} — {{by}}", "{{applicability}}, preuve {{source}} — {{by}}";

        WeeklyTitle => "Week by week", "Semaine par semaine";
        WeeklyHint => "A week the record captured carries its state; an older one is reconstructed from the issues' dates and has none.",
            "Une semaine que le relevé a capturée porte son état ; une plus ancienne est reconstituée à partir des dates des constats et n'en a pas.";
        WeekReconstructed => "reconstructed", "reconstituée";
        WeekOpen => "{{open}} open", "{{open}} ouverts";
        WeekFlows => "+{{opened}} / −{{resolved}}", "+{{opened}} / −{{resolved}}";

        DeclareTitle => "Declare a category", "Déclarer une catégorie";
        DeclareHint => "What the organisation states about a category no scanner here can measure — who asserts it, on what evidence.",
            "Ce que l'organisation affirme d'une catégorie qu'aucun scanner d'ici ne peut mesurer — qui l'affirme, sur quelle preuve.";
        Applicable => "Applicable", "Applicable";
        Excluded => "Excluded", "Exclue";
        Implementation => "Implementation", "Mise en œuvre";
        Implemented => "Implemented", "Mise en œuvre";
        PartiallyImplemented => "Partially implemented", "Partiellement mise en œuvre";
        Planned => "Planned", "Prévue";
        NotImplemented => "Not implemented", "Non mise en œuvre";
        EvidenceSource => "Evidence", "Preuve";
        SourceVectispire => "Here", "Ici";
        SourceExternal => "Elsewhere", "Ailleurs";
        SourceBoth => "Both", "Les deux";
        ExternalEvidence => "Where the evidence lives", "Où se trouve la preuve";
        Justification => "Justification", "Justification";
        Owner => "Owner", "Responsable";
        Declare => "Declare", "Déclarer";
        Declared => "Declaration recorded.", "Déclaration enregistrée.";

        ReportTitle => "OWASP report", "Rapport OWASP";
        ReportHint => "Written by a model from this repository's findings — never its source code. Nothing it says becomes an issue or reaches a gate.",
            "Rédigé par un modèle à partir des constats de ce dépôt — jamais de son code source. Rien de ce qu'il dit ne devient une issue ni n'atteint une barrière.";
        ReportNone => "No report has been written for this repository yet.", "Aucun rapport n'a encore été rédigé pour ce dépôt.";
        ReportAsk => "Ask the model for a report", "Demander un rapport au modèle";
        ReportAsking => "The model is writing the report…", "Le modèle rédige le rapport…";
        ReportRunning => "A report is being written.", "Un rapport est en cours de rédaction.";
        ReportFailed => "The last run did not produce a report:", "La dernière exécution n'a pas produit de rapport :";
        ReportCategoryFindings => "{{count}} open finding(s) of this category in the backlog", "{{count}} constat(s) ouvert(s) de cette catégorie dans le backlog";
        ReportLinked => "{{identifier}}: {{count}} open issue(s)", "{{identifier}} : {{count}} issue(s) ouverte(s)";
        ReportMetaScan => "on scan #{{scan}} · {{at}}", "sur le scan n° {{scan}} · {{at}}";
        ReportCited => "Issues it names", "Vulnérabilités citées";
        ReportCitedOpen => "{{count}} open", "{{count}} ouverte(s)";
        ReportInputs => "What the model was shown", "Ce que le modèle a reçu";

        TestReachable => "Reachable, and the model \"{{model}}\" is available.", "Joignable, et le modèle « {{model}} » est disponible.";
        TestMissingModel => "Reachable, but the model \"{{model}}\" is not there. Offered: {{models}}.",
            "Joignable, mais le modèle « {{model}} » n'y est pas. Proposés : {{models}}.";
        TestUnreachable => "No answer from the endpoint.", "Aucune réponse du point d'accès.";
    }
}

/// A state, with its count where it has one.
#[must_use]
pub fn state(lang: Lang, state: Option<State>, findings: i64) -> String {
    match state {
        Some(State::Findings) => super::fill(
            Words::StateFindings.get(lang),
            &[("count", &findings.to_string())],
        ),
        Some(State::NotMeasured) => Words::StateNotMeasured.get(lang).to_owned(),
        Some(State::NotCovered) => Words::StateNotCovered.get(lang).to_owned(),
        Some(State::NoFinding) => Words::StateNoFinding.get(lang).to_owned(),
        None => Words::StateUnknown.get(lang).to_owned(),
    }
}

/// The class a state's cell is drawn with.
#[must_use]
pub const fn state_class(state: Option<State>) -> &'static str {
    match state {
        Some(State::Findings) => "owasp findings",
        Some(State::NotMeasured) => "owasp not-measured",
        Some(State::NotCovered) => "owasp not-covered",
        Some(State::NoFinding) => "owasp no-finding",
        None => "owasp unrecorded",
    }
}

/// A Top 10:2021 category's name in the reader's language — the OWASP project's own French translation. The
/// server keeps the standard's English (the CSV and the declarations quote it); only the screen translates.
/// A code this table does not know keeps the name it came with.
#[must_use]
pub fn category<'a>(lang: Lang, id: &str, english: &'a str) -> &'a str {
    if lang == Lang::En {
        return english;
    }
    match id {
        "A01" => "Contrôles d'accès défaillants",
        "A02" => "Défaillances cryptographiques",
        "A03" => "Injection",
        "A04" => "Conception non sécurisée",
        "A05" => "Mauvaise configuration de sécurité",
        "A06" => "Composants vulnérables et obsolètes",
        "A07" => "Identification et authentification de mauvaise qualité",
        "A08" => "Manque d'intégrité des données et du logiciel",
        "A09" => "Carence des systèmes de contrôle et de journalisation",
        "A10" => "Falsification de requête côté serveur",
        _ => english,
    }
}
