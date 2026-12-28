//! The plain-word glossary: the security terms the screens use, each said for somebody who is not a security
//! specialist — in both views, since a term is not easier in the normal one. **A definition says what the term
//! means for the reader's work, not how the control plane computes it.**

words! {
    /// A glossary term's name or its definition.
    pub enum Words {
        Title => "Glossary", "Glossaire";
        Subtitle => "The security words these screens use, in plain words.", "Les mots de la sécurité qu'emploient ces écrans, en termes simples.";
        /// The button that opens a term's definition where the term is used.
        Explain => "What does “{{term}}” mean?", "Que veut dire « {{term}} » ?";
        SeeAll => "Every term", "Tous les termes";

        Gate => "Gate", "Gate";
        GateDef => "The rules a repository must pass before it can be released — for instance no actively exploited flaw, and no finding above the severity allowed. A gate that refuses blocks the release.",
            "Les règles qu'un dépôt doit respecter avant de pouvoir être livré — par exemple aucune faille activement exploitée, et aucun constat au-delà de la sévérité admise. Une gate qui refuse bloque la livraison.";
        Finding => "Finding", "Constat";
        FindingDef => "Something a scan found that may be a security problem: a library with a known flaw, a password left in the code, a risky piece of code. It stays open until it is fixed or a decision is recorded about it.",
            "Ce qu'une analyse a trouvé et qui peut poser un problème de sécurité : une bibliothèque avec une faille connue, un mot de passe laissé dans le code, un morceau de code risqué. Il reste ouvert jusqu'à ce qu'il soit corrigé ou qu'une décision soit enregistrée à son sujet.";
        Severity => "Severity", "Sévérité";
        SeverityDef => "How bad a finding would be if somebody used it: critical, high, medium or low. Critical and high come first.",
            "La gravité d'un constat si quelqu'un l'exploitait : critique, haute, moyenne ou basse. Critique et haute passent en premier.";
        Exploited => "Actively exploited", "Activement exploitée";
        ExploitedDef => "A flaw that attackers are known to be using now (the CISA KEV list). It comes before everything else.",
            "Une faille que des attaquants sont connus pour utiliser en ce moment (la liste KEV de la CISA). Elle passe avant tout le reste.";
        Triage => "Triage", "Triage";
        TriageDef => "Deciding what a finding is: to fix, a false alarm, or a risk accepted for a while. Any decision other than fixing waits for a second person.",
            "Décider ce qu'est un constat : à corriger, une fausse alerte, ou un risque accepté pour un temps. Toute décision autre que corriger attend une seconde personne.";
        AcceptedRisk => "Accepted risk", "Risque accepté";
        AcceptedRiskDef => "A finding deliberately left unfixed for now, with a reason and an end date, approved by a second person. When the date passes, it is looked at again.",
            "Un constat volontairement laissé sans correction pour l'instant, avec une raison et une date de fin, approuvé par une seconde personne. À cette date, il est réexaminé.";
        FourEyes => "Second person (four eyes)", "Seconde personne (quatre yeux)";
        FourEyesDef => "A decision that only counts once somebody other than its author approves it — so that nobody accepts a risk alone.",
            "Une décision qui ne compte qu'une fois approuvée par quelqu'un d'autre que son auteur — pour que personne n'accepte un risque seul.";
        Champion => "Security champion", "Champion sécurité";
        ChampionDef => "Somebody in a team who knows security well enough to approve the team's requests and answer its questions.",
            "Une personne d'une équipe qui connaît assez la sécurité pour approuver les demandes de l'équipe et répondre à ses questions.";
        Ciso => "CISO", "RSSI";
        CisoDef => "The person responsible for security across the organisation: sets the release rules and decides what a champion may not.",
            "La personne responsable de la sécurité pour toute l'organisation : fixe les règles de livraison et décide de ce qu'un champion ne peut pas trancher.";
        Checklist => "Security checklist", "Checklist de sécurité";
        ChecklistDef => "Questions about a project's security, each asked of a profile — architect, product owner and so on. An approver signs the answers off.",
            "Des questions sur la sécurité d'un projet, chacune posée à un profil — architecte, product owner, etc. Un approbateur valide les réponses.";
        Scan => "Scan", "Analyse";
        ScanDef => "Vectispire reading a repository or an image for findings. A check that could not run is reported as not checked, never as nothing found.",
            "Vectispire qui lit un dépôt ou une image à la recherche de constats. Une vérification qui n'a pas pu tourner est signalée comme non vérifiée, jamais comme « rien trouvé ».";
        Sbom => "SBOM", "SBOM";
        SbomDef => "The list of every library a project ships with, and their versions — what lets a new flaw be traced to the projects it affects.",
            "La liste de toutes les bibliothèques livrées avec un projet, et leurs versions — ce qui permet de retrouver les projets touchés par une nouvelle faille.";
    }
}

/// A term of the glossary: its anchor, its name and its definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Term {
    Gate,
    Finding,
    Severity,
    Exploited,
    Triage,
    AcceptedRisk,
    FourEyes,
    Champion,
    Ciso,
    Checklist,
    Scan,
    Sbom,
}

impl Term {
    pub const ALL: [Self; 12] = [
        Self::Gate,
        Self::Finding,
        Self::Severity,
        Self::Exploited,
        Self::Triage,
        Self::AcceptedRisk,
        Self::FourEyes,
        Self::Champion,
        Self::Ciso,
        Self::Checklist,
        Self::Scan,
        Self::Sbom,
    ];

    /// The anchor its entry carries on the glossary page — stable across languages, so a link survives a switch.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Gate => "gate",
            Self::Finding => "finding",
            Self::Severity => "severity",
            Self::Exploited => "exploited",
            Self::Triage => "triage",
            Self::AcceptedRisk => "accepted-risk",
            Self::FourEyes => "four-eyes",
            Self::Champion => "champion",
            Self::Ciso => "ciso",
            Self::Checklist => "checklist",
            Self::Scan => "scan",
            Self::Sbom => "sbom",
        }
    }

    #[must_use]
    pub const fn words(self) -> (Words, Words) {
        match self {
            Self::Gate => (Words::Gate, Words::GateDef),
            Self::Finding => (Words::Finding, Words::FindingDef),
            Self::Severity => (Words::Severity, Words::SeverityDef),
            Self::Exploited => (Words::Exploited, Words::ExploitedDef),
            Self::Triage => (Words::Triage, Words::TriageDef),
            Self::AcceptedRisk => (Words::AcceptedRisk, Words::AcceptedRiskDef),
            Self::FourEyes => (Words::FourEyes, Words::FourEyesDef),
            Self::Champion => (Words::Champion, Words::ChampionDef),
            Self::Ciso => (Words::Ciso, Words::CisoDef),
            Self::Checklist => (Words::Checklist, Words::ChecklistDef),
            Self::Scan => (Words::Scan, Words::ScanDef),
            Self::Sbom => (Words::Sbom, Words::SbomDef),
        }
    }

    #[must_use]
    pub const fn name(self, lang: crate::i18n::Lang) -> &'static str {
        self.words().0.get(lang)
    }

    #[must_use]
    pub const fn definition(self, lang: crate::i18n::Lang) -> &'static str {
        self.words().1.get(lang)
    }
}
