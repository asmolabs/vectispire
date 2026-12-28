//! The posture screens' words — the dashboard, the security and quality overviews, the scorecards, the
//! remediation views, the posture analytics and the compliance progression — in English and in French
//! (the French from Angular's `dashboard.*`, `security.*`, `quality.*`, `remediation.*`, `scorecard.*` and
//! `compliance_history.*`). **Each word is written with both languages or not at all.**

use super::Lang;
use vectispire_contracts::compliance::history::Movement;
use vectispire_contracts::issue::Severity;
use vectispire_contracts::scorecard::SecurityGrade;

words! {
    /// A word of the posture screens.
    pub enum Words {
        MenuSecurity => "Security", "Sécurité";
        MenuQuality => "Quality", "Qualité";
        MenuRemediation => "Remediation", "Remédiation";
        MenuPosture => "Posture", "Posture";
        MenuScorecards => "Scorecards", "Scorecards";
        MenuComplianceHistory => "Compliance history", "Historique de conformité";

        Loading => "Loading…", "Chargement…";
        LoadFailed => "Could not load this view.", "Impossible de charger cette vue.";
        Nothing => "Nothing to show.", "Rien à afficher.";
        Dash => "—", "—";

        DashboardSubtitle => "Where the estate you see stands, and what moved.", "Où en est le parc que vous voyez, et ce qui a bougé.";
        PostureFailing => "{{failing}} of {{total}} targets fail their policy", "{{failing}} cibles sur {{total}} échouent à leur politique";
        PostureKev => "Actively exploited (KEV)", "Activement exploitées (KEV)";
        PostureNeverScanned => "Never scanned", "Jamais analysées";
        PostureLastScanFailed => "Last scan failed", "Dernière analyse en échec";
        PostureOverdue => "Past their remediation deadline", "Hors délai de remédiation";
        BacklogTitle => "Open backlog by severity", "Backlog ouvert par sévérité";
        BacklogHint => "Settled triage decisions are left out, as on the issues list with “unsettled”.", "Les décisions de tri arrêtées sont exclues, comme dans la liste des problèmes filtrée « non tranchés ».";
        QualityApart => "Quality findings, apart (they block nothing): {{count}}", "Constats qualité, à part (ils ne bloquent rien) : {{count}}";
        FailingTitle => "Targets failing their policy", "Cibles en échec de politique";
        NotObserved => "not observed", "non observée";
        MoreViolations => "… and {{count}} more, on the security screen", "… et {{count}} autres, sur l'écran sécurité";
        RecentScansTitle => "Latest scans", "Dernières analyses";
        TrendTitle => "Open backlog over time", "Backlog ouvert dans le temps";
        TrendDays => "{{days}} days", "{{days}} jours";
        TrendMean => "Mean time to resolve in the window: {{days}} days, over {{count}} resolution(s).", "Délai moyen de résolution sur la période : {{days}} jours, sur {{count}} résolution(s).";
        TrendNoMean => "Nothing was resolved in the window.", "Rien n'a été résolu sur la période.";
        TrendFormulaChanged => "The grades changed formula on {{day}} (decision 0036).", "Les notes ont changé de formule le {{day}} (décision 0036).";
        TrendWindow => "Window of the figures", "Période des chiffres";
        TrendLabel => "Open issues went from {{from}} to {{to}} between {{first}} and {{last}}; {{resolved}} resolved over the window.", "Les problèmes ouverts sont passés de {{from}} à {{to}} entre le {{first}} et le {{last}} ; {{resolved}} résolus sur la période.";
        TrendOpen => "Open", "Ouverts";
        TrendResolved => "Resolved (cumulative)", "Résolus (cumul)";
        KpiOpen => "Open issues", "Problèmes ouverts";
        KpiOpenWindow => "over {{days}} days", "sur {{days}} jours";
        KpiCritical => "Critical issues", "Problèmes critiques";
        KpiKev => "{{count}} KEV", "{{count}} KEV";
        KpiCriticalNote => "Open, unsettled, in the security backlog", "Ouverts, non tranchés, dans le backlog sécurité";
        KpiFailing => "Targets failing their policy", "Cibles en échec de politique";
        KpiFailingNote => "{{never}} never scanned · {{failed}} last scan failed", "{{never}} jamais analysées · {{failed}} dernière analyse en échec";
        KpiOverdueNote => "Of {{open}} open issues", "Sur {{open}} problèmes ouverts";
        RingLabel => "{{total}} open issues: {{parts}}", "{{total}} problèmes ouverts : {{parts}}";
        RingOpen => "open", "ouverts";
        AllTargets => "All targets", "Toutes les cibles";
        Fails => "Fails", "Échoue";
        ActivityScan => "Scan {{status}} — {{target}}", "Analyse {{status}} — {{target}}";
        ActivityFindings => "{{count}} findings", "{{count}} constats";

        ColTarget => "Target", "Cible";
        ColKind => "Kind", "Type";
        ColVerdict => "Verdict", "Verdict";
        ColPolicy => "Policy", "Politique";
        ColObservation => "Observation", "Observation";
        ColLastScan => "Last scan", "Dernière analyse";
        ColViolations => "Violations", "Violations";
        ColStatus => "Status", "Statut";
        ColFindings => "Findings", "Constats";
        ColDate => "Date", "Date";
        ColScore => "Score", "Score";
        ColGrade => "Grade", "Note";
        ColRiskPoints => "Risk points", "Points de risque";
        ColResolved => "Resolved", "Résolus";
        ColMttr => "MTTR (days)", "MTTR (jours)";
        ColCount => "Count", "Nombre";
        ColSeverity => "Severity", "Sévérité";

        Repository => "Repository", "Dépôt";
        Container => "Image", "Image";
        Passed => "Passes", "Conforme";
        Failed => "Fails", "Échec";
        PolicyBuiltIn => "default", "défaut";
        PolicyTarget => "target's v{{version}}", "de la cible v{{version}}";
        PolicyGlobal => "global v{{version}}", "globale v{{version}}";
        ObservationOk => "observed", "observée";
        ObservationNeverScanned => "never scanned", "jamais analysée";
        ObservationLastScanFailed => "last scan failed", "dernière analyse en échec";
        ObservationInProgress => "scan in progress", "analyse en cours";
        RuleKev => "KEV", "KEV";
        RuleSeverity => "Severity", "Sévérité";
        RuleCoverage => "Coverage", "Couverture";
        RuleObservation => "Observation", "Observation";
        // A violation's reason, written here from the rule and its fields: the server's sentence is English.
        ReasonKev => "actively exploited vulnerability (CISA KEV catalog)",
            "vulnérabilité activement exploitée (catalogue KEV de la CISA)";
        ReasonSeverity => "severity {{severity}} ≥ threshold {{threshold}}", "sévérité {{severity}} ≥ seuil {{threshold}}";
        ReasonCoverage => "no installed rule covers {{languages}} — this target's code was not examined",
            "aucune règle installée ne couvre {{languages}} — le code de cette cible n'a pas été examiné";
        ReasonNeverScanned => "no scan of this target has completed — it was never examined, and an empty backlog is not a clean one",
            "aucune analyse de cette cible n'a abouti — elle n'a jamais été examinée, et un backlog vide n'est pas un backlog sain";
        ReasonLastScanFailed => "the last scan of this target failed — its backlog is not an observation of the code as it is",
            "la dernière analyse de cette cible a échoué — son backlog ne reflète pas le code tel qu'il est";
        ReasonInProgress => "no scan of this target has finished yet", "aucune analyse de cette cible n'est encore terminée";

        SecurityTitle => "Security posture", "Posture de sécurité";
        SecuritySubtitle => "Every target you see, judged by the gate exactly as a pipeline is.", "Chaque cible que vous voyez, jugée par le gate exactement comme un pipeline.";

        QualityTitle => "Quality", "Qualité";
        QualitySubtitle => "{{open}} open quality findings. They block no release.", "{{open}} constats qualité ouverts. Ils ne bloquent aucune mise en production.";
        QualitySeeAll => "All quality findings", "Tous les constats qualité";
        QualityRuleCount => "Rules involved", "Règles en cause";
        QualityFileCount => "Files affected", "Fichiers touchés";
        QualityRepositoryCount => "Repositories affected", "Dépôts touchés";
        QualityTopRules => "By rule", "Par règle";
        QualityTopFiles => "By file", "Par fichier";
        QualityTopTargets => "By repository", "Par dépôt";
        QualityColRule => "Rule", "Règle";
        QualityColFile => "File", "Fichier";
        QualityColRepository => "Repository", "Dépôt";
        QualityColShare => "Share", "Part";

        ScorecardsTitle => "Scorecards", "Scorecards";
        ScorecardsSubtitle => "How many of your targets read each grade, and which one first. The estate has no single grade (decision 0036).", "Combien de vos cibles ont chaque note, et laquelle d'abord. Le parc n'a pas de note unique (décision 0036).";
        PortfolioFigures => "{{observed}} of {{total}} targets observed — {{points}} risk points open.", "{{observed}} cibles observées sur {{total}} — {{points}} points de risque ouverts.";
        WeakestTarget => "Weakest: {{name}} — {{score}}/100", "La plus faible : {{name}} — {{score}}/100";
        NoWeakest => "No target is observed yet.", "Aucune cible n'est encore observée.";
        ScorecardsAll => "All scorecards", "Toutes les scorecards";
        ScoreTargetsTitle => "Targets, weakest first", "Cibles, de la plus faible à la plus forte";
        ScoreTargetCounts => "{{critical}} critical · {{high}} high open", "{{critical}} critiques · {{high}} hautes ouvertes";
        ScoreNoScore => "not observed", "non observée";
        ScoreOpenHint => "A name opens its scorecard and what to do.", "Un nom ouvre sa scorecard et quoi faire.";
        ScoreUnobservedNote => "No successful scan yet: run one to get a grade.", "Aucun scan réussi : lancez-en un pour obtenir une note.";
        FilterAll => "All {{count}}", "Toutes {{count}}";
        GradesTitle => "Grades", "Répartition des notes";
        KpiObserved => "Targets observed", "Cibles observées";
        KpiObservedNote => "{{missing}} without a grade yet", "{{missing}} encore sans note";
        KpiRiskPoints => "Open risk points", "Points de risque ouverts";
        KpiRiskNote => "Over the targets you see", "Sur les cibles que vous voyez";
        KpiHighNote => "{{high}} high open", "{{high}} hautes ouvertes";
        KpiLicenceNote => "{{count}} licence violation(s)", "{{count}} violation(s) de licence";
        ScopesWeakest => "each with its weakest target", "chacun avec sa cible la plus faible";
        ScopeCritical => "{{count}} critical", "{{count}} critiques";
        CardOf => "Scorecard of {{name}}", "Scorecard de {{name}}";
        CardOpen => "Open: {{critical}} critical, {{high}} high, {{kev}} exploited, {{overdue}} overdue, {{licences}} disallowed licence(s).", "Ouverts : {{critical}} critiques, {{high}} élevés, {{kev}} exploités, {{overdue}} hors délai, {{licences}} licence(s) refusée(s).";
        CardCoverage => "{{observed}}/{{total}} target(s) observed.", "{{observed}}/{{total}} cible(s) observée(s).";
        Recommendations => "Recommendations", "Recommandations";
        RecommendLicences => "Remediate {{count}} disallowed open source licence violation(s).", "Corriger {{count}} violation(s) de licence open source refusée(s).";
        RecommendScan => "Complete a scan: no in-toto attestation can be issued for a target never scanned.", "Terminer une analyse : aucune attestation in-toto ne peut être émise pour une cible jamais analysée.";
        RecommendKev => "Urgent: eliminate {{count}} actively exploited CISA KEV vulnerability(ies).", "Urgent : éliminer {{count}} vulnérabilité(s) activement exploitée(s) (CISA KEV).";
        RecommendCritical => "Prioritise the resolution of {{count}} critical issue(s).", "Prioriser la résolution de {{count}} problème(s) critique(s).";
        RecommendHigh => "Schedule the remediation of {{count}} high issue(s).", "Planifier la remédiation de {{count}} problème(s) élevé(s).";
        RecommendOverdue => "Resolve {{count}} issue(s) past their remediation deadline.", "Résoudre {{count}} problème(s) hors délai de remédiation.";
        RecommendCoverage => "Scan the {{never}} target(s) never scanned: the score covers {{observed}}/{{total}} target(s), and is capped at that share.", "Analyser les {{never}} cible(s) jamais analysée(s) : le score couvre {{observed}}/{{total}} cible(s) et est plafonné à cette part.";
        RecommendMaintain => "Maintain the current posture with continuous automated scanning.", "Maintenir la posture actuelle par des analyses automatiques continues.";
        Open => "Open", "Ouvrir";
        SheetOpen => "Scorecard", "Fiche";
        SheetTitle => "Scorecard", "Fiche de score";
        SheetClose => "Close the scorecard", "Fermer la fiche";
        SheetCritical => "Critical", "Critiques";
        SheetHigh => "High", "Hautes";
        SheetKev => "Exploited", "Exploitées";
        SheetOverdue => "Overdue", "En retard";
        SheetLicences => "Licences", "Licences";
        SheetCoverage => "Observed", "Observées";
        SecurityKpiFailing => "Targets failing their policy", "Cibles en échec";
        SecurityKpiNever => "{{count}} never scanned", "{{count}} jamais scannée(s)";
        SecurityKpiIssues => "open issues", "vulnérabilités ouvertes";
        SecurityKpiInProgress => "{{count}} scan(s) in progress", "{{count}} scan(s) en cours";
        SecurityTabFailing => "Failing", "En échec";
        SecurityTabPassing => "Passing", "Conformes";
        SecurityTabAll => "All", "Toutes";

        SimulationTitle => "Simulate other weights (experimental)", "Simuler d'autres poids (expérimental)";
        SimulationHint => "Nothing is stored and no card, badge or ranking changes. Left empty, a weight is the production one.", "Rien n'est enregistré et aucune carte, badge ou classement ne change. Laissé vide, un poids est celui de production.";
        SimulationRun => "Simulate", "Simuler";
        SimulationCurrent => "Current", "Actuel";
        SimulationCandidate => "Candidate", "Candidat";
        SimulationWeakest => "Weakest link", "Maillon faible";
        SimulationScopes => "Projects and solutions", "Projets et solutions";
        SimulationPartial => "partial", "partiel";

        ScopeTitle => "Compliance and score of {{name}}", "Conformité et score de {{name}}";
        ScopePartial => "You see {{count}} of its targets; the figures cover those alone.", "Vous en voyez {{count}} cible(s) ; les chiffres ne couvrent que celles-ci.";
        ScopeKindProject => "Project", "Projet";
        ScopeKindSolution => "Solution", "Solution";
        ScopeSubtitle => "compliance and score, graded by its weakest target.", "conformité et score, notés sur sa cible la plus faible.";
        ScopeFrameworks => "Frameworks", "Référentiels";
        ScopeWhole => "{{count}} target(s).", "{{count}} cible(s).";

        RemediationTitle => "Remediation", "Remédiation";
        RemediationSubtitle => "What the open backlog costs, which upgrades close the most of it, and how long fixes really take.", "Ce que coûte le backlog ouvert, quelles mises à jour en ferment le plus, et le temps réel des corrections.";
        FixesTitle => "Upgrades worth doing first", "Mises à jour à faire en premier";
        ColPackage => "Package", "Paquet";
        ColUpgrade => "Upgrade", "Mise à jour";
        ColCves => "CVEs closed", "CVE fermées";
        ColLeverage => "Leverage", "Levier";
        ColTargets => "Targets", "Cibles";
        NoFixPublished => "no fixed version published", "aucune version corrigée publiée";
        CoverageTitle => "What upgrades cannot close", "Ce que les mises à jour ne ferment pas";
        CoverageFigures => "{{addressable}} of {{open}} open finding(s) can be closed by an upgrade; {{beyond}} cannot.", "{{addressable}} constat(s) ouvert(s) sur {{open}} peuvent être fermés par une mise à jour ; {{beyond}} non.";
        FamilyUnpackaged => "vulnerabilities naming no package", "vulnérabilités sans paquet";
        DistributionTitle => "Remediation time, per severity", "Délai de remédiation, par sévérité";
        ColDeadline => "Deadline", "Délai";
        ColMedian => "Median", "Médiane";
        ColOpenOverdue => "Overdue", "Hors délai";
        ColOldest => "Oldest open", "Plus ancien";
        HoursShort => "{{hours}} h", "{{hours}} h";
        DaysShort => "{{days}} d", "{{days}} j";
        KpiEffort => "Estimated effort", "Effort estimé";
        KpiEffortNote => "{{days}} person-days · {{open}} open findings", "{{days}} jours-personne · {{open}} constats ouverts";
        KpiByUpgrade => "Closed by an upgrade", "Fermés par une mise à jour";
        KpiByUpgradeNote => "{{beyond}} need another fix", "{{beyond}} demandent une autre correction";
        KpiOverdueOpen => "Open past their deadline", "Ouverts hors délai";
        KpiOverdueOpenNote => "Every severity with a deadline", "Toutes les gravités qui ont un délai";
        KpiOldest => "Oldest open", "Le plus ancien ouvert";
        EffortTitle => "Effort by kind", "Effort par type";
        ColHours => "Hours", "Heures";
        EffectHint => "Leverage: the risk an upgrade closes per hour of work. A count of identifiers opens them.", "Levier : le risque qu'une mise à jour ferme par heure de travail. Le nombre d'identifiants les déplie.";
        CoverageShort => "{{beyond}} of {{open}}", "{{beyond}} sur {{open}}";
        ColResolvedSplit => "Resolved: within / late", "Résolus : dans le délai / en retard";
        ColOnTime => "On time", "À temps";
        NoResolution => "no resolution", "aucune résolution";
        WithinLate => "{{within}} / {{late}}", "{{within}} / {{late}}";
        NinetiethTitle => "90th percentile: {{days}} d", "90e centile : {{days}} j";

        AnalyticsTitle => "Posture over time", "Posture dans le temps";
        AnalyticsFigures => "{{opened}} opened, {{resolved}} resolved in {{days}} days — {{rate}} % net resolution, MTTR {{mttr}} days.", "{{opened}} ouverts, {{resolved}} résolus en {{days}} jours — {{rate}} % de résolution nette, MTTR {{mttr}} jours.";
        PostureSubtitle => "What opens, what is resolved, and how fast, over the window chosen.", "Ce qui s'ouvre, ce qui se résout, et à quelle vitesse, sur la fenêtre choisie.";
        PostureOpened => "Opened", "Ouvertes";
        PostureResolved => "Resolved", "Résolues";
        PostureBacklog => "Open backlog", "Backlog ouvert";
        PostureOverDays => "over {{days}} days", "sur {{days}} jours";
        PostureNetRate => "Net resolution", "Résolution nette";
        PostureDaysUnit => "days", "jours";
        PostureDays => "{{days}} d", "{{days}} j";
        PostureOverResolutions => "over {{count}} resolution(s)", "sur {{count}} résolution(s)";
        PostureByDay => "Day by day", "Par jour";
        PostureChartSaid => "{{opened}} opened and {{resolved}} resolved over {{days}} days; the open backlog went from {{from}} to {{to}}.", "{{opened}} ouvertes et {{resolved}} résolues sur {{days}} jours ; le backlog ouvert est passé de {{from}} à {{to}}.";
        PostureMttrTitle => "MTTR by severity", "MTTR par sévérité";
        PostureMttrNone => "A dash: nothing of that severity was resolved over the window.", "« — » : aucune résolution de cette sévérité sur la fenêtre.";
        PostureRankingHint => "Weakest first; a name opens its scorecard.", "La plus faible en tête ; un nom ouvre sa fiche.";
        PostureColOpen => "Open", "Ouvertes";
        PostureOpenCritical => "{{count}} critical", "{{count}} critique(s)";
        PostureOpenHigh => "{{count}} high", "{{count}} haute(s)";
        ScoreboardTitle => "Maturity ranking", "Classement de maturité";

        HistoryTitle => "Compliance progression", "Progression de la conformité";
        HistorySubtitle => "Each framework's verdict month by month, with what plausibly moved it. A series whose estate kept changing has a shape, not a trend.", "Le verdict de chaque référentiel mois par mois, avec ce qui l'a vraisemblablement fait bouger. Une série dont le parc a changé a une forme, pas une tendance.";
        HistoryComparable => "Comparable month to month.", "Comparable d'un mois à l'autre.";
        HistoryNotComparable => "Not comparable: the estate or the rules moved.", "Non comparable : le parc ou les règles ont bougé.";
        HistoryComparableShort => "comparable", "comparable";
        HistoryNotComparableShort => "estate changed", "parc changé";
        HistoryMoved => "{{delta}} over {{months}} months", "{{delta}} sur {{months}} mois";
        HistoryMonths => "Month by month", "Mois par mois";
        HistoryLineSaid => "Score from {{from}} % to {{to}} % over {{months}} months", "Score de {{from}} % à {{to}} % sur {{months}} mois";
        HistoryEmpty => "No month has been captured yet.", "Aucun mois n'a encore été capturé.";
        ColPeriod => "Month", "Mois";
        ColDelta => "Change", "Écart";
        ColWhy => "Why", "Pourquoi";
        MovementFirst => "First capture for this framework: nothing to compare it against yet.", "Première capture pour ce référentiel : rien à quoi la comparer encore.";
        MovementGrew => "{{count}} target(s) more than last month. A score that falls here is the cost of watching wider, not a regression.", "{{count}} cible(s) de plus que le mois dernier. Un score qui baisse ici est le prix d'une surveillance plus large, pas une régression.";
        MovementShrank => "{{count}} target(s) fewer than last month. A score that rises here was bought by removing something.", "{{count}} cible(s) de moins que le mois dernier. Un score qui monte ici a été obtenu en retirant quelque chose.";
        MovementRules => "The rules judging the estate changed (freshness window, end-of-life detection or code analysis).", "Les règles qui jugent le parc ont changé (fenêtre de fraîcheur, détection de fin de vie ou analyse de code).";
        MovementImproved => "Same estate, same rules, {{count}} points up. This one is the work.", "Même parc, mêmes règles, {{count}} points de plus. Celui-ci, c'est le travail.";
        MovementDeclined => "Same estate, same rules, {{count}} points down.", "Même parc, mêmes règles, {{count}} points de moins.";
        MovementSteady => "Unchanged, within the noise of a single issue.", "Inchangé, dans le bruit d'un seul problème.";

        SeverityCritical => "critical", "critique";
        SeverityHigh => "high", "élevée";
        SeverityMedium => "medium", "moyenne";
        SeverityLow => "low", "faible";
        SeverityNegligible => "negligible", "négligeable";
        SeverityUnknown => "unknown", "inconnue";
        GradeNoData => "no data", "pas de données";
    }
}

/// A severity's word.
#[must_use]
pub const fn severity(lang: Lang, severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => Words::SeverityCritical,
        Severity::High => Words::SeverityHigh,
        Severity::Medium => Words::SeverityMedium,
        Severity::Low => Words::SeverityLow,
        Severity::Negligible => Words::SeverityNegligible,
        Severity::Unknown => Words::SeverityUnknown,
    }
    .get(lang)
}

/// A grade as a reader reads it: the letter, or "no data" in their language.
#[must_use]
pub const fn grade(lang: Lang, grade: SecurityGrade) -> &'static str {
    match grade {
        SecurityGrade::NoData => Words::GradeNoData.get(lang),
        other => other.label(),
    }
}

/// A movement's sentence template; its figure is filled by the caller.
#[must_use]
pub const fn movement(movement: Movement) -> Words {
    match movement {
        Movement::First => Words::MovementFirst,
        Movement::EstateGrew => Words::MovementGrew,
        Movement::EstateShrank => Words::MovementShrank,
        Movement::RulesChanged => Words::MovementRules,
        Movement::Improved => Words::MovementImproved,
        Movement::Declined => Words::MovementDeclined,
        Movement::Steady => Words::MovementSteady,
    }
}
