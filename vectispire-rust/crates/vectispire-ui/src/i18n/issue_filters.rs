//! The backlog's narrower filters and the links into it from the other screens — a target, a project or a
//! solution, one identifier, an OWASP category, the dates of an issue's life, and the advisor's VEX suggestion
//! carried into the triage — taken from the Angular interface's `issues.*`, `issues.weekly.*` and
//! `solutions.aria_open_issues` keys where it had them, in English and in French.

words! {
    /// A word of the backlog's filters and of the links that open it narrowed.
    pub enum FilterWords {
        Target => "Target", "Cible";
        TargetAny => "Every target", "Toutes les cibles";
        TargetRepository => "Repository {{name}}", "Dépôt {{name}}";
        TargetImage => "Image {{name}}", "Image {{name}}";
        /// A target, project or solution the URL names and the reader's lists do not: named by its number, the one
        /// the link already carries — "unknown" for a hidden one and a name for a visible one would be the
        /// difference the server's empty page is careful not to make.
        Numbered => "#{{id}}", "n° {{id}}";
        Scope => "Project or solution", "Projet ou solution";
        ScopeAny => "Every project", "Tous les projets";
        ScopeSolution => "Solution {{name}}", "Solution {{name}}";
        ScopeProject => "Project {{name}}", "Projet {{name}}";
        Identifier => "Exact identifier", "Identifiant exact";
        IdentifierPlaceholder => "Exact identifier (CVE-2021-44228)", "Identifiant exact (CVE-2021-44228)";
        IdentifierHint => "One identifier, matched exactly — the search box matches any part.", "Un identifiant, reconnu à l’identique — la recherche reconnaît une partie.";
        Owasp => "OWASP category", "Catégorie OWASP";
        OwaspNone => "OWASP category", "Catégorie OWASP";
        OwaspAny => "Placed in any OWASP category", "Placée dans une catégorie OWASP";
        Dates => "Dates of an issue’s life", "Dates de la vie d’une issue";
        DatesHint => "Days in UTC, both ends included. With a date and no state chosen, every state is listed: an issue open on a past day is often resolved since.",
            "Jours en UTC, bornes incluses. Avec une date et sans état choisi, tous les états sont listés : une issue ouverte un jour passé est souvent résolue depuis.";
        OpenAt => "Open on", "Ouverte au";
        FirstSeenFrom => "First seen from", "Apparue du";
        FirstSeenTo => "First seen to", "Apparue au";
        ResolvedFrom => "Resolved from", "Résolue du";
        ResolvedTo => "Resolved to", "Résolue au";
        ReopenedFrom => "Reopened from", "Rouverte du";
        ReopenedTo => "Reopened to", "Rouverte au";
        ClearDates => "Clear the dates", "Effacer les dates";
        /// `solutions.aria_open_issues`
        OpenIssuesOf => "open issues of {{name}}", "issues ouvertes de {{name}}";
        /// The project's and a target's way into its backlog.
        IssuesOfTarget => "Issues of this target", "Issues de cette cible";
        IssuesOfNamed => "issues of {{name}}", "issues de {{name}}";
        IssuesOfProject => "Unsettled issues of this project", "Issues non réglées de ce projet";
        /// The dashboard's figures, each a link to the list it counts.
        SeeOverdue => "past their deadline", "échéance dépassée";
        SeeKev => "actively exploited", "exploitées activement";
        SeeCritical => "critical issues", "issues critiques";
        SeeSeverity => "open {{severity}} issues", "issues {{severity}} ouvertes";
        /// The OWASP grid and report: a category's figure opens its list.
        CategoryFindings => "unsettled issues of {{category}}", "issues non réglées de {{category}}";
        WeekOpenLink => "issues {{category}} open on {{date}}", "issues {{category}} ouvertes au {{date}}";
        /// The remediation plan's and the blast radius's identifiers.
        IssuesOfIdentifier => "its issues", "ses issues";
        AffectedIdentifiers => "{{count}} — the identifiers", "{{count}} — les identifiants";
        /// `issues.ai_apply_vex`
        ApplyVex => "Carry this suggestion into the triage", "Reprendre cette suggestion dans le triage";
        ApplyVexHint => "Fills the triage form below with the suggested status, justification and statement; nothing is decided until it is submitted.",
            "Remplit le formulaire de triage ci-dessous avec le statut, la justification et l’énoncé suggérés ; rien n’est décidé avant son envoi.";
        /// `issues.ai_suggestion_prefix`
        SuggestionPrefix => "[AI suggestion]", "[Suggestion IA]";
        /// Secondary filter facets: said with a retry when unread, never passed off as empty dropdowns.
        ToolsLoadFailed => "The tools filter could not be loaded.", "Impossible de charger le filtre des outils.";
        TargetsLoadFailed => "The targets filter could not be loaded.", "Impossible de charger le filtre des cibles.";
        ScopesLoadFailed => "The projects filter could not be loaded.", "Impossible de charger le filtre des projets.";
    }
}
