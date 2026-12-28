//! "State of security" and "One decision at a time", the simplified view's pages for the security roles, in English
//! and in French.

words! {
    /// A word of the security roles' simplified pages.
    pub enum Words {
        // State of security
        StateTitle => "State of security", "État de la sécurité";
        StateLoadFailed => "The state of security could not be loaded.", "L'état de la sécurité n'a pas pu être chargé.";
        VerdictEmpty => "Nothing is scanned yet: there is no state to tell.", "Rien n'est encore analysé : il n'y a pas d'état à dire.";
        VerdictExploited => "At risk: {{count}} actively exploited flaws are open.", "À risque : {{count}} failles activement exploitées sont ouvertes.";
        VerdictExploitedOne => "At risk: 1 actively exploited flaw is open.", "À risque : 1 faille activement exploitée est ouverte.";
        VerdictBlocked => "{{failing}} of {{total}} repositories and images cannot be released.", "{{failing}} dépôts et images sur {{total}} ne peuvent pas être livrés.";
        VerdictLate => "Everything can be released, but {{count}} findings are past their deadline.", "Tout peut être livré, mais {{count}} constats ont dépassé leur échéance.";
        VerdictGood => "Under control: everything can be released and nothing is late.", "Sous contrôle : tout peut être livré et rien n'est en retard.";
        FigureReleasable => "can be released", "peuvent être livrés";
        FigureExploited => "actively exploited", "activement exploitées";
        FigureLate => "past their deadline", "en retard sur leur échéance";
        FigureCritical => "critical findings open", "constats critiques ouverts";
        FigureScans => "not scanned or last scan failed", "jamais analysés ou dernière analyse échouée";
        FiguresAria => "The five figures", "Les cinq chiffres";
        WorseTitle => "What got worse in 30 days", "Ce qui s'est dégradé en 30 jours";
        WorseLoadFailed => "The last 30 days could not be read.", "Les 30 derniers jours n'ont pas pu être lus.";
        WorseNothing => "Nothing got worse in the last 30 days.", "Rien ne s'est dégradé ces 30 derniers jours.";
        WorseBacklog => "Open findings rose from {{from}} to {{to}}.", "Les constats ouverts sont passés de {{from}} à {{to}}.";
        WorseSlower => "Fixing takes longer: {{to}} days on average, from {{from}}.", "Corriger prend plus de temps : {{to}} jours en moyenne, contre {{from}}.";
        WorseOutpaced => "More found than fixed: {{found}} found, {{fixed}} fixed.", "Plus de constats trouvés que corrigés : {{found}} trouvés, {{fixed}} corrigés.";
        WorseScope => "Measured over every repository and image you see; the detail behind each figure is one click away.", "Mesuré sur tous les dépôts et images que vous voyez ; le détail de chaque chiffre est à un clic.";
        Detail => "Detail", "Détail";
        DecisionsWait => "{{count}} decisions wait for you.", "{{count}} décisions vous attendent.";
        DecisionsWaitOne => "1 decision waits for you.", "1 décision vous attend.";
        DecideNow => "Decide", "Décider";

        // One decision at a time
        DecideTitle => "One decision at a time", "Une décision à la fois";
        DecideLoadFailed => "The requests could not be loaded.", "Les demandes n'ont pas pu être chargées.";
        DecisionOf => "Decision {{at}} of {{total}}", "Décision {{at}} sur {{total}}";
        Asks => "{{requester}} asks to mark {{finding}} as {{status}}", "{{requester}} demande de marquer {{finding}} comme {{status}}";
        Someone => "Somebody", "Quelqu'un";
        TheFinding => "The finding", "Le constat";
        In => "in {{target}}", "dans {{target}}";
        OpenFinding => "Open the finding", "Ouvrir le constat";
        ReasonGiven => "The reason given", "La raison donnée";
        NoReason => "No reason given.", "Aucune raison donnée.";
        AskedAgo => "Asked {{ago}}", "Demandée {{ago}}";
        Until => "For a limited time, until", "Pour une durée limitée, jusqu'au";
        Skip => "Later", "Plus tard";
        RefuseWhy => "Why you turn it down (kept in the history, and shown to whoever asked)", "Pourquoi vous refusez (conservé dans l'historique, et montré à la personne qui a demandé)";
        RefuseFirst => "Say why first, then turn it down.", "Dites pourquoi d'abord, puis refusez.";
        NothingToDecide => "Nothing waits for your decision.", "Rien n'attend votre décision.";
        Skipped => "{{count}} requests are left for later.", "{{count}} demandes sont laissées pour plus tard.";
        SkippedOne => "1 request is left for later.", "1 demande est laissée pour plus tard.";
        BackToFirst => "Back to the first", "Revenir à la première";
        AllDecided => "Done: every request is decided.", "Terminé : chaque demande est décidée.";
        AlsoWait => "Your own requests and {{rules}} standing rules are in the full queue.", "Vos propres demandes et {{rules}} règles permanentes sont dans la file complète.";
        FullQueue => "The full queue", "La file complète";
        NotSaved => "Not saved: {{detail}}", "Non enregistré : {{detail}}";
    }
}
