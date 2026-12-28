//! The standing triage rules' words (decision 0050) — the list, a rule's page, the proposal form, and the
//! rule named on an issue and in the exceptions register — taken from the Angular interface's
//! `triage_rules` keys, in English and in French.

words! {
    /// A word of the standing rules' screens.
    pub enum Words {
        Menu => "Standing triage rules", "Règles de triage permanentes";
        Title => "Standing triage rules", "Règles de triage permanentes";
        Subtitle => "A standing rule settles the new issues it matches the moment a scan creates them — never an issue that already exists, and never a finding: every issue it settles stays listed, says which rule settled it, and comes back under review at the rule’s review date.",
            "Une règle permanente tranche les nouvelles vulnérabilités qu’elle reconnaît dès qu’un scan les crée — jamais une vulnérabilité qui existe déjà, et jamais en masquant un constat : chacune reste listée, dit quelle règle l’a tranchée et revient en examen à la date de revue de la règle.";
        AllStates => "All states", "Tous les états";
        FilterState => "State", "État";
        Empty => "No standing rule.", "Aucune règle permanente.";
        DetailLoadFailed => "This standing rule could not be loaded.", "Impossible de charger cette règle permanente.";
        MatchesLoadFailed => "Could not load the existing issues this rule would match.", "Impossible de charger les vulnérabilités existantes que cette règle reconnaîtrait.";
        Back => "Back to the standing rules", "Retour aux règles permanentes";
        RuleNumber => "Rule #{{id}}", "Règle n° {{id}}";
        ScopeRepository => "Repository {{name}}", "Dépôt {{name}}";
        ScopeProject => "Project {{name}}", "Projet {{name}}";
        ColRule => "Rule", "Règle";
        ColNumber => "No.", "N°";
        ScopeKindRepository => "repository", "dépôt";
        ScopeKindProject => "project", "projet";
        TabActive => "Active", "Actives";
        TabPending => "Waiting for approval", "En attente";
        TabEnded => "Ended", "Terminées";
        TabAll => "All", "Toutes";
        EmptyTab => "No rule in this state.", "Aucune règle dans cet état.";
        ColState => "State", "État";
        ColMatch => "Matches", "Reconnaît";
        ColScope => "Scope", "Périmètre";
        ColDecision => "Decision", "Décision";
        ColReview => "Review date", "Date de revue";
        ColProposedBy => "Proposed by", "Proposée par";
        ColIssue => "Issue", "Vulnérabilité";
        StatePending => "Waiting for approval", "En attente d’approbation";
        StateActive => "Active", "Active";
        StateRetired => "Retired", "Retirée";
        StateRevoked => "Revoked", "Révoquée";
        StateLapsed => "Lapsed", "Échue";
        StateRefused => "Refused", "Refusée";
        MatchTitle => "What it matches", "Ce qu’elle reconnaît";
        DecisionTitle => "What it decides", "Ce qu’elle décide";
        LifeTitle => "Who decided it", "Qui l’a décidée";
        FieldType => "Finding type", "Type de constat";
        FieldIdentifier => "Scanner rule id", "Identifiant de règle du scanner";
        FieldPath => "Path", "Chemin";
        FieldTool => "Tool key", "Clé d’outil";
        FieldScope => "Scope", "Périmètre";
        FieldStatus => "Status", "Statut";
        FieldJustification => "VEX justification", "Justification VEX";
        FieldComment => "Why these findings are harmless", "Pourquoi ces constats sont sans danger";
        FieldReview => "Review date", "Date de revue";
        AnyIdentifier => "any identifier of this type", "tout identifiant de ce type";
        Proposed => "Proposed", "Proposée";
        Approved => "Approved", "Approuvée";
        NotApproved => "not approved", "non approuvée";
        Ended => "Ended", "Terminée";
        EndedByNobody => "nobody — its review date passed", "personne — sa date de revue est passée";
        Approve => "Approve", "Approuver";
        ApproveHelp => "Grants the rule as proposed: from now on it settles the new issues it matches. To change it, propose another.",
            "Accorde la règle telle que proposée : dès maintenant, elle tranche les nouvelles vulnérabilités qu’elle reconnaît. Pour la changer, proposez-en une autre.";
        Refuse => "Refuse", "Refuser";
        Withdraw => "Withdraw", "Retirer ma proposition";
        Retire => "Retire", "Retirer";
        Revoke => "Revoke", "Révoquer";
        RefuseConsequence => "The rule is turned down and never applies to anything.", "La règle est refusée et ne s’applique jamais à rien.";
        RetireConsequence => "The rule stops settling new issues. The issues it already settled stay decided until their review date.",
            "La règle cesse de trancher les nouvelles vulnérabilités. Celles qu’elle a déjà tranchées le restent jusqu’à leur date de revue.";
        RevokeConsequence => "The rule stops settling new issues, and every issue it settled goes back under review now — each recording that this rule was revoked.",
            "La règle cesse de trancher les nouvelles vulnérabilités, et toutes celles qu’elle a tranchées reviennent en examen dès maintenant — chacune enregistrant la révocation de cette règle.";
        Reason => "Reason", "Motif";
        MatchesTitle => "Existing issues it would have matched", "Vulnérabilités existantes qu’elle aurait reconnues";
        MatchesHelp => "A rule never applies to an issue that already exists. These open issues under review match its terms; settling them is a person’s decision, through the backlog’s bulk triage.",
            "Une règle ne s’applique jamais à une vulnérabilité qui existe déjà. Ces vulnérabilités ouvertes, en cours d’examen, répondent à ses termes ; les trancher est la décision d’une personne, par le triage groupé de la liste.";
        MatchesNone => "No open issue under review matches this rule.", "Aucune vulnérabilité ouverte en cours d’examen ne répond à cette règle.";
        MatchesCount => "{{count}} issue(s) match.", "{{count}} vulnérabilité(s) y répond(ent).";
        MatchesTruncated => "More issues match than are listed: the first {{count}} are shown.",
            "Plus de vulnérabilités y répondent que n’en montre la liste : les {{count}} premières sont affichées.";
        FormTitle => "Propose a standing triage rule", "Proposer une règle de triage permanente";
        FormSubtitle => "A decision written in advance for the issues scans have not created yet. It applies to nothing until it is active, and is never edited: to change it, retire it and propose another.",
            "Une décision écrite à l’avance pour les vulnérabilités que les scans n’ont pas encore créées. Elle ne s’applique à rien tant qu’elle n’est pas active, et ne se modifie jamais : pour la changer, retirez-la et proposez-en une autre.";
        FormIdentifierHelp => "Matched exactly, as the scanner names its rule (generic-api-key, CVE-2026-1234). Empty covers every identifier of the type.",
            "Comparé exactement, tel que le scanner nomme sa règle (generic-api-key, CVE-2026-1234). Vide, il couvre tous les identifiants du type.";
        FormPathHelp => "A glob over the repository-relative path: ** for any directories, * and ? within a name. ** alone covers every path.",
            "Un motif sur le chemin relatif au dépôt : ** pour n’importe quels répertoires, * et ? dans un nom. ** seul couvre tous les chemins.";
        FormToolHelp => "The tool key its findings carry: plugin:<id> or import:<source>/<tool>.",
            "La clé d’outil que portent ses constats : plugin:<id> ou import:<source>/<outil>.";
        FormScopeRepository => "Repository", "Dépôt";
        FormScopeProject => "Project", "Projet";
        FormReviewHelp => "YYYY-MM-DD, at most 365 days away (90 for a secret rule). The rule lapses then, and its issues come back under review.",
            "AAAA-MM-JJ, au plus dans 365 jours (90 pour une règle sur les secrets). La règle échoit alors, et ses vulnérabilités reviennent en examen.";
        FormReviewUnreadable => "The review date reads YYYY-MM-DD.", "La date de revue s’écrit AAAA-MM-JJ.";
        FormSecretNote => "A secret rule always takes a second person to approve it, and is reviewed at most 90 days away. It cannot tell a placeholder from a live credential: every new secret it settles is still reported to the SOC.",
            "Une règle sur les secrets demande toujours l’approbation d’une deuxième personne, et sa revue est au plus dans 90 jours. Elle ne distingue pas un exemple d’un vrai secret : chaque nouveau secret qu’elle tranche est toujours signalé au SOC.";
        FormSubmit => "Propose", "Proposer";
        FormReadsOnly => "This account cannot propose a rule: a rule settles triage decisions, which this role does not take.",
            "Ce compte ne peut pas proposer de règle : une règle tranche des décisions de triage, que ce rôle ne prend pas.";
        Proposal => "+ New rule", "+ Nouvelle règle";
        Done => "Done.", "C’est fait.";
        // On an issue and in its history.
        SettledByRule => "Settled by standing rule #{{id}}", "Tranchée par la règle permanente n° {{id}}";
        HistoryByRule => "by standing rule #{{id}} — nobody looked at this issue", "par la règle permanente n° {{id}} — personne n’a examiné cette vulnérabilité";
        HistoryAboutRule => "standing rule #{{id}}", "règle permanente n° {{id}}";
        // In the exceptions register.
        ByRule => "Standing rule #{{id}}", "Règle permanente n° {{id}}";
        RegisterRulesTitle => "Standing triage rules", "Règles de triage permanentes";
        RegisterRulesSubtitle => "Each rule is one exception with many issues under it: the new issues it matched were settled the moment a scan created them, with the rule’s review date. Its issues are listed above, each naming the rule.",
            "Chaque règle est une exception qui couvre plusieurs vulnérabilités : celles qu’elle a reconnues ont été tranchées dès qu’un scan les a créées, avec la date de revue de la règle. Elles figurent ci-dessus, chacune nommant la règle.";
        RegisterRulesIssues => "Issues", "Vulnérabilités";
        RegisterRulesApproved => "Proposed · approved", "Proposée · approuvée";
    }
}
