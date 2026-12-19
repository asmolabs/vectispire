//! The developer pages: "Can I release?" with the rules behind it and whether the last scan worked, and "My
//! findings", in English and in French.
//!
//! **Plain words, never the policy's field names**: these pages are read by people who never opened the gate's
//! screen, and a rule is said as what it does to their release.

words! {
    /// A word of the developer pages.
    pub enum Words {
        Title => "Can I release?", "Puis-je livrer ?";
        LoadFailed => "Whether this can be released could not be loaded.", "Impossible de savoir si ceci peut être livré.";
        Open => "Can I release?", "Puis-je livrer ?";
        OpenAria => "Can {{name}} be released?", "{{name}} peut-il être livré ?";

        Yes => "Yes", "Oui";
        YesDetail => "Every rule holds: nothing blocks a release.", "Toutes les règles sont tenues : rien ne bloque une livraison.";
        NotYet => "Not yet", "Pas encore";
        NotYetOne => "1 thing to fix", "1 chose à corriger";
        NotYetMany => "{{count}} things to fix", "{{count}} choses à corriger";
        Unknown => "Not known", "Inconnu";
        NeverScanned => "This has never been scanned: there is nothing to judge yet.", "Ceci n'a jamais été analysé : il n'y a encore rien à juger.";
        LastScanFailed => "The last scan failed: what it would have found is unknown, so the release is held.", "La dernière analyse a échoué : ce qu'elle aurait trouvé est inconnu, la livraison est donc retenue.";
        InProgress => "A scan is running: the answer below is the previous scan's.", "Une analyse est en cours : la réponse ci-dessous est celle de l'analyse précédente.";
        CheckedAt => "last checked {{when}}", "dernière vérification {{when}}";
        Evaluated => "{{count}} open findings were weighed.", "{{count}} constats ouverts ont été pesés.";
        HowToFix => "How to fix", "Comment corriger";
        UpdateTo => "Update {{package}} to {{version}}", "Mettre {{package}} à jour en {{version}}";
        SeeFinding => "See the finding", "Voir le constat";
        PassedChecks => "Everything else the rules ask holds.", "Tout le reste de ce que demandent les règles est tenu.";

        RulesTitle => "What blocks a release here", "Ce qui bloque une livraison ici";
        RulesTarget => "Set by your security team for this one.", "Fixées par votre équipe sécurité pour celui-ci.";
        RulesGlobal => "Set by your security team for every repository and image.", "Fixées par votre équipe sécurité pour tous les dépôts et images.";
        RulesBuiltIn => "The application's default: nobody has changed them.", "Celles de l'application par défaut : personne ne les a changées.";
        RuleSeverity => "Any open finding rated {{severity}} or worse.", "Tout constat ouvert de gravité {{severity}} ou pire.";
        RuleNoSeverity => "Severity alone blocks nothing here.", "Ici, la gravité seule ne bloque rien.";
        RuleKevBefore => "Any flaw that is ", "Toute faille ";
        RuleKevAfter => ", whatever its severity.", ", quelle que soit sa gravité.";
        RuleFixable => "Only a finding with a fixed version to move to counts.", "Seul compte un constat pour lequel une version corrigée existe.";
        RuleTriagedBefore => "A finding an approver ruled out or recorded as an ", "Un constat qu'un approbateur a écarté ou enregistré comme ";
        RuleTriagedAfter => " does not block.", " ne bloque pas.";
        RuleTriagedCounts => "Even a finding somebody decided about still blocks.", "Même un constat sur lequel quelqu'un a tranché bloque encore.";
        RuleUncovered => "Code in a language no installed rule can read.", "Du code dans un langage qu'aucune règle installée ne sait lire.";
        RuleAiReview => "The findings of the AI review count too.", "Les constats de la revue par IA comptent aussi.";
        RulePlugins => "The findings of the plugins count too.", "Les constats des plugins comptent aussi.";
        RuleObservation => "A repository never scanned, or whose last scan failed, cannot pass.", "Un dépôt jamais analysé, ou dont la dernière analyse a échoué, ne peut pas passer.";

        ScanTitle => "Did my scan work?", "Mon analyse a-t-elle marché ?";
        ScanNone => "No scan yet.", "Aucune analyse pour l'instant.";
        ScanWorked => "Yes", "Oui";
        ScanWorkedDetail => "Every check ran.", "Toutes les vérifications ont tourné.";
        ScanPartly => "Partly", "En partie";
        ScanPartlyOne => "1 check could not run, so its result is unknown.", "1 vérification n'a pas pu tourner : son résultat est inconnu.";
        ScanPartlyMany => "{{count}} checks could not run, so their result is unknown.", "{{count}} vérifications n'ont pas pu tourner : leur résultat est inconnu.";
        ScanFailed => "No", "Non";
        ScanFailedDetail => "The scan failed: it found nothing because it looked at nothing.", "L'analyse a échoué : elle n'a rien trouvé parce qu'elle n'a rien regardé.";
        ScanRunning => "Still running", "En cours";
        ScanRunningDetail => "Come back when it is done.", "Revenez quand elle sera terminée.";
        ScanChecksUnknown => "Which checks ran was not recorded for this scan.", "Les vérifications faites n'ont pas été enregistrées pour cette analyse.";
        CheckCode => "Your code", "Votre code";
        CheckLibraries => "Libraries", "Bibliothèques";
        CheckSecrets => "Secrets", "Secrets";
        CheckInfrastructure => "Infrastructure files", "Fichiers d'infrastructure";
        CheckedNone => "checked, nothing found", "vérifié, rien trouvé";
        CheckedOne => "checked, 1 finding", "vérifié, 1 constat";
        CheckedMany => "checked, {{count}} findings", "vérifié, {{count}} constats";
        Checked => "checked", "vérifié";
        NotChecked => "not checked: its result is unknown", "non vérifié : son résultat est inconnu";
        ScannerSaid => "What the scanner said", "Ce qu'a dit l'analyseur";
        ScanDetail => "The scan in full", "L'analyse en détail";
        ScanAgain => "Scan again", "Relancer l'analyse";
        ScanQueued => "A scan is queued.", "Une analyse est en file d'attente.";
        ScanRefused => "The scan could not be queued.", "L'analyse n'a pas pu être mise en file.";
        AskForScan => "Only an administrator can start a scan: ", "Seul un administrateur peut lancer une analyse : ";

        FindingsTitle => "My findings", "Mes constats";
        FindingsSubtitle => "What you can see, in three groups. The full list, with its filters, is one click away.", "Ce que vous voyez, en trois groupes. La liste complète, avec ses filtres, est à un clic.";
        FindingsLoadFailed => "Your findings could not be loaded.", "Vos constats n'ont pas pu être chargés.";
        GroupBlocks => "Blocks a release", "Bloque une livraison";
        GroupBlocksNone => "Nothing you can see blocks a release.", "Rien de ce que vous voyez ne bloque une livraison.";
        GroupFix => "To fix", "À corriger";
        GroupFixNone => "Nothing is left to fix.", "Il ne reste rien à corriger.";
        GroupWaiting => "Waiting on someone", "En attente de quelqu'un";
        GroupWaitingNone => "No finding waits for a decision.", "Aucun constat n'attend de décision.";
        GroupWaitingHelpBefore => "A request to set a finding aside waits for a ", "Une demande pour écarter un constat attend une ";
        GroupWaitingHelpAfter => ".", ".";
        AllOf => "All {{count}} in the full list", "Les {{count}} dans la liste complète";
        On => "on {{target}}", "sur {{target}}";
        MenuFindings => "My findings", "Mes constats";
    }
}
