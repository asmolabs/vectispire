//! "One update, many fixes": the remediation page in the simplified view, in English and in French.

words! {
    /// A word of the fix plan.
    pub enum Words {
        Title => "One update, many fixes", "Une mise à jour, plusieurs corrections";
        Subtitle => "Your findings grouped by the one action that clears them.", "Vos constats regroupés par la seule action qui les efface.";
        LoadFailed => "The fix plan could not be loaded.", "Le plan de corrections n'a pas pu être chargé.";
        Summary => "{{findings}} findings an update can clear, by {{actions}} actions.", "{{findings}} constats qu'une mise à jour peut effacer, en {{actions}} actions.";
        SummaryOne => "{{findings}} findings an update can clear, by 1 action.", "{{findings}} constats qu'une mise à jour peut effacer, en 1 action.";
        Beyond => "{{count}} more need a change in your code, not an update.", "{{count}} autres demandent une modification de votre code, pas une mise à jour.";
        BeyondOpen => "See them", "Les voir";
        Nothing => "No update would clear anything you can see.", "Aucune mise à jour n'effacerait quoi que ce soit de ce que vous voyez.";
        UpdateTo => "Update {{package}} from {{from}} to {{to}}", "Mettre {{package}} à jour de {{from}} en {{to}}";
        NoFixYet => "{{package}} {{from}}: no fixed version announced yet", "{{package}} {{from}} : aucune version corrigée annoncée pour l'instant";
        ClearsOne => "clears 1 finding", "efface 1 constat";
        ClearsMany => "clears {{count}} findings", "efface {{count}} constats";
        OfWhich => "{{critical}} critical, {{high}} high", "{{critical}} critiques, {{high}} hautes";
        BlocksOne => "1 blocks a release", "1 bloque une livraison";
        BlocksMany => "{{count}} block a release", "{{count}} bloquent une livraison";
        DoFirst => "Do first", "À faire d'abord";
        In => "in {{targets}}", "dans {{targets}}";
        Findings => "The findings", "Les constats";
        FindingsAria => "The findings of {{package}}", "Les constats de {{package}}";
        FullView => "The full remediation view, with the effort and the deadlines, is in the normal view.", "La vue complète de la remédiation, avec l'effort et les échéances, est dans la vue normale.";
    }
}
