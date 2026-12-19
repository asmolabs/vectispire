//! "Is this being used?", the governance readers' adoption page, in English and in French.

words! {
    /// A word of the adoption page.
    pub enum Words {
        Menu => "Is this being used?", "Est-ce utilisé ?";
        Title => "Is this being used?", "Est-ce utilisé ?";
        Subtitle => "Whether people come, and which view they keep — counted by role, never named.", "Si les gens viennent, et quelle vue ils gardent — compté par rôle, jamais nommé.";
        LoadFailed => "The figures could not be loaded.", "Les chiffres n'ont pas pu être chargés.";
        Summary => "{{signed}} of {{accounts}} active accounts signed in during the last {{days}} days.", "{{signed}} comptes actifs sur {{accounts}} se sont connectés ces {{days}} derniers jours.";
        ColRole => "Role", "Rôle";
        ColAccounts => "Active accounts", "Comptes actifs";
        ColSignedIn => "Signed in, {{days}} days", "Connectés, {{days}} jours";
        ColSimplified => "On the simplified view", "En vue simplifiée";
        ColSwitched => "Chose the other view", "Ont choisi l'autre vue";
        ChecklistsTitle => "Who the checklists wait on", "Qui les checklists attendent";
        WaitedOn => "{{count}} people have {{lines}} checklist questions waiting for them.", "{{count}} personnes ont {{lines}} questions de checklist qui les attendent.";
        WaitedOnNone => "No checklist question waits for anyone.", "Aucune question de checklist n'attend personne.";
        Absent => "{{count}} of them have not signed in for {{days}} days: the weekly reminder is all that reaches them.", "{{count}} d'entre elles ne se sont pas connectées depuis {{days}} jours : seul le rappel hebdomadaire les atteint.";
        Unreached => "{{count}} profiles with questions waiting reach nobody: no one is linked, or the account cannot be reminded.", "{{count}} profils avec des questions en attente n'atteignent personne : personne n'y est relié, ou le compte ne peut pas être rappelé.";
        ToContacts => "Link the profiles from each project's checklist.", "Reliez les profils depuis la checklist de chaque projet.";
        NotKept => "Which screens people open is not recorded, so it is not shown.", "Les écrans que les gens ouvrent ne sont pas enregistrés : ils ne sont donc pas montrés.";
    }
}
