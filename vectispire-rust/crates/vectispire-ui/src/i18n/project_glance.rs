//! "One question at a time" and "My project in one page", the simplified view's checklist pages, in English and in
//! French.

words! {
    /// A word of the guided checklist or of the project page.
    pub enum Words {
        // One question at a time
        QuestionsTitle => "One question at a time", "Une question à la fois";
        QuestionsLoadFailed => "The checklist could not be loaded.", "La checklist n'a pas pu être chargée.";
        QuestionOf => "Question {{at}} of {{total}}", "Question {{at}} sur {{total}}";
        AskedOfYou => "Asked of you as {{profiles}} on {{project}}", "Posée à vous comme {{profiles}} sur {{project}}";
        NoChecklist => "This project has no checklist open.", "Ce projet n'a pas de checklist ouverte.";
        NotYours => "No line of this checklist is asked of you. The person who links profiles to accounts is in the full list.", "Aucune ligne de cette checklist ne vous est posée. La personne qui relie les profils aux comptes est dans la liste complète.";
        NothingLeft => "Nothing waits for you on this checklist.", "Rien ne vous attend sur cette checklist.";
        Skipped => "{{count}} questions still wait for you.", "{{count}} questions vous attendent encore.";
        SkippedOne => "1 question still waits for you.", "1 question vous attend encore.";
        BackToFirst => "Back to the first", "Revenir à la première";
        AllDone => "Done: your answers are saved.", "Terminé : vos réponses sont enregistrées.";
        Closed => "This checklist was submitted: it is answered no more here.", "Cette checklist a été soumise : on n'y répond plus ici.";
        Carried => "Answered \"{{value}}\" on the previous checklist. Is it still true?", "Répondu « {{value}} » sur la checklist précédente. Est-ce toujours vrai ?";
        StillTrue => "Still true", "Toujours vrai";
        Saved => "Saved: {{value}}", "Enregistré : {{value}}";
        Comment => "Why (needed to answer no or not applicable)", "Pourquoi (nécessaire pour répondre non ou non applicable)";
        CommentFirst => "Say why first, then choose.", "Dites pourquoi d'abord, puis choisissez.";
        ProofAsked => "This question also asks for a proof: add it from the full list.", "Cette question demande aussi une preuve : ajoutez-la depuis la liste complète.";
        Previous => "Previous", "Précédente";
        Next => "Next", "Suivante";
        SeeAll => "See all lines", "Voir toutes les lignes";
        Refused => "Not saved: {{detail}}", "Non enregistré : {{detail}}";

        // My project in one page
        GlanceLoadFailed => "The project could not be loaded.", "Le projet n'a pas pu être chargé.";
        GlanceNotFound => "No such project, or none you can see.", "Aucun projet de ce nom, ou aucun que vous puissiez voir.";
        ReleaseTitle => "Can it be released?", "Peut-il être livré ?";
        ReleaseLoadFailed => "The release verdicts could not be loaded.", "Les verdicts de livraison n'ont pas pu être chargés.";
        ReleaseCount => "{{ready}} of {{total}} can be released.", "{{ready}} sur {{total}} peuvent être livrés.";
        NoTargets => "No repository or image is filed in this project yet.", "Aucun dépôt ni aucune image n'est encore rangé dans ce projet.";
        Ready => "Can be released", "Peut être livré";
        NotYet => "Not yet", "Pas encore";
        NotChecked => "Not checked yet", "Pas encore vérifié";
        Why => "Why", "Pourquoi";
        ChecklistTitle => "The checklist", "La checklist";
        ChecklistLoadFailed => "The checklist could not be loaded.", "La checklist n'a pas pu être chargée.";
        NoChecklistYet => "No checklist has been opened on this project yet.", "Aucune checklist n'a encore été ouverte sur ce projet.";
        Answered => "{{done}} of {{total}} lines answered", "{{done}} lignes sur {{total}} répondues";
        StatusDraft => "Being answered", "En cours de réponse";
        StatusSubmitted => "Submitted, waiting for sign-off", "Soumise, en attente de validation";
        StatusSignedOff => "Signed off", "Validée";
        ProfileLeft => "{{count}} left", "{{count}} restantes";
        ProfileDone => "all answered", "toutes répondues";
        ProfileNobody => "nobody linked", "personne de relié";
        You => "you", "vous";
        AnswerMine => "Answer my {{count}} questions", "Répondre à mes {{count}} questions";
        AnswerMineOne => "Answer my question", "Répondre à ma question";
        DueTitle => "Due soon", "Bientôt dû";
        DueNothing => "No proof expires in the next 30 days.", "Aucune preuve n'expire dans les 30 prochains jours.";
        DueExpired => "The proof of \"{{line}}\" has expired.", "La preuve de « {{line}} » a expiré.";
        DueOn => "The proof of \"{{line}}\" expires on {{date}}.", "La preuve de « {{line}} » expire le {{date}}.";
        FullPage => "The full project page, with its components, is in the normal view.", "La page complète du projet, avec ses composants, est dans la vue normale.";
    }
}
