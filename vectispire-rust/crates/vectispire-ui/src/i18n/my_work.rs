//! The simplified view's home ("My work") and its "Who to ask" page, in English and in French.
//!
//! A sentence that carries a glossary term is split around it (`…Before`, `…After`): the term is a button of its
//! own, and the two languages do not put it at the same place.

words! {
    /// A word of the simplified home or of "Who to ask".
    pub enum Words {
        Title => "My work", "Mon travail";
        Subtitle => "What waits for you — and only that. Everything else is in the normal view.", "Ce qui vous attend — et seulement cela. Tout le reste est dans la vue normale.";
        LoadFailed => "Your work could not be loaded.", "Votre travail n'a pas pu être chargé.";

        FigureBlocked => "Repositories whose release is blocked", "Dépôts dont la livraison est bloquée";
        FigureLines => "Checklist questions for you", "Questions de checklist pour vous";
        FigureWaiting => "Your requests waiting for a second person", "Vos demandes en attente d'une seconde personne";

        BlockedTitle => "What blocks a release", "Ce qui bloque une livraison";
        BlockedBefore => "These repositories and images fail their ", "Ces dépôts et images ne passent pas leur ";
        BlockedAfter => ": they cannot be released until it passes.", " : ils ne peuvent pas être livrés tant qu'elle ne passe pas.";
        BlockedNone => "Nothing you can see is blocked: every gate passes.", "Rien de ce que vous voyez n'est bloqué : toutes les gates passent.";
        BlockedMore => "{{count}} more on the security screen", "{{count}} de plus sur l'écran sécurité";
        WhyBlocked => "Why", "Pourquoi";

        LinesTitle => "Questions asked of you", "Questions qui vous sont posées";
        LinesBefore => "Each question of a ", "Chaque question d'une ";
        LinesAfter => " is asked of a profile; these are the ones asked of yours.", " est posée à un profil ; voici celles posées aux vôtres.";
        LinesNone => "No checklist question waits for you.", "Aucune question de checklist ne vous attend.";
        LinesOne => "1 question on {{project}}, as {{profiles}}", "1 question sur {{project}}, en tant que {{profiles}}";
        LinesMany => "{{count}} questions on {{project}}, as {{profiles}}", "{{count}} questions sur {{project}}, en tant que {{profiles}}";
        Answer => "Answer", "Répondre";

        WaitingTitle => "Waiting on somebody else", "En attente de quelqu'un d'autre";
        WaitingBefore => "A decision other than fixing waits for a ", "Une décision autre que corriger attend une ";
        WaitingAfter => ".", ".";
        WaitingNone => "None of your requests is waiting.", "Aucune de vos demandes n'est en attente.";
        WaitingSome => "{{count}} of your requests are waiting.", "{{count}} de vos demandes sont en attente.";
        WaitingOne => "1 of your requests is waiting.", "1 de vos demandes est en attente.";
        WaitingOpen => "See them", "Les voir";

        AskTitle => "Who to ask", "À qui demander";
        AskSubtitle => "The people to turn to about security: for your teams, the rules, and your checklists.", "Les personnes vers qui vous tourner pour la sécurité : pour vos équipes, les règles et vos checklists.";
        AskLoadFailed => "Who to ask could not be loaded.", "La liste des personnes à qui demander n'a pas pu être chargée.";
        AskTeams => "Your teams", "Vos équipes";
        AskTeamsHelp => "approves your team's requests and answers its security questions", "approuve les demandes de votre équipe et répond à ses questions de sécurité";
        AskNoTeam => "You belong to no team. Ask a CISO, or an administrator to add you to your team.", "Vous n'appartenez à aucune équipe. Demandez à un RSSI, ou à un administrateur de vous ajouter à votre équipe.";
        AskNoChampion => "No security champion in this team: ask a CISO.", "Pas de champion sécurité dans cette équipe : demandez à un RSSI.";
        AskTeam => "Team {{team}}", "Équipe {{team}}";
        AskCisos => "The release rules", "Les règles de livraison";
        AskCisosHelp => "sets the release rules and decides what a champion may not", "fixe les règles de livraison et décide de ce qu'un champion ne peut pas trancher";
        AskNoCiso => "No CISO account is active. Ask an administrator.", "Aucun compte RSSI n'est actif. Demandez à un administrateur.";
        AskContacts => "Your checklists", "Vos checklists";
        AskContactsHelp => "answers the questions of this profile, which are not yours", "répond aux questions de ce profil, qui ne sont pas les vôtres";
        AskContact => "{{profile}} on {{project}}", "{{profile}} sur {{project}}";
        AskNoContact => "Nobody else is named on the checklists that ask you something.", "Personne d'autre n'est désigné sur les checklists qui vous posent des questions.";
        NoName => "Somebody without a name shown", "Une personne sans nom affiché";
        MenuWho => "Who to ask", "À qui demander";
        // French puts a space before the colon: written into the page as `": "`, it read "Pourquoi:".
        Colon => ": ", " : ";
    }
}
