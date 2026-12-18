//! The four-eyes words of lot I §4 — the queue of exceptions waiting for a second person, who asked and who
//! approved an exception, the legacy approvals of 2.0, and the audit dossier of a period — in English and in
//! French. **Each word is written with both languages or not at all.**

words! {
    /// A word of the approvals and the audit dossier.
    pub enum Words {
        Menu => "Pending approvals", "Approbations en attente";
        Title => "Exceptions waiting for a second person", "Exceptions en attente d’une seconde personne";
        Subtitle => "An exception — not affected, or a risk accepted — is never approved by the person who asked for it. Until somebody else approves it, the issue stays open and counts like any other: nothing is hidden yet.",
            "Une exception — non affecté, ou risque accepté — n’est jamais approuvée par la personne qui l’a demandée. Tant qu’une autre personne ne l’a pas approuvée, la vulnérabilité reste ouverte et compte comme les autres : rien n’est encore masqué.";
        IssuesTitle => "On issues", "Sur des vulnérabilités";
        RulesTitle => "Standing triage rules", "Règles de triage permanentes";
        Nothing => "Nothing waits for approval.", "Rien n’attend d’approbation.";
        Truncated => "More requests wait than this page lists; the oldest are not shown.", "Plus de demandes attendent que cette page n’en montre ; les plus anciennes ne sont pas affichées.";
        ColIssue => "Issue", "Vulnérabilité";
        ColTarget => "Target", "Cible";
        ColAsked => "Asks for", "Demande";
        ColWhy => "Justification", "Justification";
        ColRequestedBy => "Asked by", "Demandée par";
        ColRequestedAt => "Asked on", "Demandée le";
        ColExpires => "Until", "Jusqu’au";
        ColApprovedBy => "Approved by", "Approuvée par";
        Approve => "Approve", "Approuver";
        Refuse => "Turn down", "Refuser";
        Withdraw => "Withdraw", "Retirer";
        ReasonLabel => "Reason for turning it down (kept in the history)", "Motif du refus (conservé dans l’historique)";
        OwnRequest => "Your own request: somebody else approves it.", "Votre propre demande : une autre personne l’approuve.";
        Reserved => "Reserved to a CISO or an administrator: a security champion approves only what a developer asked for.",
            "Réservée à un RSSI ou à un administrateur : un champion sécurité n’approuve que ce qu’un développeur a demandé.";
        Endorse => "Endorse", "Viser";
        EndorsedBy => "endorsed by {{endorser}}", "visée par {{endorser}}";
        AlreadyEndorsed => "Endorsed already: a CISO or an administrator grants it.",
            "Déjà visée : un RSSI ou un administrateur l’accorde.";
        RulesToSeniors => "A CISO or an administrator approves standing rules: a security champion endorses developers’ exceptions only.",
            "Un RSSI ou un administrateur approuve les règles permanentes : un champion sécurité ne fait que viser les exceptions des développeurs.";
        Endorsed => "Endorsed: the request now waits for a CISO or an administrator to grant it.",
            "Visée : la demande attend maintenant qu’un RSSI ou un administrateur l’accorde.";
        Approved => "Approved: the exception now applies.", "Approuvée : l’exception s’applique désormais.";
        Refused => "Turned down: the issue is back under review.", "Refusée : la vulnérabilité est de nouveau à revoir.";
        ApprovedRule => "Rule approved: it settles the new issues it matches from now on.", "Règle approuvée : elle tranche désormais les nouvelles vulnérabilités qu’elle reconnaît.";
        RefusedRule => "Rule turned down.", "Règle refusée.";
        AnyIdentifier => "every identifier", "tout identifiant";
        Unrecorded => "not recorded", "non enregistré";

        // ------------------------------------------------------------------ an exception's approval
        FourEyes => "{{requester}} asked, {{approver}} approved", "{{requester}} a demandé, {{approver}} a approuvé";
        FourEyesNoRequester => "approved by {{approver}}", "approuvée par {{approver}}";
        Waiting => "asked by {{requester}}, waiting for a second person", "demandée par {{requester}}, en attente d’une seconde personne";
        Legacy => "{{actor}} — approved before 2.1, no second person recorded", "{{actor}} — approuvée avant la 2.1, sans seconde personne enregistrée";
        LegacyShort => "before 2.1, no second person recorded", "avant la 2.1, sans seconde personne enregistrée";
        IssueRequest => "Asked by {{requester}} on {{at}}", "Demandée par {{requester}} le {{at}}";
        IssueApproval => "Approved by {{approver}} on {{at}}", "Approuvée par {{approver}} le {{at}}";
        IssueLegacy => "Approved before 2.1: no second person is recorded for this exception.", "Approuvée avant la 2.1 : aucune seconde personne n’est enregistrée pour cette exception.";
        TriageHint => "Not affected and risk accepted always wait for a second person, whoever asks: the issue stays open until somebody else approves.", "Non affecté et risque accepté attendent toujours une seconde personne, quel que soit le demandeur : la vulnérabilité reste ouverte jusqu’à l’approbation par quelqu’un d’autre.";

        // ------------------------------------------------------------------ the audit dossier
        DossierTitle => "Audit dossier", "Dossier d’audit";
        DossierHint => "One signed archive for a period: the exceptions with their author and approver, the standing rules, every triage decision, the audit trail of the period and the verification of the whole chain, the targets’ coverage and the scanner versions. VERIFY.txt inside says how to check it offline.",
            "Une archive signée pour une période : les exceptions avec leur auteur et leur approbateur, les règles permanentes, chaque décision de triage, le journal d’audit de la période et la vérification de toute la chaîne, la couverture des cibles et les versions des scanners. VERIFY.txt, à l’intérieur, explique comment la vérifier hors ligne.";
        DossierFrom => "From (YYYY-MM-DD)", "Du (AAAA-MM-JJ)";
        DossierTo => "To, included (YYYY-MM-DD)", "Au, inclus (AAAA-MM-JJ)";
        DossierTake => "Download the dossier", "Télécharger le dossier";
        DossierBadDates => "Give both dates as YYYY-MM-DD, the first not after the second.", "Indiquez les deux dates au format AAAA-MM-JJ, la première au plus tard égale à la seconde.";
        DossierFailed => "The dossier could not be produced:", "Le dossier n’a pas pu être produit :";
    }
}
