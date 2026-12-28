//! The audit log's operations in words — Angular's `audit_log.operations.*`, where it had the operation, and
//! Vectispire 2's own for the ones it added (the sessions screen, account requests, standing triage rules,
//! the antivirus, the request bound…).
//!
//! **An exhaustive `match`, not a table.** An operation added to [`AuditOperation`] without its words does
//! not compile here, and `tests/audit_operations.rs` checks that none of the words is empty, the code
//! itself, or shared with another operation — two operations read alike are one operation to the reader.
//!
//! **A code the interface does not know is shown as it came**: a server newer than the interface may
//! record an operation this build never heard of, and the row must still say something — never an empty
//! cell, never another operation's name.

use super::Lang;
use std::borrow::Cow;
use vectispire_contracts::audit::AuditOperation;

/// The operation's words, in English and in French.
#[must_use]
pub const fn words(operation: AuditOperation) -> (&'static str, &'static str) {
    match operation {
        AuditOperation::LoginSuccess => ("Sign-in succeeded", "Connexion réussie"),
        AuditOperation::LoginFailure => ("Sign-in failed", "Échec de connexion"),
        AuditOperation::LoginBlocked => ("Sign-in blocked", "Connexion bloquée"),
        AuditOperation::PasswordChanged => ("Password changed", "Mot de passe modifié"),
        AuditOperation::SessionEnded => ("Session ended", "Session fermée"),
        AuditOperation::UserCreated => ("Account created", "Compte créé"),
        AuditOperation::UserUpdated => ("Account changed", "Compte modifié"),
        AuditOperation::UserPasswordReset => ("Password reset", "Mot de passe réinitialisé"),
        AuditOperation::UserDeleted => ("Account deleted", "Compte supprimé"),
        AuditOperation::AccountRequestFiled => {
            ("Account request filed", "Demande de compte déposée")
        }
        AuditOperation::AccountRequestApproved => {
            ("Account request approved", "Demande de compte acceptée")
        }
        AuditOperation::AccountRequestRejected => {
            ("Account request rejected", "Demande de compte rejetée")
        }
        AuditOperation::ApiKeyCreated => ("API key created", "Clé d'API créée"),
        AuditOperation::ApiKeyDeleted => ("API key revoked", "Clé d'API révoquée"),
        AuditOperation::SettingUpdated => ("Setting changed", "Paramètre modifié"),
        AuditOperation::SettingRefused => (
            "Setting change refused",
            "Modification de paramètre refusée",
        ),
        AuditOperation::IssueTriaged => ("Issue triaged", "Constat trié"),
        AuditOperation::ScanTriggered => ("Scan triggered", "Analyse déclenchée"),
        AuditOperation::AiReviewRequested => ("AI review requested", "Revue IA demandée"),
        AuditOperation::ReportExported => ("Report exported", "Rapport exporté"),
        AuditOperation::TicketCreated => ("Ticket created", "Ticket créé"),
        AuditOperation::TicketLinked => ("Ticket linked", "Ticket lié"),
        AuditOperation::TicketClosed => ("Ticket closed", "Ticket fermé"),
        AuditOperation::TicketSynced => ("Ticket synchronised", "Ticket synchronisé"),
        AuditOperation::TriageContradictedByTracker => (
            "Tracker contradicts a settled triage",
            "Traqueur en désaccord avec un triage réglé",
        ),
        AuditOperation::GatePolicyUpdated => {
            ("Gate policy changed", "Politique de barrière modifiée")
        }
        AuditOperation::ControlDeclared => ("Control declared", "Mesure déclarée"),
        AuditOperation::AsvsLevelUpdated => {
            ("ASVS target level updated", "Niveau cible ASVS modifié")
        }
        AuditOperation::AsvsRequirementDecided => {
            ("ASVS requirement decided", "Exigence ASVS évaluée")
        }
        AuditOperation::CertifiedScopeChanged => {
            ("Certified scope changed", "Périmètre certifié modifié")
        }
        AuditOperation::ThreatIntelSynced => (
            "Threat intelligence synchronised",
            "Renseignement sur les menaces synchronisé",
        ),
        AuditOperation::TeamUpdated => ("Team changed", "Équipe modifiée"),
        AuditOperation::TeamAccessChanged => ("Team access changed", "Accès de l'équipe modifiés"),
        AuditOperation::SolutionUpdated => ("Solution changed", "Solution modifiée"),
        AuditOperation::ProjectUpdated => ("Project changed", "Projet modifié"),
        AuditOperation::ProjectRepositoriesChanged => {
            ("Project repositories changed", "Dépôts du projet modifiés")
        }
        AuditOperation::ProjectContainersChanged => {
            ("Project images changed", "Images du projet modifiées")
        }
        AuditOperation::AccessDenied => ("Access denied", "Accès refusé"),
        AuditOperation::AgentCredentialSent => (
            "Credential sent to an agent",
            "Identifiant envoyé à un agent",
        ),
        AuditOperation::ScanAttemptsRepaired => (
            "Scan attempts given back at upgrade",
            "Tentatives d'analyse rendues à la mise à jour",
        ),
        AuditOperation::AgentResultSubmitted => {
            ("Agent result submitted", "Résultat d'agent soumis")
        }
        AuditOperation::AgentScanFailed => (
            "Scan could not run on an agent",
            "Scan impossible sur un agent",
        ),
        AuditOperation::AgentResultRefused => ("Agent result refused", "Résultat d'agent refusé"),
        AuditOperation::AgentSigningKeyPinned => (
            "Agent signing key pinned",
            "Clé de signature d'agent épinglée",
        ),
        AuditOperation::AgentSealingKeyAccepted => (
            "Agent sealing key accepted",
            "Clé de scellement d'agent acceptée",
        ),
        AuditOperation::AgentSealingKeyRefused => (
            "Agent sealing key refused",
            "Clé de scellement d'agent refusée",
        ),
        AuditOperation::AgentSealingKeyReset => (
            "Agent sealing key reset",
            "Clé de scellement d'agent réinitialisée",
        ),
        AuditOperation::BadgePublished => ("Badge published", "Badge publié"),
        AuditOperation::RuleSetUploaded => ("Rule set uploaded", "Jeu de règles téléversé"),
        AuditOperation::RuleSetActivated => ("Rule set activated", "Jeu de règles activé"),
        AuditOperation::RuleSetDeactivated => ("Rule set deactivated", "Jeu de règles désactivé"),
        AuditOperation::AgentCreated => ("Agent created", "Agent créé"),
        AuditOperation::AgentUpdated => ("Agent changed", "Agent modifié"),
        AuditOperation::AgentDeleted => ("Agent deleted", "Agent supprimé"),
        AuditOperation::PostureDigestSent => ("Posture report sent", "Rapport de posture envoyé"),
        AuditOperation::PluginRegistered => ("Plugin registered", "Plugin enregistré"),
        AuditOperation::PluginUpdated => ("Plugin changed", "Plugin modifié"),
        AuditOperation::PluginEnabledChanged => {
            ("Plugin enabled or disabled", "Plugin activé ou désactivé")
        }
        AuditOperation::PluginActivated => (
            "Plugin switched on for a project",
            "Plugin activé pour un projet",
        ),
        AuditOperation::PluginDeactivated => (
            "Plugin switched off for a project",
            "Plugin désactivé pour un projet",
        ),
        AuditOperation::PluginSignatureWaived => (
            "Plugin allowed to run unsigned",
            "Plugin autorisé à tourner sans signature",
        ),
        AuditOperation::PluginSignatureWaiverRevoked => (
            "Plugin no longer allowed to run unsigned",
            "Plugin qui n’est plus autorisé à tourner sans signature",
        ),
        AuditOperation::SarifSourceChanged => ("SARIF source changed", "Source SARIF modifiée"),
        AuditOperation::SarifImported => ("SARIF report imported", "Rapport SARIF importé"),
        AuditOperation::SarifImportRefused => ("SARIF import refused", "Import SARIF refusé"),
        AuditOperation::CoverageImported => (
            "Coverage report recorded",
            "Rapport de couverture enregistré",
        ),
        AuditOperation::TestReportImported => {
            ("Test report recorded", "Rapport de tests enregistré")
        }
        AuditOperation::BuildSbomImported => ("Build SBOM recorded", "SBOM de build enregistré"),
        AuditOperation::ReportImportRefused => {
            ("Report import refused", "Import de rapport refusé")
        }
        AuditOperation::ChecklistTemplateImported => {
            ("Checklist template imported", "Modèle de checklist importé")
        }
        AuditOperation::ChecklistTemplateLayoutConfirmed => (
            "Checklist template layout confirmed",
            "Disposition du modèle de checklist confirmée",
        ),
        AuditOperation::ChecklistTemplateItemsPaired => (
            "Checklist template items paired",
            "Lignes du modèle de checklist appariées",
        ),
        AuditOperation::ChecklistTemplateEvidenceSet => (
            "Checklist template evidence requirements set",
            "Exigences de preuve du modèle de checklist définies",
        ),
        AuditOperation::ChecklistTemplateRulesBound => (
            "Checklist template rules bound",
            "Règles du modèle de checklist liées",
        ),
        AuditOperation::ChecklistTemplateDerived => (
            "Checklist template version derived",
            "Version de modèle de checklist dérivée",
        ),
        AuditOperation::ChecklistTemplatePublished => (
            "Checklist template version published",
            "Version de modèle de checklist publiée",
        ),
        AuditOperation::ChecklistTemplateRetired => (
            "Checklist template version retired",
            "Version de modèle de checklist retirée",
        ),
        AuditOperation::ChecklistOpened => {
            ("Project checklist opened", "Checklist de projet ouverte")
        }
        AuditOperation::ChecklistMovedToVersion => (
            "Project checklist moved to another version",
            "Checklist de projet passée à une autre version",
        ),
        AuditOperation::ChecklistAnswered => {
            ("Checklist line answered", "Ligne de checklist répondue")
        }
        AuditOperation::ChecklistEvidenceAdded => {
            ("Checklist proof attached", "Preuve de checklist jointe")
        }
        AuditOperation::ChecklistEvidenceWithdrawn => {
            ("Checklist proof withdrawn", "Preuve de checklist retirée")
        }
        AuditOperation::ChecklistSubmitted => {
            ("Project checklist submitted", "Checklist de projet soumise")
        }
        AuditOperation::ChecklistReturned => {
            ("Project checklist returned", "Checklist de projet renvoyée")
        }
        AuditOperation::ChecklistSignedOff => (
            "Project checklist signed off",
            "Checklist de projet approuvée",
        ),
        AuditOperation::ChecklistSignOffRefused => (
            "Project checklist sign-off refused",
            "Approbation de checklist de projet refusée",
        ),
        AuditOperation::ChecklistReopened => {
            ("Project checklist reopened", "Checklist de projet rouverte")
        }
        AuditOperation::ChecklistExported => (
            "Project checklist document downloaded",
            "Document de checklist de projet téléchargé",
        ),
        AuditOperation::ProjectExported => {
            ("Project export downloaded", "Export de projet téléchargé")
        }
        AuditOperation::ScanEvidenceExported => {
            ("Scan evidence downloaded", "Preuves d'analyse téléchargées")
        }
        AuditOperation::ReportPluginRegistered => {
            ("Report plugin registered", "Plugin de rapport enregistré")
        }
        AuditOperation::ReportPluginUpdated => (
            "Report plugin manifest changed",
            "Manifeste de plugin de rapport modifié",
        ),
        AuditOperation::ReportPluginApproved => (
            "Report plugin manifest approved",
            "Manifeste de plugin de rapport approuvé",
        ),
        AuditOperation::ReportPluginEnabledChanged => (
            "Report plugin enabled or disabled",
            "Plugin de rapport activé ou désactivé",
        ),
        AuditOperation::ReportPluginActivated => (
            "Report plugin switched on for a project",
            "Plugin de rapport activé pour un projet",
        ),
        AuditOperation::ReportPluginDeactivated => (
            "Report plugin switched off for a project",
            "Plugin de rapport désactivé pour un projet",
        ),
        AuditOperation::ReportPluginWithdrawn => (
            "Report plugin manifest withdrawn",
            "Manifeste de plugin de rapport retiré",
        ),
        AuditOperation::ForgeConnectionChanged => (
            "Forge connection created, changed or deleted",
            "Connexion de forge créée, modifiée ou supprimée",
        ),
        AuditOperation::ForgeConnectionRefused => {
            ("Forge connection refused", "Connexion de forge refusée")
        }
        AuditOperation::ForgeDiscoveryRequested => {
            ("Forge discovery requested", "Découverte de forge demandée")
        }
        AuditOperation::ForgeImportApplied => (
            "Repositories imported from a forge",
            "Dépôts importés depuis une forge",
        ),
        AuditOperation::ReportRequested => ("Report requested", "Rapport demandé"),
        AuditOperation::ReportProduced => ("Report produced", "Rapport produit"),
        AuditOperation::ReportFailed => ("Report run failed", "Exécution de rapport en échec"),
        AuditOperation::ReportRefused => (
            "Report plugin or its output refused",
            "Plugin de rapport ou sa sortie refusés",
        ),
        AuditOperation::ReportDownloaded => ("Report downloaded", "Rapport téléchargé"),
        AuditOperation::IntegrationTokenExpiring => (
            "Integration token expires soon",
            "Jeton d’intégration bientôt expiré",
        ),
        AuditOperation::IntegrationTokenStopped => (
            "Integration token stopped working",
            "Jeton d’intégration hors service",
        ),
        AuditOperation::IntegrationTokenRestored => (
            "Integration token working again",
            "Jeton d’intégration de nouveau en service",
        ),
        AuditOperation::ChecklistContactChanged => {
            ("Checklist contact changed", "Contact de checklist modifié")
        }
        AuditOperation::ChecklistReminderSent => (
            "Weekly checklist reminder sent",
            "Rappel hebdomadaire de checklist envoyé",
        ),
        AuditOperation::ChecklistSuggestionsRequested => (
            "Model suggestions requested for a checklist",
            "Suggestions d’un modèle demandées pour une checklist",
        ),
        AuditOperation::ChecklistSuggestionsCompleted => (
            "Model suggestions completed",
            "Suggestions d’un modèle terminées",
        ),
        AuditOperation::ChecklistSuggestionDismissed => (
            "Model suggestion dismissed",
            "Suggestion d’un modèle écartée",
        ),
        AuditOperation::ChecklistSuggestionExchangeExported => (
            "Model exchange downloaded",
            "Échange avec le modèle téléchargé",
        ),
        AuditOperation::ChecklistBundleExported => (
            "Checklist revision bundle downloaded",
            "Paquet d’une révision de checklist téléchargé",
        ),
        AuditOperation::ChecklistExcerptsChanged => (
            "Source excerpts for a model switched on or off",
            "Extraits de code pour un modèle activés ou désactivés",
        ),
        AuditOperation::IntegrationEnabledChanged => (
            "Integration enabled or disabled",
            "Intégration activée ou désactivée",
        ),
        AuditOperation::TriageRuleProposed => ("Triage rule proposed", "Règle de tri proposée"),
        AuditOperation::TriageRuleApproved => ("Triage rule approved", "Règle de tri approuvée"),
        AuditOperation::TriageRuleRefused => ("Triage rule turned down", "Règle de tri refusée"),
        AuditOperation::TriageRuleRetired => ("Triage rule stopped", "Règle de tri arrêtée"),
        AuditOperation::TriageRuleRevoked => (
            "Triage rule withdrawn, its issues back under review",
            "Règle de tri retirée, ses constats de nouveau à revoir",
        ),
        AuditOperation::TriageRuleLapsed => (
            "Triage rule reached its review date",
            "Règle de tri arrivée à sa date de revue",
        ),
        AuditOperation::TriageRuleApplied => (
            "Triage rule applied to new issues",
            "Règle de tri appliquée à de nouveaux constats",
        ),
        AuditOperation::IssueTriageExpired => (
            "Triage decisions reached their review date",
            "Décisions de tri arrivées à leur date de revue",
        ),
        AuditOperation::AuditDossierExported => {
            ("Audit dossier exported", "Dossier d'audit exporté")
        }
        AuditOperation::UploadInfected => ("Infected upload refused", "Fichier infecté refusé"),
        AuditOperation::RequestCut => (
            "Change stopped at its time limit",
            "Modification interrompue à sa limite de temps",
        ),
        AuditOperation::AttackSurfaceCleared => {
            ("Attack surface cleared", "Surface d'attaque effacée")
        }
    }
}

/// The operation in `lang`.
#[must_use]
pub const fn label(operation: AuditOperation, lang: Lang) -> &'static str {
    let (en, fr) = words(operation);
    match lang {
        Lang::En => en,
        Lang::Fr => fr,
    }
}

/// The words for an operation as the server spells it — the code itself when the interface does not know it.
#[must_use]
pub fn of_code(lang: Lang, code: &str) -> &str {
    AuditOperation::from_wire(code).map_or(code, |operation| label(operation, lang))
}

/// What the server records when a role is refused a route, word for word: the 1.0 trail wrote Spring's
/// "Access Denied" after its own prefix, and Vectispire 2 kept the sentence so a trail converted from 1.0
/// and one written since read alike. It stays as recorded — exported, signed in the hash chain, asserted
/// by the server's tests — and only its display in French is translated.
const ACCESS_DENIED: &str = "Access denied: Access Denied";

/// The server's sentences that carry no data, whole, and their French.
const SENTENCES: &[(&str, &str)] = &[
    (
        ACCESS_DENIED,
        "Accès refusé : le rôle du compte ne permet pas cette requête",
    ),
    ("Login succeeded", "Connexion réussie"),
    ("Login failed", "Échec de connexion"),
    (
        "Login succeeded with password and second factor, past the account's spent budget",
        "Connexion réussie avec le mot de passe et le second facteur, au-delà du budget épuisé du compte",
    ),
    (
        "Password accepted, second factor required",
        "Mot de passe accepté, second facteur requis",
    ),
    (
        "Invalid MFA verification code attempt",
        "Code de vérification MFA invalide",
    ),
    (
        "MFA enrolment refused: the current password was wrong",
        "Activation du MFA refusée : le mot de passe actuel était faux",
    ),
    (
        "MFA replacement refused: the current code or backup code was wrong",
        "Remplacement du MFA refusé : le code actuel ou le code de secours était faux",
    ),
    (
        "MFA replacement refused: the current password was wrong",
        "Remplacement du MFA refusé : le mot de passe actuel était faux",
    ),
    (
        "Password change refused: the current password was wrong",
        "Changement de mot de passe refusé : le mot de passe actuel était faux",
    ),
    (
        "Password sign-in is disabled on this deployment",
        "La connexion par mot de passe est désactivée sur ce déploiement",
    ),
    (
        "Gate policy removed; the target inherits again.",
        "Politique de barrière supprimée ; la cible hérite de nouveau.",
    ),
    (
        "Weekly posture report sent.",
        "Rapport hebdomadaire de posture envoyé.",
    ),
    (
        "Certified Audit Evidence Bundle exported",
        "Dossier de preuves d'audit certifié exporté",
    ),
    ("OWASP report after scan", "Rapport OWASP après une analyse"),
];

/// The server's sentences built around data: what comes before the data and what comes after it, each
/// with its French. The first that fits is taken, so a longer ending is listed before a shorter one on the
/// same beginning.
const FRAMES: &[(&str, &str, &str, &str)] = &[
    (
        "Signed in with MFA / TOTP: ",
        "",
        "Connexion avec MFA / TOTP : ",
        "",
    ),
    (
        "MFA / TOTP enabled for user: ",
        "; the session it was enrolled from is ended, to sign in again with it",
        "MFA / TOTP activé pour le compte : ",
        " ; la session d'où il a été activé est fermée, pour se reconnecter avec lui",
    ),
    (
        "MFA / TOTP enabled for user: ",
        "",
        "MFA / TOTP activé pour le compte : ",
        "",
    ),
    (
        "MFA / TOTP disabled for user: ",
        "",
        "MFA / TOTP désactivé pour le compte : ",
        "",
    ),
    (
        "Emergency backup recovery code used by: ",
        "",
        "Code de secours d'urgence utilisé par : ",
        "",
    ),
    (
        "MFA challenge destroyed after ",
        " invalid verification codes",
        "Défi MFA détruit après ",
        " codes de vérification invalides",
    ),
    (
        "MFA enrolment refused by the throttle (",
        "s to wait)",
        "Activation du MFA refusée par la limitation (",
        " s à attendre)",
    ),
    (
        "MFA replacement refused by the throttle (",
        "s to wait)",
        "Remplacement du MFA refusé par la limitation (",
        " s à attendre)",
    ),
    (
        "Password change refused by the throttle (",
        "s to wait)",
        "Changement de mot de passe refusé par la limitation (",
        " s à attendre)",
    ),
    (
        "",
        " ended this session (signed out)",
        "",
        " a fermé cette session (déconnexion)",
    ),
    (
        "",
        " ended another of its sessions",
        "",
        " a fermé une autre de ses sessions",
    ),
    ("Password changed by ", "", "Mot de passe modifié par ", ""),
    ("Account created: ", "", "Compte créé : ", ""),
    (
        "SCIM provisioned account: ",
        "",
        "Compte provisionné par SCIM : ",
        "",
    ),
    ("API key issued: ", "", "Clé d'API émise : ", ""),
    ("API key revoked: ", "", "Clé d'API révoquée : ", ""),
    ("Agent declared: ", "", "Agent déclaré : ", ""),
    ("Agent deleted: ", "", "Agent supprimé : ", ""),
    ("Repository added: ", "", "Dépôt ajouté : ", ""),
    ("Repository updated: ", "", "Dépôt modifié : ", ""),
    ("Image added: ", "", "Image ajoutée : ", ""),
    ("Image updated: ", "", "Image modifiée : ", ""),
    ("Scan requested: ", "", "Analyse demandée : ", ""),
    ("Project created: ", "", "Projet créé : ", ""),
    ("Solution created: ", "", "Solution créée : ", ""),
    ("Solution deleted: ", "", "Solution supprimée : ", ""),
    ("Team created: ", "", "Équipe créée : ", ""),
    ("Members of ", "", "Membres de ", ""),
    ("Targets of ", "", "Cibles de ", ""),
    (
        "Settings change refused: ",
        "",
        "Modification des paramètres refusée : ",
        "",
    ),
    (
        "Regulatory Compliance PDF report exported for ",
        "",
        "Rapport PDF de conformité réglementaire exporté pour ",
        "",
    ),
    (
        "OWASP report requested (",
        ")",
        "Rapport OWASP demandé (",
        ")",
    ),
    (
        "Security badge published for repository ",
        ": its grade is now readable by anyone holding the badge URL.",
        "Badge de sécurité publié pour le dépôt ",
        " : sa note est désormais lisible par quiconque détient l'URL du badge.",
    ),
    (
        "Security badge revoked for repository ",
        ".",
        "Badge de sécurité révoqué pour le dépôt ",
        ".",
    ),
    (
        "",
        " resolved ticket(s) automatically closed on tracker.",
        "",
        " ticket(s) résolu(s) fermé(s) automatiquement dans l'outil de suivi.",
    ),
    ("", " ticket(s) opened.", "", " ticket(s) ouvert(s)."),
];

/// The fixed clauses the server appends after the data of a framed sentence (an account request's
/// provenance, the keys a password change revoked, an address that moved): replaced where they stand, the
/// data around them untouched.
const CLAUSES: &[(&str, &str)] = &[
    (", requested by ", ", demandé par "),
    (" and approved by ", " et approuvé par "),
    ("(account request #", "(demande de compte n° "),
    ("; 1 API key revoked", "; 1 clé d'API révoquée"),
    (" API keys revoked", " clés d'API révoquées"),
    (" (was ", " (auparavant "),
];

/// An entry's description as the reader's language reads it.
///
/// What is recorded stays as recorded — exported, signed in the hash chain — and only its display is
/// translated: a sentence the server writes whole is replaced whole; one built around data keeps the data
/// exactly as recorded (a name, a path, a count is never translated, nor reordered) and only the server's
/// own words around it change. A sentence this build does not know — a newer server's, or one whose words
/// changed — is shown as recorded: an English sentence is better than a wrong French one.
/// `tests/audit_operations.rs` builds the sentences with the domain's own functions, so a sentence the
/// server rewords fails there rather than silently falling back to English.
#[must_use]
pub fn description(lang: Lang, recorded: &str) -> Cow<'_, str> {
    if lang == Lang::En {
        return Cow::Borrowed(recorded);
    }
    if let Some((_, french)) = SENTENCES.iter().find(|(english, _)| *english == recorded) {
        return Cow::Borrowed(french);
    }
    FRAMES
        .iter()
        .find_map(|(head, tail, french_head, french_tail)| {
            let data = recorded.strip_prefix(head)?.strip_suffix(tail)?;
            (!data.is_empty()).then(|| {
                let data = CLAUSES
                    .iter()
                    .fold(data.to_owned(), |text, (english, french)| {
                        text.replace(english, french)
                    });
                Cow::Owned(format!("{french_head}{data}{french_tail}"))
            })
        })
        .unwrap_or(Cow::Borrowed(recorded))
}
