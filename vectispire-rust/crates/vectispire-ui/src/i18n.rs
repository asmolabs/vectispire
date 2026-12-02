//! Every string of the interface, in English and in French — taken from the Angular interface's
//! `public/i18n/{en,fr}.json`, so the words a user knows do not change with the framework.
//!
//! **A key is an enum variant, and both languages are arms of one `match`**: a string added in
//! English and forgotten in French does not compile. Angular checked this with a spec over two
//! JSON files; here it is the type checker's.

/// The interface's language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    En,
    Fr,
}

/// A string of the interface. Its doc is the Angular key it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Text {
    /// `auth.login_subtitle`
    AuthLoginSubtitle,
    /// `auth.username_label`
    AuthUsernameLabel,
    /// `auth.password_label`
    AuthPasswordLabel,
    /// `auth.signin_btn`
    AuthSigninBtn,
    /// `auth.change_pw_title`
    AuthChangePwTitle,
    /// `auth.temporary_pw_msg`
    AuthTemporaryPwMsg,
    /// `auth.other_sessions_msg`
    AuthOtherSessionsMsg,
    /// `auth.current_pw_label`
    AuthCurrentPwLabel,
    /// `auth.next_pw_label`
    AuthNextPwLabel,
    /// `auth.confirm_pw_label`
    AuthConfirmPwLabel,
    /// `auth.min_length_msg`
    AuthMinLengthMsg,
    /// `auth.change_pw_btn`
    AuthChangePwBtn,
    /// `auth.notfound_title`
    AuthNotfoundTitle,
    /// `auth.notfound_desc`
    AuthNotfoundDesc,
    /// `auth.notfound_back_btn`
    AuthNotfoundBackBtn,
    /// `auth.error_confirmation_differs`
    AuthErrorConfirmationDiffers,
    /// `auth.error_server_unreachable`
    AuthErrorServerUnreachable,
    /// `auth.error_invalid_credentials`
    AuthErrorInvalidCredentials,
    /// `auth.error_server_busy`
    AuthErrorServerBusy,
    /// `auth.error_change_failed`
    AuthErrorChangeFailed,
    /// `menu.dashboard`
    MenuDashboard,
    /// `menu.repositories`
    MenuRepositories,
    /// `menu.audit_log`
    MenuAuditLog,
    /// `topbar.sign_out`
    TopbarSignOut,
    /// `topbar.language`
    TopbarLanguage,
    /// `audit_log.title`
    AuditLogTitle,
    /// `audit_log.operation`
    AuditLogOperation,
    /// `audit_log.user`
    AuditLogUser,
    /// `audit_log.col_timestamp`
    AuditLogColTimestamp,
    /// `audit_log.col_ip`
    AuditLogColIp,
    /// `audit_log.empty`
    AuditLogEmpty,
    /// `audit_log.chain_broken`
    AuditLogChainBroken,
    /// `audit_log.verifying`
    AuditLogVerifying,
    /// `audit_log.error_load`
    AuditLogErrorLoad,
    /// `audit_log.chain_intact_one`
    AuditLogChainIntactOne,
    /// `audit_log.chain_intact_other`
    AuditLogChainIntactOther,
    /// `common.description`
    CommonDescription,
    /// `common.loading`
    CommonLoading,
    /// `common.name`
    CommonName,
    /// `common.status`
    CommonStatus,
    /// `common.previous`
    CommonPrevious,
    /// `common.next`
    CommonNext,
    /// `common.page_range`
    CommonPageRange,
    /// `repositories.title`
    RepositoriesTitle,
    /// `repositories.no_repo`
    RepositoriesNoRepo,
    /// `repositories.error_load`
    RepositoriesErrorLoad,
    /// `repositories.branch`
    RepositoriesBranch,
    /// `repositories.url_label`
    RepositoriesUrlLabel,
    /// `menu.gate_policies`
    MenuGatePolicies,
    /// `gate_policies.title`
    GatePoliciesTitle,
    /// `gate_policies.subtitle`
    GatePoliciesSubtitle,
    /// `gate_policies.global_policy`
    GatePoliciesGlobalPolicy,
    /// `gate_policies.repo_override`
    GatePoliciesRepoOverride,
    /// `gate_policies.no_overrides`
    GatePoliciesNoOverrides,
    /// `gate_policies.builtin_title`
    GatePoliciesBuiltinTitle,
    /// `gate_policies.col_target`
    GatePoliciesColTarget,
    /// `gate_policies.col_threshold`
    GatePoliciesColThreshold,
    /// `gate_policies.col_exploited`
    GatePoliciesColExploited,
    /// `gate_policies.col_fixable`
    GatePoliciesColFixable,
    /// `gate_policies.col_triaged`
    GatePoliciesColTriaged,
    /// `gate_policies.col_model`
    GatePoliciesColModel,
    /// `gate_policies.col_plugins`
    GatePoliciesColPlugins,
    /// `gate_policies.col_unexamined`
    GatePoliciesColUnexamined,
    /// `gate_policies.counted`
    GatePoliciesCounted,
    /// `gate_policies.not_counted`
    GatePoliciesNotCounted,
    /// `gate_policies.fails_short`
    GatePoliciesFailsShort,
    /// `gate_policies.ignored`
    GatePoliciesIgnored,
    /// `gate_policies.version_label`
    GatePoliciesVersionLabel,
    /// `gate_policies.set_by`
    GatePoliciesSetBy,
    /// `gate_policies.error_load`
    GatePoliciesErrorLoad,
    /// `gate_policies.severity_rules.none`
    GatePoliciesSeverityRulesNone,
    /// `gate_policies.severity_rules.critical`
    GatePoliciesSeverityRulesCritical,
    /// `gate_policies.severity_rules.high`
    GatePoliciesSeverityRulesHigh,
    /// `gate_policies.severity_rules.medium`
    GatePoliciesSeverityRulesMedium,
    /// `gate_policies.severity_rules.low`
    GatePoliciesSeverityRulesLow,
}

impl Text {
    #[must_use]
    pub const fn get(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Self::AuthLoginSubtitle, Lang::En) => "Application security analysis",
            (Self::AuthLoginSubtitle, Lang::Fr) => "Analyse de sécurité applicative",
            (Self::AuthUsernameLabel, Lang::En) => "Username",
            (Self::AuthUsernameLabel, Lang::Fr) => "Nom d'utilisateur",
            (Self::AuthPasswordLabel, Lang::En) => "Password",
            (Self::AuthPasswordLabel, Lang::Fr) => "Mot de passe",
            (Self::AuthSigninBtn, Lang::En) => "Sign in",
            (Self::AuthSigninBtn, Lang::Fr) => "Se connecter",
            (Self::AuthChangePwTitle, Lang::En) => "Change your password",
            (Self::AuthChangePwTitle, Lang::Fr) => "Changement de mot de passe",
            (Self::AuthTemporaryPwMsg, Lang::En) => {
                "This account was created with a temporary password."
            }
            (Self::AuthTemporaryPwMsg, Lang::Fr) => {
                "Ce compte a été créé avec un mot de passe temporaire."
            }
            (Self::AuthOtherSessionsMsg, Lang::En) => "Your other sessions will be closed.",
            (Self::AuthOtherSessionsMsg, Lang::Fr) => {
                "Toutes vos autres sessions actives seront fermées."
            }
            (Self::AuthCurrentPwLabel, Lang::En) => "Current password",
            (Self::AuthCurrentPwLabel, Lang::Fr) => "Mot de passe actuel",
            (Self::AuthNextPwLabel, Lang::En) => "New password",
            (Self::AuthNextPwLabel, Lang::Fr) => "Nouveau mot de passe",
            (Self::AuthConfirmPwLabel, Lang::En) => "Confirmation",
            (Self::AuthConfirmPwLabel, Lang::Fr) => "Confirmation",
            (Self::AuthMinLengthMsg, Lang::En) => "At least 12 characters.",
            (Self::AuthMinLengthMsg, Lang::Fr) => "Au moins 12 caractères.",
            (Self::AuthChangePwBtn, Lang::En) => "Change the password",
            (Self::AuthChangePwBtn, Lang::Fr) => "Modifier le mot de passe",
            (Self::AuthNotfoundTitle, Lang::En) => "Page not found",
            (Self::AuthNotfoundTitle, Lang::Fr) => "Page non trouvée",
            (Self::AuthNotfoundDesc, Lang::En) => "This address matches no Vectispire screen.",
            (Self::AuthNotfoundDesc, Lang::Fr) => {
                "Cette adresse ne correspond à aucun écran Vectispire."
            }
            (Self::AuthNotfoundBackBtn, Lang::En) => "Back to the dashboard",
            (Self::AuthNotfoundBackBtn, Lang::Fr) => "Retour au tableau de bord",
            (Self::AuthErrorConfirmationDiffers, Lang::En) => {
                "The new password and its confirmation differ."
            }
            (Self::AuthErrorConfirmationDiffers, Lang::Fr) => {
                "Le nouveau mot de passe et sa confirmation diffèrent."
            }
            (Self::AuthErrorServerUnreachable, Lang::En) => {
                "Server unreachable. Check that Vectispire is running."
            }
            (Self::AuthErrorServerUnreachable, Lang::Fr) => {
                "Serveur injoignable. Vérifier que Vectispire est démarré."
            }
            (Self::AuthErrorInvalidCredentials, Lang::En) => "Invalid credentials.",
            (Self::AuthErrorInvalidCredentials, Lang::Fr) => "Identifiants invalides.",
            (Self::AuthErrorServerBusy, Lang::En) => {
                "The server is busy with other sign-ins. Try again in a moment."
            }
            (Self::AuthErrorServerBusy, Lang::Fr) => {
                "Le serveur est occupé par d'autres connexions. Réessayer dans un instant."
            }
            (Self::AuthErrorChangeFailed, Lang::En) => "The change failed.",
            (Self::AuthErrorChangeFailed, Lang::Fr) => "La modification a échoué.",
            (Self::MenuDashboard, Lang::En) => "Dashboard",
            (Self::MenuDashboard, Lang::Fr) => "Tableau de bord",
            (Self::MenuRepositories, Lang::En) => "Repositories",
            (Self::MenuRepositories, Lang::Fr) => "Dépôts Git",
            (Self::MenuAuditLog, Lang::En) => "Audit log",
            (Self::MenuAuditLog, Lang::Fr) => "Journal d'audit",
            (Self::TopbarSignOut, Lang::En) => "Sign out",
            (Self::TopbarSignOut, Lang::Fr) => "Déconnexion",
            (Self::TopbarLanguage, Lang::En) => "Language",
            (Self::TopbarLanguage, Lang::Fr) => "Langue",
            (Self::AuditLogTitle, Lang::En) => "Tamper-evident audit log",
            (Self::AuditLogTitle, Lang::Fr) => "Journal d'audit à altération détectable",
            (Self::AuditLogOperation, Lang::En) => "Operation",
            (Self::AuditLogOperation, Lang::Fr) => "Opération",
            (Self::AuditLogUser, Lang::En) => "User",
            (Self::AuditLogUser, Lang::Fr) => "Utilisateur",
            (Self::AuditLogColTimestamp, Lang::En) => "Timestamp",
            (Self::AuditLogColTimestamp, Lang::Fr) => "Horodatage",
            (Self::AuditLogColIp, Lang::En) => "IP address",
            (Self::AuditLogColIp, Lang::Fr) => "Adresse IP",
            (Self::AuditLogEmpty, Lang::En) => "No entry.",
            (Self::AuditLogEmpty, Lang::Fr) => "Aucune entrée.",
            (Self::AuditLogChainBroken, Lang::En) => "Chain broken.",
            (Self::AuditLogChainBroken, Lang::Fr) => "Chaîne rompue.",
            (Self::AuditLogVerifying, Lang::En) => "Verifying the chain…",
            (Self::AuditLogVerifying, Lang::Fr) => "Vérification de la chaîne…",
            (Self::AuditLogErrorLoad, Lang::En) => "Could not load the log.",
            (Self::AuditLogErrorLoad, Lang::Fr) => "Impossible de charger le journal.",
            (Self::AuditLogChainIntactOne, Lang::En) => "Chain intact — {{count}} entry verified.",
            (Self::AuditLogChainIntactOne, Lang::Fr) => {
                "Chaîne intègre — {{count}} entrée vérifiée."
            }
            (Self::AuditLogChainIntactOther, Lang::En) => {
                "Chain intact — {{count}} entries verified."
            }
            (Self::AuditLogChainIntactOther, Lang::Fr) => {
                "Chaîne intègre — {{count}} entrées vérifiées."
            }
            (Self::CommonDescription, Lang::En) => "Description",
            (Self::CommonDescription, Lang::Fr) => "Description",
            (Self::CommonLoading, Lang::En) => "Loading...",
            (Self::CommonLoading, Lang::Fr) => "Chargement...",
            (Self::CommonName, Lang::En) => "Name",
            (Self::CommonName, Lang::Fr) => "Nom",
            (Self::CommonStatus, Lang::En) => "Status",
            (Self::CommonStatus, Lang::Fr) => "Statut",
            (Self::CommonPrevious, Lang::En) => "Previous",
            (Self::CommonPrevious, Lang::Fr) => "Précédent",
            (Self::CommonNext, Lang::En) => "Next",
            (Self::CommonNext, Lang::Fr) => "Suivant",
            (Self::CommonPageRange, Lang::En) => "{{from}}–{{to}} of {{total}}",
            (Self::CommonPageRange, Lang::Fr) => "{{from}}–{{to}} sur {{total}}",
            (Self::RepositoriesTitle, Lang::En) => "Git Repositories",
            (Self::RepositoriesTitle, Lang::Fr) => "Dépôts Git",
            (Self::RepositoriesNoRepo, Lang::En) => "No monitored repository.",
            (Self::RepositoriesNoRepo, Lang::Fr) => "Aucun dépôt surveillé.",
            (Self::RepositoriesErrorLoad, Lang::En) => "Could not load the repository list.",
            (Self::RepositoriesErrorLoad, Lang::Fr) => "Impossible de charger la liste des dépôts.",
            (Self::RepositoriesBranch, Lang::En) => "Branch",
            (Self::RepositoriesBranch, Lang::Fr) => "Branche",
            (Self::RepositoriesUrlLabel, Lang::En) => "Repository URL",
            (Self::RepositoriesUrlLabel, Lang::Fr) => "URL du dépôt",
            (Self::MenuGatePolicies, Lang::En) => "Gate policies",
            (Self::MenuGatePolicies, Lang::Fr) => "Politiques de gate",
            (Self::GatePoliciesTitle, Lang::En) => "Quality Gate Policies",
            (Self::GatePoliciesTitle, Lang::Fr) => "Politiques de Gate de sécurité",
            (Self::GatePoliciesSubtitle, Lang::En) => {
                "Define rules that determine whether a build or scan passes or fails."
            }
            (Self::GatePoliciesSubtitle, Lang::Fr) => {
                "Définir les critères bloquants pour l'acceptation ou le rejet d'un build/scan."
            }
            (Self::GatePoliciesGlobalPolicy, Lang::En) => "Global policy",
            (Self::GatePoliciesGlobalPolicy, Lang::Fr) => "Politique globale",
            (Self::GatePoliciesRepoOverride, Lang::En) => "Overrides",
            (Self::GatePoliciesRepoOverride, Lang::Fr) => "Dérogations",
            (Self::GatePoliciesNoOverrides, Lang::En) => {
                "No target has rules of its own; every one follows the policy above."
            }
            (Self::GatePoliciesNoOverrides, Lang::Fr) => {
                "Aucune cible n'a de règles propres ; toutes suivent la politique ci-dessus."
            }
            (Self::GatePoliciesBuiltinTitle, Lang::En) => "Built-in default",
            (Self::GatePoliciesBuiltinTitle, Lang::Fr) => "Défaut intégré",
            (Self::GatePoliciesColTarget, Lang::En) => "Target",
            (Self::GatePoliciesColTarget, Lang::Fr) => "Cible",
            (Self::GatePoliciesColThreshold, Lang::En) => "Threshold",
            (Self::GatePoliciesColThreshold, Lang::Fr) => "Seuil",
            (Self::GatePoliciesColExploited, Lang::En) => "Exploited",
            (Self::GatePoliciesColExploited, Lang::Fr) => "Exploité",
            (Self::GatePoliciesColFixable, Lang::En) => "Fixable only",
            (Self::GatePoliciesColFixable, Lang::Fr) => "Corrigeables seulement",
            (Self::GatePoliciesColTriaged, Lang::En) => "Triaged",
            (Self::GatePoliciesColTriaged, Lang::Fr) => "Triés",
            (Self::GatePoliciesColModel, Lang::En) => "Model review",
            (Self::GatePoliciesColModel, Lang::Fr) => "Revue du modèle",
            (Self::GatePoliciesColPlugins, Lang::En) => "Plugins",
            (Self::GatePoliciesColPlugins, Lang::Fr) => "Plugins",
            (Self::GatePoliciesColUnexamined, Lang::En) => "Unexamined",
            (Self::GatePoliciesColUnexamined, Lang::Fr) => "Non examinées",
            (Self::GatePoliciesCounted, Lang::En) => "counted",
            (Self::GatePoliciesCounted, Lang::Fr) => "compté",
            (Self::GatePoliciesNotCounted, Lang::En) => "not counted",
            (Self::GatePoliciesNotCounted, Lang::Fr) => "non compté",
            (Self::GatePoliciesFailsShort, Lang::En) => "fails",
            (Self::GatePoliciesFailsShort, Lang::Fr) => "échec",
            (Self::GatePoliciesIgnored, Lang::En) => "ignored",
            (Self::GatePoliciesIgnored, Lang::Fr) => "ignoré",
            (Self::GatePoliciesVersionLabel, Lang::En) => "version {{n}}",
            (Self::GatePoliciesVersionLabel, Lang::Fr) => "version {{n}}",
            (Self::GatePoliciesSetBy, Lang::En) => "Set by {{who}} on {{when}}",
            (Self::GatePoliciesSetBy, Lang::Fr) => "Posée par {{who}} le {{when}}",
            (Self::GatePoliciesErrorLoad, Lang::En) => "Could not load the gate policies.",
            (Self::GatePoliciesErrorLoad, Lang::Fr) => {
                "Impossible de charger les politiques de barrière."
            }
            (Self::GatePoliciesSeverityRulesNone, Lang::En) => {
                "No severity rule — actively exploited only"
            }
            (Self::GatePoliciesSeverityRulesNone, Lang::Fr) => {
                "Aucune règle de gravité — activement exploités seulement"
            }
            (Self::GatePoliciesSeverityRulesCritical, Lang::En) => "Critical and above",
            (Self::GatePoliciesSeverityRulesCritical, Lang::Fr) => "Critique et au-dessus",
            (Self::GatePoliciesSeverityRulesHigh, Lang::En) => "High and above",
            (Self::GatePoliciesSeverityRulesHigh, Lang::Fr) => "Élevée et au-dessus",
            (Self::GatePoliciesSeverityRulesMedium, Lang::En) => "Medium and above",
            (Self::GatePoliciesSeverityRulesMedium, Lang::Fr) => "Moyenne et au-dessus",
            (Self::GatePoliciesSeverityRulesLow, Lang::En) => "Low and above",
            (Self::GatePoliciesSeverityRulesLow, Lang::Fr) => "Faible et au-dessus",
        }
    }
}

/// `{{name}}` replaced by its value, as the Angular pipe did.
#[must_use]
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    values
        .iter()
        .fold(template.to_owned(), |text, (name, value)| {
            text.replace(&format!("{{{{{name}}}}}"), value)
        })
}

/// A problem in the reader's language: the French sentence of its `code`, or the server's
/// English `detail` — which the English catalogue is (`{{detail}}`) for every code.
#[must_use]
pub fn problem(lang: Lang, code: Option<&str>, detail: &str, extra: &[(&str, &str)]) -> String {
    let template = match (lang, code) {
        (Lang::Fr, Some(code)) => french_problem(code),
        _ => None,
    };
    let mut values = vec![("detail", detail)];
    values.extend_from_slice(extra);
    template.map_or_else(|| detail.to_owned(), |t| fill(t, &values))
}

fn french_problem(code: &str) -> Option<&'static str> {
    Some(match code {
        "integration-disabled" => {
            "L'intégration {{integration}} est désactivée sur cette installation. Un gouverneur de la plateforme la réactive dans Administration → Intégrations ; la même requête réussit alors."
        }
        "integration-in-use" => {
            "L'intégration {{integration}} est encore utilisée et n'a pas été désactivée : modifiez d'abord ce qui l'utilise — le serveur précise : {{detail}}"
        }
        "invalid-request" => "Requête refusée — le serveur précise : {{detail}}",
        "authentication-required" => {
            "Identification requise : aucun identifiant, ou un identifiant qui n'est pas valide. Reconnectez-vous, ou vérifiez la clé."
        }
        "forbidden" => "Votre compte n'a pas le droit de faire ceci.",
        "credential-not-accepted" => {
            "Cette route n'accepte pas une clé d'API ni un identifiant d'agent."
        }
        "password-change-required" => "Changez d'abord votre mot de passe.",
        "import-refused" => "Import refusé — le serveur précise : {{detail}}",
        "not-found" => "Introuvable — ou hors de ce que vous pouvez voir.",
        "no-such-route" => "Rien n'est servi à cette adresse.",
        "method-not-allowed" => "Cette route n'accepte pas cette méthode.",
        "not-acceptable" => "Cette route ne peut pas répondre dans le format demandé.",
        "unsupported-media-type" => "Cette route ne lit pas un corps dans ce format.",
        "conflict" => "L'état actuel refuse cette action — le serveur précise : {{detail}}",
        "already-queued" => "Une analyse de cette cible est déjà en file d'attente.",
        "not-attestable" => "Cette analyse n'a rien à attester — le serveur précise : {{detail}}",
        "solution-not-empty" => "Cette solution contient encore des projets.",
        "plugin-conflict" => {
            "L'état du plugin refuse cette action — le serveur précise : {{detail}}"
        }
        "precondition-failed" => {
            "Une condition préalable n'est pas remplie — le serveur précise : {{detail}}"
        }
        "encryption-key-missing" => {
            "La clé de chiffrement n'est pas configurée sur ce déploiement : un opérateur doit la définir."
        }
        "credential-withheld" => {
            "Un identifiant ne peut pas être transmis à l'agent — le serveur précise : {{detail}}"
        }
        "content-too-large" => {
            "Contenu trop volumineux pour cette route — le serveur précise : {{detail}}"
        }
        "unsafe-url" => {
            "Destination refusée par la politique des appels sortants — le serveur précise : {{detail}}"
        }
        "unprocessable" => "Requête impossible à traiter — le serveur précise : {{detail}}",
        "rate-limited" => "Trop de tentatives. Réessayez dans {{retryAfterSeconds}} secondes.",
        "account-throttled" => {
            "Ce compte reçoit trop de connexions échouées depuis d'autres endroits. Connectez-vous depuis un appareil habituel, avec votre code d'authentification, ou réessayez dans {{retryAfterSeconds}} secondes."
        }
        "unexpected-failure" => {
            "Échec inattendu. Référence à transmettre à votre administrateur : {{correlationId}}"
        }
        "unavailable" => "Service momentanément indisponible : réessayez dans quelques minutes.",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problems_read_in_french_by_code_and_in_english_by_detail() {
        assert_eq!(
            problem(
                Lang::En,
                Some("password-change-required"),
                "A password change is required.",
                &[]
            ),
            "A password change is required."
        );
        assert_eq!(
            problem(Lang::Fr, Some("password-change-required"), "x", &[]),
            "Changez d'abord votre mot de passe."
        );
        assert_eq!(
            problem(Lang::Fr, Some("a-code-of-tomorrow"), "detail", &[]),
            "detail"
        );
        assert_eq!(
            fill("{{a}} and {{b}}", &[("a", "1"), ("b", "2")]),
            "1 and 2"
        );
    }
}
