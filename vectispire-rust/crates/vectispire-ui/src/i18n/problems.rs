//! Known RFC 9457 problem codes and their French translations.

use super::Lang;
use super::template::substitute;

/// Declares the problem codes this interface knows, each with its French sentence when it has one.
macro_rules! problems {
    ($( $(#[$meta:meta])* $variant:ident => $wire:literal $(, $fr:literal)?; )+) => {
        /// A problem's `code` the interface knows. The server sends it as a string (decision 0043 §6), modules
        /// adding their own (`issue-changed-meanwhile`…) beside the domain's `ProblemCode`: it is read **once**,
        /// here, into this enum — a screen compares variants, never spellings.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum KnownProblem {
            $( $(#[$meta])* $variant ),+
        }

        impl KnownProblem {
            /// Every code, in declaration order.
            pub const ALL: &'static [Self] = &[$( Self::$variant ),+];

            /// The code spelled exactly so, or `None` for one this interface does not know.
            #[must_use]
            pub fn from_wire(code: &str) -> Option<Self> {
                match code {
                    $( $wire => Some(Self::$variant), )+
                    _ => None,
                }
            }

            #[must_use]
            pub const fn wire_name(self) -> &'static str {
                match self { $( Self::$variant => $wire ),+ }
            }

            /// The French sentence; English is the server's `detail`, which says the same.
            #[must_use]
            pub const fn french(self) -> Option<&'static str> {
                match self { $( Self::$variant => problems!(@french $($fr)?) ),+ }
            }
        }
    };
    (@french $fr:literal) => { Some($fr) };
    (@french) => { None };
}

problems! {
    IntegrationDisabled => "integration-disabled", "L'intégration {{integration}} est désactivée sur cette installation. Un gouverneur de la plateforme la réactive dans Administration → Intégrations ; la même requête réussit alors.";
    ForgeDiscoveryInProgress => "forge-discovery-in-progress", "Une découverte de cette connexion est déjà en attente ou en cours : c'est celle-là qu'il faut suivre.";
    ForgeDiscoveryNotSelectable => "forge-discovery-not-selectable", "Les dépôts se choisissent dans une découverte terminée, ou partielle — pas dans celle-ci.";
    ForgeDiscoverySuperseded => "forge-discovery-superseded", "Une découverte plus récente de cette connexion s'est terminée depuis : choisissez dans celle-là.";
    IntegrationInUse => "integration-in-use", "L'intégration {{integration}} est encore utilisée et n'a pas été désactivée : modifiez d'abord ce qui l'utilise — le serveur précise : {{detail}}";
    InvalidRequest => "invalid-request", "Requête refusée — le serveur précise : {{detail}}";
    AuthenticationRequired => "authentication-required", "Identification requise : aucun identifiant, ou un identifiant qui n'est pas valide. Reconnectez-vous, ou vérifiez la clé.";
    Forbidden => "forbidden", "Votre compte n'a pas le droit de faire ceci.";
    CredentialNotAccepted => "credential-not-accepted", "Cette route n'accepte pas une clé d'API ni un identifiant d'agent.";
    PasswordChangeRequired => "password-change-required", "Changez d'abord votre mot de passe.";
    ReauthenticationRequired => "reauthentication-required", "Cette session a commencé il y a plus de cinq minutes : reconnectez-vous, puis terminez l'autre session.";
    SecondFactorRequired => "second-factor-required", "Un administrateur se connecte avec un second facteur : activez-le, puis reconnectez-vous avec son code. Un administrateur ne retire pas le sien.";
    PasswordRequired => "password-required", "Un mot de passe est requis.";
    PasswordTooShort => "password-too-short", "Le mot de passe doit compter au moins 12 caractères.";
    PasswordUnchanged => "password-unchanged", "Le nouveau mot de passe est identique à l'ancien.";
    PasswordTooCommon => "password-too-common", "Ce mot de passe fait partie des mots de passe les plus courants, les premiers qu'un attaquant essaie : choisissez-en un autre.";
    PasswordBuiltOnUsername => "password-built-on-username", "Ce mot de passe est le nom d'utilisateur du compte avec seulement des chiffres ou des symboles ajoutés : choisissez-en un autre.";
    PasswordBuiltOnBrand => "password-built-on-brand", "Ce mot de passe est le nom de cette installation avec seulement des chiffres ou des symboles ajoutés : choisissez-en un autre.";
    PasswordBreached => "password-breached", "Ce mot de passe figure dans une fuite de données connue, et les attaquants l'essaient déjà : choisissez-en un autre.";
    PasswordBuiltOnProduct => "password-built-on-product", "Ce mot de passe est le nom du produit, Vectispire, avec seulement des chiffres ou des symboles ajoutés : choisissez-en un autre.";
    ImportRefused => "import-refused", "Import refusé — le serveur précise : {{detail}}";
    NotFound => "not-found", "Introuvable — ou hors de ce que vous pouvez voir.";
    NoSuchRoute => "no-such-route", "Rien n'est servi à cette adresse.";
    MethodNotAllowed => "method-not-allowed", "Cette route n'accepte pas cette méthode.";
    NotAcceptable => "not-acceptable", "Cette route ne peut pas répondre dans le format demandé.";
    UnsupportedMediaType => "unsupported-media-type", "Cette route ne lit pas un corps dans ce format.";
    Conflict => "conflict", "L'état actuel refuse cette action — le serveur précise : {{detail}}";
    TargetAlreadyRegistered => "target-already-registered", "Ce dépôt est déjà une cible, sur la même branche et le même sous-chemin — le serveur précise : {{detail}}";
    AlreadyQueued => "already-queued", "Une analyse de cette cible est déjà en file d'attente.";
    NotAttestable => "not-attestable", "Cette analyse n'a rien à attester — le serveur précise : {{detail}}";
    SolutionNotEmpty => "solution-not-empty", "Cette solution contient encore des projets.";
    PluginConflict => "plugin-conflict", "L'état du plugin refuse cette action — le serveur précise : {{detail}}";
    PreconditionFailed => "precondition-failed", "Une condition préalable n'est pas remplie — le serveur précise : {{detail}}";
    EncryptionKeyMissing => "encryption-key-missing", "La clé de chiffrement n'est pas configurée sur ce déploiement : un opérateur doit la définir.";
    CredentialWithheld => "credential-withheld", "Un identifiant ne peut pas être transmis à l'agent — le serveur précise : {{detail}}";
    ContentTooLarge => "content-too-large", "Contenu trop volumineux pour cette route — le serveur précise : {{detail}}";
    UnsafeUrl => "unsafe-url", "Destination refusée par la politique des appels sortants — le serveur précise : {{detail}}";
    Unprocessable => "unprocessable", "Requête impossible à traiter — le serveur précise : {{detail}}";
    RateLimited => "rate-limited", "Trop de tentatives. Réessayez dans {{retryAfterSeconds}} secondes.";
    AccountThrottled => "account-throttled", "Ce compte reçoit trop de connexions échouées depuis d'autres endroits. Connectez-vous depuis un appareil habituel, avec votre code d'authentification, ou réessayez dans {{retryAfterSeconds}} secondes.";
    UnexpectedFailure => "unexpected-failure", "Échec inattendu. Référence à transmettre à votre administrateur : {{correlationId}}";
    Unavailable => "unavailable", "Service momentanément indisponible : réessayez dans quelques minutes.";
    UploadInfected => "upload-infected", "Fichier refusé : l'antivirus y a détecté un logiciel malveillant, et rien n'a été enregistré. Le serveur précise : {{detail}}";
    AntivirusUnavailable => "antivirus-unavailable", "L'antivirus n'a pas pu analyser ce fichier, qui n'a donc pas été accepté : rien n'a été enregistré. Réessayez plus tard, ou signalez-le à un opérateur.";
    OwnAccountRequest => "own-account-request", "Vous avez déposé cette demande : la double validation exige qu'un autre administrateur l'approuve.";
    PasswordKnownToAdministrator => "password-known-to-administrator", "Ce compte ne peut pas recevoir un rôle qui approuve par cette demande : un administrateur qui la dépose ou l'approuve a créé ce compte ou réinitialisé son mot de passe récemment, et peut le connaître. Le serveur précise : {{detail}}";
    IssueChangedMeanwhile => "issue-changed-meanwhile", "Le constat a changé pendant l'enregistrement de cette décision — une analyse ou une autre personne l'a modifié avant. Rien n'a été enregistré : rechargez le constat et reprenez la décision.";
    TriageApprovalDiffers => "triage-approval-differs", "Cette demande ne peut être accordée que telle qu'elle a été demandée. Accordez-la, ou refusez-la (en cours d'examen ou affecté) puis enregistrez votre propre décision. Le serveur précise : {{detail}}";
    RuleSetActivationLosesIssues => "rule-set-activation-loses-issues", "Ce changement résoudrait des constats ouverts à la prochaine analyse, avec leur triage, et le nombre accepté n'est pas le leur — relisez l'impact et recommencez. Le serveur précise : {{detail}}";
    ReportPluginIdTaken => "report-plugin-id-taken", "Cet identifiant de plugin de rapport est déjà pris : un identifiant n'est jamais réutilisé.";
    ReportPluginNotPending => "report-plugin-not-pending", "Ce manifeste n'attend pas d'approbation.";
    ReportPluginFourEyes => "report-plugin-four-eyes", "Double validation : vous avez enregistré ce manifeste, quelqu'un d'autre doit l'approuver.";
    ReportPluginWithdrawn => "report-plugin-withdrawn", "Ce manifeste a été retiré : il ne s'exécute plus jamais, et une image corrigée est un nouveau manifeste.";
    ReportPluginNotApproved => "report-plugin-not-approved", "Ce plugin de rapport n'a pas de manifeste approuvé : il ne peut pas être activé.";
    ApproverOutOfScope => "approver-out-of-scope", "Vous ne pouvez pas approuver cette demande : un champion sécurité n'approuve que ce qu'un développeur a demandé (réglage « Demandes qu'un champion sécurité peut approuver »). Un RSSI ou un administrateur doit l'approuver ; vous pouvez toujours la refuser. Le serveur précise : {{detail}}";
    AlreadyEndorsed => "exception-already-endorsed", "Cette demande est déjà visée par un champion sécurité : un RSSI ou un administrateur l'accorde maintenant (réglage « Demandes qu'un champion sécurité peut approuver »). Vous pouvez toujours la refuser. Le serveur précise : {{detail}}";
    LastSeniorApprover => "last-senior-approver", "C'est le dernier administrateur ou RSSI actif, et le réglage « Demandes qu'un champion sécurité peut approuver » leur réserve des approbations : sans eux, ces demandes n'attendraient personne. Donnez d'abord le rôle à un autre compte, ou faites remettre ce réglage à « Toute demande ». Le serveur précise : {{detail}}";
    ApproverNotIndependent => "approver-not-independent", "Vous ne pouvez pas approuver cette demande : son auteur et vous n'êtes pas indépendants : l'un a administré le compte de l'autre récemment (création, réinitialisation du mot de passe ou changement de rôle). Une autre personne doit l'approuver. Le serveur précise : {{detail}}";
    /// Read by the SBOM comparison, which words it itself.
    SbomUnreadable => "sbom-unreadable";
}

/// A problem in the reader's language: the French sentence of its code, quoting the facts the problem
/// states (`detail`, `retryAfterSeconds`, `correlationId`, `integration`); otherwise the server's English
/// `detail`. A sentence whose fact the answer did not carry falls back to the detail too — the French
/// interface once said "réessayez dans {{retryAfterSeconds}} secondes", the facts never having been read.
#[must_use]
pub fn problem(
    lang: Lang,
    known: Option<KnownProblem>,
    detail: &str,
    facts: &[(&str, &str)],
) -> String {
    let template = match lang {
        Lang::Fr => known.and_then(KnownProblem::french),
        Lang::En => None,
    };
    let mut values = vec![("detail", detail)];
    values.extend_from_slice(facts);
    template
        .and_then(|t| substitute(t, &values).ok())
        .unwrap_or_else(|| detail.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{fill, placeholders};

    #[test]
    fn problems_read_in_french_by_code_and_in_english_by_detail() {
        assert_eq!(
            problem(
                Lang::En,
                KnownProblem::from_wire("password-change-required"),
                "A password change is required.",
                &[]
            ),
            "A password change is required."
        );
        assert_eq!(
            problem(
                Lang::Fr,
                KnownProblem::from_wire("password-change-required"),
                "x",
                &[]
            ),
            "Changez d'abord votre mot de passe."
        );
        assert_eq!(
            problem(
                Lang::Fr,
                KnownProblem::from_wire("a-code-of-tomorrow"),
                "detail",
                &[]
            ),
            "detail"
        );
        // A refused password is named in French by its code, never by echoing the English detail.
        for code in [
            "password-required",
            "password-too-short",
            "password-unchanged",
            "password-too-common",
            "password-built-on-username",
            "password-built-on-brand",
            "password-built-on-product",
            "password-breached",
        ] {
            let french = problem(
                Lang::Fr,
                KnownProblem::from_wire(code),
                "English detail",
                &[],
            );
            assert!(french.contains("mot de passe"), "{code}: {french}");
            assert!(!french.contains("English detail"), "{code}");
        }
        // Four-eyes refuses an approver who filed the request in its own words, never as a bare conflict.
        let own = problem(
            Lang::Fr,
            KnownProblem::from_wire("own-account-request"),
            "You filed this request…",
            &[],
        );
        assert!(own.contains("double validation"));
        assert_eq!(
            problem(
                Lang::En,
                KnownProblem::from_wire("own-account-request"),
                "You filed this request…",
                &[]
            ),
            "You filed this request…"
        );
        assert_eq!(
            fill("{{a}} and {{b}}", &[("a", "1"), ("b", "2")]),
            "1 and 2"
        );
    }

    #[test]
    fn a_problem_quotes_its_facts_or_falls_back_to_its_detail() {
        let throttled = KnownProblem::from_wire("rate-limited");
        assert_eq!(
            problem(
                Lang::Fr,
                throttled,
                "Too many.",
                &[("retryAfterSeconds", "30")]
            ),
            "Trop de tentatives. Réessayez dans 30 secondes."
        );
        // The fact missing: the English detail, never the marker.
        assert_eq!(problem(Lang::Fr, throttled, "Too many.", &[]), "Too many.");
        for known in KnownProblem::ALL {
            assert_eq!(KnownProblem::from_wire(known.wire_name()), Some(*known));
            let quoted = known.french().map(placeholders).unwrap_or_default();
            for name in quoted {
                assert!(
                    [
                        "detail",
                        "retryAfterSeconds",
                        "correlationId",
                        "integration"
                    ]
                    .contains(&name),
                    "{known:?} quotes {name}, which no problem carries"
                );
            }
        }
    }
}
