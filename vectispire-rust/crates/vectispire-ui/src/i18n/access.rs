//! The access screens' words — the sign-in's second step, one's own account and its second factor, the
//! account requests of four-eyes, a team's own channel — in English and in French, from the Angular
//! interface's `auth.mfa_*`, `account.*`, `users.request*` and `teams.webhook_*` where it had them.
//! **Each word is written with both languages or not at all**: the macro takes the pair.

use super::Lang;

macro_rules! words {
    ($( $variant:ident => $en:literal, $fr:literal; )+) => {
        /// A word of the access screens.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum AccessWords {
            $( $variant ),+
        }

        impl AccessWords {
            #[must_use]
            pub const fn get(self, lang: Lang) -> &'static str {
                match (self, lang) {
                    $( (Self::$variant, Lang::En) => $en, (Self::$variant, Lang::Fr) => $fr, )+
                }
            }
        }
    };
}

words! {
    // The sign-in's second step (`auth.mfa_*`).
    MfaTitle => "Two-Factor Authentication", "Authentification à deux facteurs";
    MfaDesc => "Enter the 6-digit code from your authenticator app, or an emergency backup code.", "Saisissez le code à 6 chiffres de votre application d'authentification ou un code de secours.";
    MfaCodeLabel => "Authentication Code", "Code d'authentification";
    MfaVerifyBtn => "Verify & Sign In", "Valider et se connecter";
    MfaBackBtn => "Back to Login", "Retour à la connexion";
    MfaInvalid => "Invalid MFA verification code.", "Code de vérification MFA invalide.";
    MfaChallengeOver => "This sign-in has expired, or its code was tried too often: sign in again.", "Cette connexion a expiré, ou son code a été essayé trop souvent : reconnectez-vous.";

    // One's own account (`account.*`).
    MenuAccount => "My account", "Mon compte";
    AccountTitle => "My account", "Mon compte";
    AccountSubtitle => "Your identity, your password, and the second factor that protects signing in.", "Votre identité, votre mot de passe et le second facteur qui protège la connexion.";
    MfaSection => "Second factor (TOTP)", "Second facteur (TOTP)";
    MfaOn => "On", "Activé";
    MfaOff => "Off", "Désactivé";
    MfaHelp => "A one-time code will be asked for at every sign-in, on top of the password. It comes from an authenticator app on your phone.", "Un code à usage unique sera demandé à chaque connexion, en plus du mot de passe. Il vient d'une application d'authentification installée sur votre téléphone.";
    MfaEnable => "Turn on the second factor", "Activer le second facteur";
    MfaScan => "Add this secret to your authenticator app, then type the code it shows. Nothing is turned on until that first code is verified.", "Ajoutez ce secret dans votre application d'authentification, puis saisissez le code qu'elle affiche. Rien n'est activé tant que ce premier code n'est pas vérifié.";
    MfaSecret => "Secret", "Secret";
    MfaLink => "Enrolment link (for an app that reads one)", "Lien d'enrôlement (pour une application qui le lit)";
    MfaPassword => "Current password", "Mot de passe actuel";
    MfaCode => "Code shown by the app", "Code affiché par l'application";
    MfaConfirm => "Verify and turn on", "Vérifier et activer";
    MfaSetupFailed => "The secret could not be generated.", "Le secret n'a pas pu être généré.";
    MfaEnableFailed => "The second factor was not turned on.", "Le second facteur n'a pas été activé.";
    BackupWarning => "Write these backup codes down now — they will never be shown again. Each one signs you in once, if you lose your phone.", "Notez ces codes de secours maintenant : ils ne seront plus jamais affichés. Chacun ouvre une session une fois, si vous perdez votre téléphone.";
    BackupDone => "I have written them down", "Je les ai notés";
    MfaDisable => "Turn off the second factor", "Retirer le second facteur";
    MfaDisableHelp => "Type a current code or a backup code: without one, a workstation left unlocked for a minute would be enough to disarm this protection.", "Saisissez un code courant ou un code de secours : sans lui, un poste laissé déverrouillé une minute suffirait à désarmer cette protection.";
    MfaDisableFailed => "That code was not accepted; the second factor stays on.", "Ce code n'a pas été accepté ; le second facteur reste actif.";

    // The account requests of four-eyes (`users.request*`).
    RequestFiled => "The change waits for another administrator's approval: four-eyes is on, and nothing has changed yet.", "La modification attend l'approbation d'un autre administrateur : la double validation est active, et rien n'a encore changé.";
    RequestsTitle => "Pending account changes", "Modifications de comptes en attente";
    RequestsSubtitle => "Four-eyes is on: these changes wait for a second administrator, who did not ask for them, to approve them. The accounts below are shown as they stand.", "La double validation est active : ces modifications attendent qu'un second administrateur, qui ne les a pas demandées, les approuve. Les comptes ci-dessous sont montrés tels qu'ils sont.";
    RequestsColChange => "Change", "Modification";
    RequestsColBy => "Requested by", "Demandée par";
    RequestsColAt => "Requested", "Demandée le";
    RequestCreate => "Creation of {{name}} with the role {{role}}", "Création de {{name}} avec le rôle {{role}}";
    RequestRole => "{{name}}: role {{held}} → {{requested}}", "{{name}} : rôle {{held}} → {{requested}}";
    RequestPassword => "{{name}}: password reset", "{{name}} : réinitialisation du mot de passe";
    RequestApprove => "Approve", "Approuver";
    RequestReject => "Reject", "Refuser";
    RequestWithdraw => "Withdraw", "Retirer";
    RequestsErrorLoad => "Could not load the pending account changes.", "Impossible de charger les modifications de comptes en attente.";
    RequestsErrorApprove => "The change could not be approved.", "La modification n'a pas pu être approuvée.";
    RequestsErrorReject => "The change could not be rejected.", "La modification n'a pas pu être refusée.";

    // A team's own channel (`teams.webhook_*`).
    TeamsChannel => "Channel", "Canal";
    TeamsChannelHeader => "Notification channel — {{name}}", "Canal de notification — {{name}}";
    WebhookUrl => "Webhook URL", "URL du webhook";
    WebhookScope => "Only what concerns this team's targets is posted here. The global webhook keeps receiving everything.", "Seul ce qui concerne les cibles de cette équipe est publié ici. Le webhook global continue de tout recevoir.";
    WebhookWriteOnly => "The field starts empty even when a channel is set: the URL is never sent back, because reading it is enough to post in that channel.", "Le champ s'ouvre vide même quand un canal est configuré : l'URL n'est jamais renvoyée, car la lire suffit pour publier dans ce canal.";
    WebhookEmptyRemoves => "Saving it empty removes the channel.", "L'enregistrer vide supprime le canal.";
    ChannelErrorSave => "Could not save the channel.", "Impossible d'enregistrer le canal.";
}
