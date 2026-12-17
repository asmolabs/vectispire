//! The access screens' words — the sign-in's second step and single sign-on, one's own account and its second factor, the
//! account requests of four-eyes, a team's own channel — in English and in French, from the Angular
//! interface's `auth.mfa_*`, `account.*`, `users.request*` and `teams.webhook_*` where it had them.
//! **Each word is written with both languages or not at all**: the macro takes the pair.

words! {
    /// A word of the access screens.
    pub enum AccessWords {
        // The sign-in's second step (`auth.mfa_*`).
        MfaTitle => "Two-Factor Authentication", "Authentification à deux facteurs";
        MfaDesc => "Enter the 6-digit code from your authenticator app, or an emergency backup code.", "Saisissez le code à 6 chiffres de votre application d'authentification ou un code de secours.";
        MfaCodeLabel => "Authentication Code", "Code d'authentification";
        MfaVerifyBtn => "Verify & Sign In", "Valider et se connecter";
        MfaBackBtn => "Back to Login", "Retour à la connexion";
        MfaInvalid => "Invalid MFA verification code.", "Code de vérification MFA invalide.";
        MfaChallengeOver => "This sign-in has expired, or its code was tried too often: sign in again.", "Cette connexion a expiré, ou son code a été essayé trop souvent : reconnectez-vous.";

        // Single sign-on (`auth.sso_*`, `auth.error_sso_*`, `auth.or_divider`); the refusals by the code the server
        // sends — never by a sentence a link carried.
        SsoButton => "Single sign-on", "Authentification unique (SSO)";
        SsoOnly => "Sign in through your identity provider. This deployment does not accept passwords.", "Connectez-vous via votre fournisseur d'identité SSO. Cette instance n'accepte pas les mots de passe locaux.";
        SsoOr => "or", "ou";
        SsoCompleting => "Completing the sign-on…", "Finalisation de la connexion…";
        SsoFailed => "Single sign-on did not complete. The provider refused the exchange.", "L'authentification unique n'a pas abouti. Le fournisseur a refusé l'échange.";
        SsoIncomplete => "This sign-on could not be completed. Try again.", "Cette connexion n'a pas pu être finalisée. Réessayer.";
        SsoRefused => "Single sign-on was refused.", "L'authentification unique a été refusée.";
        SsoRefusedNoSubject => "The identity provider returned no usable identity.", "Le fournisseur d'identité n'a renvoyé aucune identité exploitable.";
        SsoRefusedNoAccount => "No Vectispire account matches this identity. An administrator has to create it first.", "Aucun compte Vectispire ne correspond à cette identité. Un administrateur doit d'abord le créer.";
        SsoRefusedAlreadyLinked => "This account is already linked to a different identity, and a link is never moved: a new identity needs a new account.", "Ce compte est déjà lié à une autre identité, et un lien n'est jamais déplacé : une nouvelle identité demande un nouveau compte.";
        SsoRefusedPrivileged => "This account holds a privileged role, so it is not linked by name. Sign in with its password. To sign on through your provider, ask an administrator to grant the role to an account your provider is linked to.", "Ce compte a un rôle privilégié : il n'est pas lié par son nom. Connectez-vous avec son mot de passe. Pour vous connecter par votre fournisseur, demandez à un administrateur d'accorder ce rôle à un compte auquel votre fournisseur est lié.";
        SsoRefusedLocalMfa => "This account is protected by its own second factor, so it is not linked by name. Sign in with its password and code. To sign on through your provider, turn the second factor off on your account page first.", "Ce compte est protégé par son propre second facteur : il n'est pas lié par son nom. Connectez-vous avec son mot de passe et son code. Pour vous connecter par votre fournisseur, désactivez d'abord le second facteur sur la page de votre compte.";
        SsoRefusedNoUsername => "The identity provider returned no username to match an account on.", "Le fournisseur d'identité n'a renvoyé aucun nom d'utilisateur pour retrouver un compte.";
        SsoRefusedUnverifiedEmail => "The identity provider returned no username, and an email address it has not verified.", "Le fournisseur d'identité n'a renvoyé aucun nom d'utilisateur, et une adresse e-mail qu'il n'a pas vérifiée.";
        SsoRefusedDeactivated => "This account is deactivated.", "Ce compte est désactivé.";
        SsoRefusedNoIdentity => "The identity provider returned no OpenID identity.", "Le fournisseur d'identité n'a renvoyé aucune identité OpenID.";
        SsoRefusedNoVerifiedEmail => "Your identity provider returned no verified email address, and this instance links an account by a verified email only. Ask your administrator to verify your address at the provider, or to link your account.", "Votre fournisseur d'identité n'a renvoyé aucune adresse e-mail vérifiée, et cette instance ne lie un compte que par une adresse vérifiée. Demandez à votre administrateur de faire vérifier votre adresse chez le fournisseur, ou de lier votre compte.";
        SsoRefusedMfaRequired => "Your identity provider did not confirm a second factor for this sign-in, and this instance requires one — always, for any role but a plain user. Sign in again with your second factor, or ask your administrator.", "Votre fournisseur d'identité n'a pas confirmé de second facteur pour cette connexion, et cette instance en exige un — toujours, pour tout rôle autre que simple utilisateur. Reconnectez-vous avec votre second facteur, ou adressez-vous à votre administrateur.";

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
        MfaQrLabel => "QR code of the enrolment link, to scan with your authenticator app", "QR code du lien d'enrôlement, à scanner avec votre application d'authentification";
        MfaManual => "No camera? Type this secret in the app:", "Pas d'appareil photo ? Saisissez ce secret dans l'application :";
        MfaCopyLink => "Copy the enrolment link", "Copier le lien d'enrôlement";
        MfaLinkCopied => "Copied", "Copié";
        MfaLinkRefused => "The browser refused the copy.", "Le navigateur a refusé la copie.";
        BackupTitle => "Your backup codes", "Vos codes de secours";
        BackupCopy => "Copy the codes", "Copier les codes";
        BackupCopied => "Codes copied", "Codes copiés";
        BackupDownload => "Download as text", "Télécharger en texte";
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
        MfaKept => "An account with a privileged role keeps its second factor: it is replaced, never turned off. If you lost both the phone and the backup codes, an administrator resets it, and you enrol a new one at your next sign-in.", "Un compte au rôle privilégié garde son second facteur : il le remplace, il ne le retire jamais. Si vous avez perdu le téléphone et les codes de secours, un administrateur le réinitialise, et vous en enrôlez un nouveau à votre prochaine connexion.";

        // One's own factor replaced on proof of the current one.
        MfaReplace => "Replace my second factor", "Remplacer mon second facteur";
        MfaReplaceHelp => "A new phone, or a new app: the current factor keeps working until the new one is verified.", "Un nouveau téléphone, ou une nouvelle application : le facteur actuel reste valable tant que le nouveau n'est pas vérifié.";
        MfaReplaceScan => "Add this new secret to your authenticator app. Then type the code it shows, a code from your current app — or, if the phone is lost, a backup code — and your password. Nothing changes until all three are verified.", "Ajoutez ce nouveau secret dans votre application d'authentification. Saisissez ensuite le code qu'elle affiche, un code de votre application actuelle — ou, si le téléphone est perdu, un code de secours — et votre mot de passe. Rien ne change tant que les trois ne sont pas vérifiés.";
        MfaNewCode => "Code shown for the new secret", "Code affiché pour le nouveau secret";
        MfaCurrentCode => "Code from the current app, or a backup code", "Code de l'application actuelle, ou code de secours";
        MfaReplaceConfirm => "Verify and replace", "Vérifier et remplacer";
        MfaReplaceFailed => "The second factor was not replaced; the current one stays.", "Le second facteur n'a pas été remplacé ; l'actuel reste valable.";
        MfaReplaced => "Your second factor is replaced. Your other sessions were ended, and the old backup codes no longer work.", "Votre second facteur est remplacé. Vos autres sessions ont été fermées, et les anciens codes de secours ne fonctionnent plus.";

        // An administrator's enrolment at sign-in (ASVS V6.3.3).
        MfaRequiredTitle => "A second factor is required", "Un second facteur est requis";
        MfaRequiredHelp => "Every role but a plain user signs in with a second factor. Turn yours on now: until then this session can do nothing else. Once it is on, you sign in again with its code.", "Tout rôle autre que simple utilisateur se connecte avec un second facteur. Activez le vôtre maintenant : d'ici là, cette session ne permet rien d'autre. Une fois activé, vous vous reconnectez avec son code.";
        MfaSignInAgain => "Your second factor is on. Sign in again with its code.", "Votre second facteur est activé. Reconnectez-vous avec son code.";

        // One's own sessions (ASVS V7.5.2).
        AccountIdentity => "Identity", "Identité";
        AccountUsername => "Username", "Nom d'utilisateur";
        AccountDisplayName => "Name", "Nom";
        AccountRole => "Role", "Rôle";
        AccountPassword => "Password", "Mot de passe";
        AccountPasswordChange => "Change my password…", "Changer mon mot de passe…";
        AccountPasswordChanged => "Your password is changed; your other sessions are closed.", "Votre mot de passe est changé ; vos autres sessions sont fermées.";
        AccountSessionsOpen => "{{count}} open", "{{count}} ouverte(s)";
        AccountSessionsHint => "Where your account is signed in now.", "Les endroits où votre compte est connecté en ce moment.";
        UsersMenuAria => "Gestures for {{name}}", "Gestes pour {{name}}";
        UsersMenuEmail => "Change the e-mail address…", "Changer l'adresse e-mail…";
        UsersMenuVisibility => "Visibility…", "Visibilité…";
        UsersMenuDisable => "Disable", "Désactiver";
        UsersMenuEnable => "Re-enable", "Réactiver";
        UsersMenuPassword => "Reset the password…", "Réinitialiser le mot de passe…";
        UsersMenuLift => "Lift the password-change requirement", "Lever l'obligation de changer le mot de passe";
        UsersMenuSecondFactor => "Reset the second factor", "Réinitialiser le second facteur";
        UsersMenuDelete => "Delete", "Supprimer";
        TeamsMenuAria => "Gestures for {{name}}", "Gestes pour {{name}}";
        TeamsMenuRename => "Rename…", "Renommer…";
        ApiKeysRevoke => "Revoke", "Révoquer";
        SourcesMenuAria => "Gestures for {{name}}", "Gestes pour {{name}}";
        SolutionsMenuUnfile => "Take out of the project", "Retirer du projet";
        AccountSessionsSee => "See my sessions", "Voir mes sessions";
        SessionsTitle => "My sessions", "Mes sessions";
        SessionsSubtitle => "Where your account is signed in now. End a session you do not recognise, or every other one; a session ended here asks for the password again.", "Les endroits où votre compte est connecté en ce moment. Terminez une session que vous ne reconnaissez pas, ou toutes les autres ; une session terminée ici redemande le mot de passe.";
        SessionsStarted => "Started", "Ouverte le";
        SessionsLastUsed => "Last used", "Dernière activité";
        SessionsEnds => "Ends at the latest", "Prend fin au plus tard";
        SessionsAddress => "Address", "Adresse";
        SessionsBrowser => "Browser", "Navigateur";
        SessionsUnknown => "Not recorded", "Non enregistré";
        SessionsCurrent => "This session", "Cette session";
        SessionsEnd => "End", "Terminer";
        SessionsEndCurrent => "Sign out", "Se déconnecter";
        SessionsEndOthers => "End every other session", "Terminer toutes les autres sessions";
        SessionsEndOthersQuestion => "End every other session?", "Terminer toutes les autres sessions ?";
        SessionsEndOthersConsequence => "Every browser and device signed in to your account, except this one, is signed out and asks for the password again.", "Chaque navigateur et appareil connecté à votre compte, sauf celui-ci, est déconnecté et redemande le mot de passe.";
        SessionsNoOther => "No other session is open.", "Aucune autre session n'est ouverte.";
        SessionsLoadFailed => "Your sessions could not be loaded.", "Vos sessions n'ont pas pu être chargées.";
        SessionsEndFailed => "The session was not ended.", "La session n'a pas été terminée.";
        SessionsEnded => "Sessions ended:", "Sessions terminées :";
        SessionsSignInAgain => "Ending another session asks for a recent sign-in: this one began more than five minutes ago.", "Terminer une autre session demande une connexion récente : celle-ci a commencé il y a plus de cinq minutes.";
        SessionsSignInAgainBtn => "Sign in again", "Se reconnecter";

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
}
