//! Every audit operation has its words in both languages — an operation added to `AuditOperation` without them
//! fails to compile in `i18n::audit_operations`, and one given an empty, a placeholder or a borrowed label fails
//! here. A code the interface does not know is shown as it came, never as an empty cell.

use std::collections::BTreeMap;
use vectispire_domain::audit::AuditOperation;
use vectispire_ui::i18n::{Lang, audit_operations};

#[test]
fn every_operation_has_its_words_in_english_and_in_french() {
    assert!(AuditOperation::ALL.len() >= 119, "the whole enum is read");
    for lang in [Lang::En, Lang::Fr] {
        let mut seen: BTreeMap<&str, AuditOperation> = BTreeMap::new();
        for &operation in AuditOperation::ALL {
            let words = audit_operations::label(operation, lang);
            assert!(
                !words.trim().is_empty(),
                "{operation} has no {lang:?} words"
            );
            assert_ne!(
                words,
                operation.wire_name(),
                "{operation}'s {lang:?} words are its code"
            );
            assert!(
                !words.contains('_') && !words.contains("{{"),
                "{operation}'s {lang:?} words look like a key or a template: {words}"
            );
            if let Some(other) = seen.insert(words, operation) {
                panic!("{operation} and {other} both read \"{words}\" in {lang:?}");
            }
        }
    }
}

#[test]
fn the_french_is_not_the_english() {
    // A label left in English in the French column is the omission a translation pass makes most; a few are
    // the same word in both languages, none of these are.
    for operation in [
        AuditOperation::GatePolicyUpdated,
        AuditOperation::LoginSuccess,
        AuditOperation::TriageRuleProposed,
        AuditOperation::RequestCut,
        AuditOperation::UploadInfected,
    ] {
        let (en, fr) = audit_operations::words(operation);
        assert_ne!(en, fr, "{operation}");
    }
}

#[test]
fn a_known_code_reads_as_words_and_an_unknown_one_as_itself() {
    assert_eq!(
        audit_operations::of_code(Lang::Fr, "GATE_POLICY_UPDATED"),
        "Politique de barrière modifiée"
    );
    assert_eq!(
        audit_operations::of_code(Lang::En, "GATE_POLICY_UPDATED"),
        "Gate policy changed"
    );
    // A newer server's operation: shown as it came.
    assert_eq!(
        audit_operations::of_code(Lang::Fr, "SOMETHING_NEW_LATER"),
        "SOMETHING_NEW_LATER"
    );
    // Lower case is not the server's spelling: not a known code, and still never emptied.
    assert_eq!(
        audit_operations::of_code(Lang::En, "gate_policy_updated"),
        "gate_policy_updated"
    );
}

/// The server's refusal sentence — the literal `auth.rs` and `scim_auth.rs` record, which `scim.rs` and
/// `ci_api.rs` assert on their side — reads in French on the screen, and a description built from data is
/// left as recorded in both languages.
#[test]
fn the_refusal_reads_in_french_and_data_is_left_as_recorded() {
    let refusal = "Access denied: Access Denied";
    let french = audit_operations::description(Lang::Fr, refusal);
    assert!(
        french.starts_with("Accès refusé") && !french.contains("Access"),
        "{french}"
    );
    assert_eq!(audit_operations::description(Lang::En, refusal), refusal);
    let built = "Account alice created with role CISO";
    assert_eq!(audit_operations::description(Lang::Fr, built), built);
}

/// The review of 2.0.0-rc.1 found the French log full of English (E-6): the sign-ins, the most frequent
/// entries, read "Signed in with MFA / TOTP: lead". Built here with the domain's own sentences, so a
/// sentence the server rewords fails this test rather than quietly going back to English on the screen.
#[test]
fn the_servers_sentences_read_in_french_with_their_data_as_recorded() {
    use vectispire_domain::{account_requests, mfa::sentences};
    let cases = [
        (
            sentences::signed_in("lead"),
            "Connexion avec MFA / TOTP : lead",
        ),
        (
            sentences::enabled("lead"),
            "MFA / TOTP activé pour le compte : lead",
        ),
        (
            sentences::enabled_signing_in_again("lead"),
            "MFA / TOTP activé pour le compte : lead ; la session d'où il a été activé est fermée, pour se reconnecter avec lui",
        ),
        (
            sentences::disabled("lead"),
            "MFA / TOTP désactivé pour le compte : lead",
        ),
        (
            sentences::backup_code_used("lead"),
            "Code de secours d'urgence utilisé par : lead",
        ),
        (
            sentences::enrolment_throttled(30),
            "Activation du MFA refusée par la limitation (30 s à attendre)",
        ),
        (
            sentences::PASSWORD_ACCEPTED.to_owned(),
            "Mot de passe accepté, second facteur requis",
        ),
        (
            sentences::WRONG_CODE.to_owned(),
            "Code de vérification MFA invalide",
        ),
        ("Login succeeded".to_owned(), "Connexion réussie"),
        ("Login failed".to_owned(), "Échec de connexion"),
        (
            "alice ended this session (signed out)".to_owned(),
            "alice a fermé cette session (déconnexion)",
        ),
        (
            "Password changed by alice; 2 API keys revoked".to_owned(),
            "Mot de passe modifié par alice; 2 clés d'API révoquées",
        ),
        (
            format!(
                "Account created: bob (DEVELOPER){}",
                account_requests::sentences::provenance("alice", "carol", 7)
            ),
            "Compte créé : bob (DEVELOPER), demandé par alice et approuvé par carol (demande de compte n° 7)",
        ),
    ];
    for (recorded, french) in &cases {
        assert_eq!(
            audit_operations::description(Lang::Fr, recorded),
            *french,
            "{recorded}"
        );
        assert_eq!(audit_operations::description(Lang::En, recorded), *recorded);
    }
    // The beginning of a known sentence with nothing after it is not that sentence.
    assert_eq!(
        audit_operations::description(Lang::Fr, "Signed in with MFA / TOTP: "),
        "Signed in with MFA / TOTP: "
    );
}
