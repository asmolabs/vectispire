use super::authority::{Authority, TsaProfile};
use super::*;

const NOW: &str = "20261214100000Z";

fn imprint(text: &str) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, text.as_bytes()).as_ref());
    out
}

fn pinned(authority: &Authority) -> Vec<Vec<u8>> {
    vec![authority.ca_certificate().to_vec()]
}

#[test]
fn a_token_from_the_pinned_authority_verifies() {
    let tsa = Authority::new("Pinned").expect("authority");
    let reply = tsa
        .reply(&request(&imprint("head"), &[0x01, 0x02]), NOW)
        .expect("reply");
    let token = token_of_reply(&reply).expect("granted");
    let stamp = verify(&token, &imprint("head"), &pinned(&tsa)).expect("verifies");
    assert_eq!(stamp.gen_time, "2026-12-14T10:00:00Z");
    assert_eq!(stamp.policy, authority::POLICY);
    assert_eq!(stamp.nonce.as_deref(), Some([0x01, 0x02].as_slice()));
    assert_eq!(nonce_of(&token).expect("reads"), stamp.nonce);
    // Pinning the TSA's own certificate rather than its CA verifies too.
    assert!(verify(&token, &imprint("head"), &[tsa.tsa_certificate().to_vec()]).is_ok());
}

#[test]
fn an_rsa_tsa_verifies() {
    let tsa = Authority::with(
        "Rsa",
        &TsaProfile {
            rsa_der: Some(include_bytes!("../../tests/fixtures/tsa-rsa-2048.der").to_vec()),
            ..TsaProfile::default()
        },
    )
    .expect("authority");
    let token = tsa.stamp(&imprint("head"), None, NOW);
    assert!(verify(&token, &imprint("head"), &pinned(&tsa)).is_ok());
}

#[test]
fn another_statement_is_not_this_token() {
    let tsa = Authority::new("Pinned").expect("authority");
    let token = tsa.stamp(&imprint("head"), None, NOW);
    let refused = verify(&token, &imprint("another head"), &pinned(&tsa)).expect_err("refused");
    assert!(refused.0.contains("another digest"), "{refused}");
}

#[test]
fn a_token_of_another_authority_is_refused() {
    let pinned_tsa = Authority::new("Pinned").expect("authority");
    let forger = Authority::new("Pinned").expect("authority");
    let token = forger.stamp(&imprint("head"), None, NOW);
    let refused = verify(&token, &imprint("head"), &pinned(&pinned_tsa)).expect_err("refused");
    assert!(refused.0.contains("not a pinned one"), "{refused}");
}

#[test]
fn every_altered_byte_of_the_token_is_caught() {
    let tsa = Authority::new("Pinned").expect("authority");
    let token = tsa.stamp(&imprint("head"), None, NOW);
    let trusted = pinned(&tsa);
    let mut accepted = Vec::new();
    for at in 0..token.len() {
        let mut altered = token.clone();
        altered[at] ^= 0x01;
        if verify(&altered, &imprint("head"), &trusted).is_ok() {
            accepted.push(at);
        }
    }
    // A bit flipped in the CA certificate the token carries changes nothing: the pinned copy is the one
    // trusted, and the carried one is only a candidate intermediate.
    let carried = token
        .windows(tsa.ca_certificate().len())
        .position(|w| w == tsa.ca_certificate())
        .expect("carried");
    assert!(
        accepted
            .iter()
            .all(|at| (carried..carried + tsa.ca_certificate().len()).contains(at)),
        "accepted altered bytes at {accepted:?}"
    );
}

#[test]
fn a_certificate_not_meant_for_time_stamping_is_refused() {
    let tsa = Authority::with(
        "Server",
        &TsaProfile {
            time_stamping: false,
            ..TsaProfile::default()
        },
    )
    .expect("authority");
    let token = tsa.stamp(&imprint("head"), None, NOW);
    let refused = verify(&token, &imprint("head"), &pinned(&tsa)).expect_err("refused");
    assert!(refused.0.contains("timeStamping"), "{refused}");
}

#[test]
fn a_stamp_outside_the_certificates_validity_is_refused() {
    let tsa = Authority::with(
        "Expired",
        &TsaProfile {
            not_after: "20251231235959Z".to_owned(),
            ..TsaProfile::default()
        },
    )
    .expect("authority");
    let token = tsa.stamp(&imprint("head"), None, NOW);
    let refused = verify(&token, &imprint("head"), &pinned(&tsa)).expect_err("refused");
    assert!(refused.0.contains("not valid at"), "{refused}");
}

#[test]
fn a_rejection_is_said_with_its_text() {
    let refused =
        token_of_reply(&Authority::rejection("policy not accepted")).expect_err("refused");
    assert!(refused.0.contains("status 2"), "{refused}");
    assert!(refused.0.contains("policy not accepted"), "{refused}");
    assert!(token_of_reply(b"<html>").is_err());
}

#[test]
fn pem_round_trips() {
    let tsa = Authority::new("Pem").expect("authority");
    let pem = format!(
        "comment\n{}{}",
        tsa.ca_pem(),
        certificate_pem(tsa.tsa_certificate())
    );
    assert_eq!(
        certificates_from_pem(&pem),
        vec![
            tsa.ca_certificate().to_vec(),
            tsa.tsa_certificate().to_vec()
        ]
    );
}

#[test]
fn identifiers_read_back_dotted() {
    assert_eq!(
        dotted(&der::oid("1.3.6.1.4.1.99999.3161.1")),
        "1.3.6.1.4.1.99999.3161.1"
    );
    assert_eq!(
        dotted(&der::oid("2.16.840.1.101.3.4.2.1")),
        "2.16.840.1.101.3.4.2.1"
    );
}
