//! The integrations that call in, against values the JVM computed — `parity/Inbound.java`, run on OpenJDK
//! 25 (`java vectispire-rust/parity/Inbound.java`), its output pasted below. Never derived from the Rust:
//! the signature a tracker sends, the replay key, the grade a public badge carries and the badge's bytes are
//! what the Java control plane computes on the same input.

#![allow(clippy::expect_used)]

use sha2::{Digest, Sha256};
use vectispire_domain::license_policy::LicenseRiskCategoryExt;
use vectispire_domain::license_policy::{LicensePolicy, LicenseRiskCategory};
use vectispire_domain::scorecard::{Counts, SecurityGrade, WEIGHTS, badge};
use vectispire_domain::ticket_provider::TicketProvider;
use vectispire_domain::tickets::{
    Presented, authentic, client_bucket, decoded_body, delivery_hash,
};
use vectispire_kernel::digest::hmac_sha256_hex;
use vectispire_kernel::text::{java_equals_ignore_case, truncate_utf16};

fn sha256(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

#[test]
fn a_github_signature_is_the_jvms_hmac() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "shared-with-gitlab",
            "{\"object_attributes\":{\"iid\":42,\"state\":\"closed\"},\"event_type\":\"issue\"}",
            "78284ca676f02708a975e2ae025bfc512fbae32b2e325181420ccac4b5a45367",
        ),
        (
            "shared-for-refusals",
            "{\"action\":\"closed\",\"issue\":{\"number\":7}}",
            "4607b9a690d1c12dd42b9b62ddb7d5eb56393d00bf4bb2015012016df8132260",
        ),
        (
            "s",
            "",
            "64eca07cce67929c357d63d0a4aec207e774800403298914fc04e88ce02ac49f",
        ),
        (
            "cl\u{e9}-secr\u{e8}te",
            "{\"body\":\"\u{e9}lan \u{1f600}\"}",
            "bbb6dc144844b1071c341bd8c5e87ae90578dc8bb33e740be5130f7c91076e3f",
        ),
        (
            "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "a long key is hashed first",
            "bd6c455310e75d2ff4eb4535aa4ec25de70a7eb898c5ad57db7e05e22f809eae",
        ),
    ];
    for (secret, body, expected) in cases {
        assert_eq!(
            hmac_sha256_hex(secret.as_bytes(), body),
            *expected,
            "{secret}"
        );
        let presented = Presented {
            github_signature: Some(format!("sha256={expected}")),
            ..Presented::default()
        };
        assert!(authentic(TicketProvider::Github, secret, &presented, body));
    }
}

#[test]
fn a_delivery_is_remembered_under_the_jvms_hash_of_the_body_spring_decoded() {
    let cases: &[(&str, &[u8], &str)] = &[
        (
            "UTF-8",
            &[
                123, 34, 105, 115, 115, 117, 101, 34, 58, 123, 34, 107, 101, 121, 34, 58, 34, 83,
                69, 67, 45, 49, 34, 125, 125,
            ],
            "c317f7423c30605e1328b47ec0d07fcea098a84e76044fd2cee25d493ce4c4c7",
        ),
        (
            "UTF-8",
            &[
                123, 34, 99, 34, 58, 34, 195, 169, 108, 97, 110, 32, 240, 159, 152, 128, 34, 125,
            ],
            "6ed48941c627435949c0d75c511231782d8cc8d757cbc5a72f298b33f5298950",
        ),
        (
            "UTF-8",
            &[123, 34, 97, 34, 58, 34, 195, 34, 125],
            "0618764a4aa0f83bbd8f3d99d7893d00069a473734fccb28c6f1921d24bc52e3",
        ),
        (
            "UTF-8",
            &[226, 130, 120, 240, 159, 152, 255, 237, 160, 128],
            "0bdbe23722dc005f04045cef8b51b3ebc4d3ec433067c56884eb6180c5f36153",
        ),
        (
            "UTF-8",
            &[233, 108, 97, 110],
            "1dc74c3c65873a61e8425a98527fe4079bf5dc3ecc6a7019406c25d9340566e3",
        ),
        (
            "UTF-8",
            &[192, 128, 97],
            "9f435bd075358fe79dacb08477f25117d0b5ab5257c58b1663287d1a5fa7541b",
        ),
        (
            "UTF-8",
            &[244, 144, 128, 128],
            "3e351b941a0c9d3277fca527c1d047f907465489200339372c4db5ab508b6539",
        ),
        (
            "UTF-8",
            &[224, 128, 128],
            "249db25fa345ea760740360a7f9b9af2320527c724cb6a26ca21fa5a30b21fab",
        ),
        (
            "UTF-8",
            &[248, 136, 128, 128, 128],
            "cd4aa6432bc6bab2d17ee1fb749a84ea1e43dc3f95e7ffff46d956a56c8fdf8f",
        ),
        (
            "UTF-8",
            &[237, 160, 128, 65],
            "544f7f9cc68af3bc23d46c0e1a6ba5d83990a94215c42ed3ca83cad799aac840",
        ),
        (
            "UTF-8",
            &[97, 195],
            "accbc8fe23d68164d502ace217f83bc6ed1ba77c514cc351134ba1bf6e077610",
        ),
        (
            "UTF-8",
            &[97, 226, 130],
            "accbc8fe23d68164d502ace217f83bc6ed1ba77c514cc351134ba1bf6e077610",
        ),
        (
            "UTF-8",
            &[97, 224, 159],
            "513af516c19c32b5975e7b90dacb3724f817d2607a8240cf26fb7ea1a571f905",
        ),
        (
            "UTF-8",
            &[97, 240, 159, 152],
            "accbc8fe23d68164d502ace217f83bc6ed1ba77c514cc351134ba1bf6e077610",
        ),
        (
            "UTF-8",
            &[97, 240, 159, 98],
            "50a0988cbbec4f944e85274bb0d5bebca626b9f1d7ef24cd02453e57456f05e0",
        ),
        (
            "UTF-8",
            &[97, 240, 143],
            "513af516c19c32b5975e7b90dacb3724f817d2607a8240cf26fb7ea1a571f905",
        ),
        (
            "UTF-8",
            &[97, 245],
            "accbc8fe23d68164d502ace217f83bc6ed1ba77c514cc351134ba1bf6e077610",
        ),
        (
            "UTF-8",
            &[97, 240],
            "accbc8fe23d68164d502ace217f83bc6ed1ba77c514cc351134ba1bf6e077610",
        ),
        (
            "UTF-8",
            &[240, 65, 66, 67],
            "7ec4d0052c756a8b78aed515b7f37d9db3d8827ea909b5917f427df8f3f529b2",
        ),
        (
            "UTF-8",
            &[240, 159, 66, 67],
            "1696f04b8758a15489e5eaff1931a5f9f13d5ed2b1eef9d7ce7275f4d3a64b28",
        ),
        (
            "UTF-8",
            &[240, 159, 152, 67],
            "5aea6ff1e60e09c5c81a628fa4d0b838003a211136888f27bddc50f3740ae6d5",
        ),
        (
            "UTF-8",
            &[226, 65, 66],
            "0224265057945693bc5ddc47c412174a9a77e538b513d2212f88c90f0425304e",
        ),
        (
            "UTF-8",
            &[128, 191, 122],
            "fcd558d2472fc8e12a363af1af0aba356702919f544d9198ede16cebac7d743c",
        ),
        (
            "ISO-8859-1",
            &[
                123, 34, 105, 115, 115, 117, 101, 34, 58, 123, 34, 107, 101, 121, 34, 58, 34, 83,
                69, 67, 45, 49, 34, 125, 125,
            ],
            "c317f7423c30605e1328b47ec0d07fcea098a84e76044fd2cee25d493ce4c4c7",
        ),
        (
            "ISO-8859-1",
            &[
                123, 34, 99, 34, 58, 34, 195, 169, 108, 97, 110, 32, 240, 159, 152, 128, 34, 125,
            ],
            "3972437d2db661d53cf6bad7a444460a0fd0036504c6d095ab972640c3334b40",
        ),
        (
            "ISO-8859-1",
            &[123, 34, 97, 34, 58, 34, 195, 34, 125],
            "a47e59c40ee28558b3163e17a4ff7b9e315de07a97b2d3d663c4147056e94f3c",
        ),
        (
            "ISO-8859-1",
            &[226, 130, 120, 240, 159, 152, 255, 237, 160, 128],
            "6f9ba5ce7ddc9fc4733968f8aac13de78e42b3c97c7c4d682c0891fc3979900b",
        ),
        (
            "ISO-8859-1",
            &[233, 108, 97, 110],
            "9bc15043af1b70767a634c67a906db2a6cae4f4ba12e1312688681ac0ec7a9f8",
        ),
        (
            "ISO-8859-1",
            &[192, 128, 97],
            "bc0a6c194b2493f551fa2d9f524367f685e20cbfef9f8dc5ff1e7358c62e6bbf",
        ),
        (
            "ISO-8859-1",
            &[244, 144, 128, 128],
            "de3f780b6eb181c01d7b4008a9de1ca2c51abbc69ef5447bef538465bfe3f4ce",
        ),
        (
            "ISO-8859-1",
            &[224, 128, 128],
            "99743c5a1af09a64610ba4b6ddc1e3256c804ac71aab47724431916df7bc73d1",
        ),
        (
            "ISO-8859-1",
            &[248, 136, 128, 128, 128],
            "1554416806af3431dde92d4cc9876527d486d5991ab784d620a6598fcd8c775d",
        ),
        (
            "ISO-8859-1",
            &[237, 160, 128, 65],
            "74bef55384b9959529a6ea94dff7fb963d794e55b91549e8e80a7d22e6386a8e",
        ),
        (
            "ISO-8859-1",
            &[97, 195],
            "363c2038b88d6ace529919cba16c03948b9ef8955b6b84e91b852e9cf29314f3",
        ),
        (
            "ISO-8859-1",
            &[97, 226, 130],
            "d9853de80a9477de73aa058a1cc28f1a1925a406b973a23c2bf75c2ebe96cc0c",
        ),
        (
            "ISO-8859-1",
            &[97, 224, 159],
            "c4cedc4859177d31b8d5a04deef3a07a3083cba7b8ce581a47c18b8effd7b445",
        ),
        (
            "ISO-8859-1",
            &[97, 240, 159, 152],
            "35590d50ecb2d4b0a9dca4ae96a0a8d0a067b15d5f01d996e2a5a330b9415fe6",
        ),
        (
            "ISO-8859-1",
            &[97, 240, 159, 98],
            "c040a8950412e8ec514e8febf6c5b12a587f7bff411b4b8f16762592208c5c03",
        ),
        (
            "ISO-8859-1",
            &[97, 240, 143],
            "de15804418f5186ebb4b7e75f5396838cbda20dda9fd8d6239fea713c42e12b0",
        ),
        (
            "ISO-8859-1",
            &[97, 245],
            "7f220a3924bb4ff537f4478b585a9e53bc29816b1798dc7e23b9bce0eff157d7",
        ),
        (
            "ISO-8859-1",
            &[97, 240],
            "970b2b352e510b497e213e323a5db256477bea96e249e4c5b02fc70b52a1ba97",
        ),
        (
            "ISO-8859-1",
            &[240, 65, 66, 67],
            "63c8ed60b574e01dfa49082934df8c2d99a4c62266f35be5f44bdaa14e1312d6",
        ),
        (
            "ISO-8859-1",
            &[240, 159, 66, 67],
            "edebddb262027470dabd7c785a6bbb5263165dcc12e56d87384511073fbe6847",
        ),
        (
            "ISO-8859-1",
            &[240, 159, 152, 67],
            "0471aae4ca62a7ac0066488ac070cb53adecc04c11dc6badb2b88e883b085d38",
        ),
        (
            "ISO-8859-1",
            &[226, 65, 66],
            "a51e3a4e6e0e2ddeb01557a7fbc4d5bacd7a986207e7e667c7cff605d4d737db",
        ),
        (
            "ISO-8859-1",
            &[128, 191, 122],
            "88f5575c2840ededaec5423ed5dd1b1c8c2e804a3937fdfca07108292f3e7fe8",
        ),
        (
            "US-ASCII",
            &[
                123, 34, 105, 115, 115, 117, 101, 34, 58, 123, 34, 107, 101, 121, 34, 58, 34, 83,
                69, 67, 45, 49, 34, 125, 125,
            ],
            "c317f7423c30605e1328b47ec0d07fcea098a84e76044fd2cee25d493ce4c4c7",
        ),
        (
            "US-ASCII",
            &[
                123, 34, 99, 34, 58, 34, 195, 169, 108, 97, 110, 32, 240, 159, 152, 128, 34, 125,
            ],
            "4b2386f78bc5e83f1510a5c4312f386f60be3cf5ead934307c6022f3faea2d86",
        ),
        (
            "US-ASCII",
            &[123, 34, 97, 34, 58, 34, 195, 34, 125],
            "0618764a4aa0f83bbd8f3d99d7893d00069a473734fccb28c6f1921d24bc52e3",
        ),
        (
            "US-ASCII",
            &[226, 130, 120, 240, 159, 152, 255, 237, 160, 128],
            "b6a0ad623a16c22ff13411906a9f894196f4d9ddd1f595a5ed86eba81259a0bd",
        ),
        (
            "US-ASCII",
            &[233, 108, 97, 110],
            "1dc74c3c65873a61e8425a98527fe4079bf5dc3ecc6a7019406c25d9340566e3",
        ),
        (
            "US-ASCII",
            &[192, 128, 97],
            "9f435bd075358fe79dacb08477f25117d0b5ab5257c58b1663287d1a5fa7541b",
        ),
        (
            "US-ASCII",
            &[244, 144, 128, 128],
            "3e351b941a0c9d3277fca527c1d047f907465489200339372c4db5ab508b6539",
        ),
        (
            "US-ASCII",
            &[224, 128, 128],
            "249db25fa345ea760740360a7f9b9af2320527c724cb6a26ca21fa5a30b21fab",
        ),
        (
            "US-ASCII",
            &[248, 136, 128, 128, 128],
            "cd4aa6432bc6bab2d17ee1fb749a84ea1e43dc3f95e7ffff46d956a56c8fdf8f",
        ),
        (
            "US-ASCII",
            &[237, 160, 128, 65],
            "f2917c16fb33c30087de8d7363d5c5c5f1629f5ea9fa4d02cfaaed0bd361569f",
        ),
        (
            "US-ASCII",
            &[97, 195],
            "accbc8fe23d68164d502ace217f83bc6ed1ba77c514cc351134ba1bf6e077610",
        ),
        (
            "US-ASCII",
            &[97, 226, 130],
            "513af516c19c32b5975e7b90dacb3724f817d2607a8240cf26fb7ea1a571f905",
        ),
        (
            "US-ASCII",
            &[97, 224, 159],
            "513af516c19c32b5975e7b90dacb3724f817d2607a8240cf26fb7ea1a571f905",
        ),
        (
            "US-ASCII",
            &[97, 240, 159, 152],
            "74f9d835d2a206c811fd16e3e6798926ba0fdc1b357059f0a54abb9bc51d9f1d",
        ),
        (
            "US-ASCII",
            &[97, 240, 159, 98],
            "33054399a685a4babf7391e6f72d54d5208cfa1053079edbe1a560d23661de6b",
        ),
        (
            "US-ASCII",
            &[97, 240, 143],
            "513af516c19c32b5975e7b90dacb3724f817d2607a8240cf26fb7ea1a571f905",
        ),
        (
            "US-ASCII",
            &[97, 245],
            "accbc8fe23d68164d502ace217f83bc6ed1ba77c514cc351134ba1bf6e077610",
        ),
        (
            "US-ASCII",
            &[97, 240],
            "accbc8fe23d68164d502ace217f83bc6ed1ba77c514cc351134ba1bf6e077610",
        ),
        (
            "US-ASCII",
            &[240, 65, 66, 67],
            "7ec4d0052c756a8b78aed515b7f37d9db3d8827ea909b5917f427df8f3f529b2",
        ),
        (
            "US-ASCII",
            &[240, 159, 66, 67],
            "172716f6c20920abf3e0de69c0909c67eaf6f1126fc36d9069e144bbcab22c1d",
        ),
        (
            "US-ASCII",
            &[240, 159, 152, 67],
            "609cd8cd2990cb1d5946604c608f0273c1e41dc4603689cfa100a1abc1146878",
        ),
        (
            "US-ASCII",
            &[226, 65, 66],
            "0224265057945693bc5ddc47c412174a9a77e538b513d2212f88c90f0425304e",
        ),
        (
            "US-ASCII",
            &[128, 191, 122],
            "fcd558d2472fc8e12a363af1af0aba356702919f544d9198ede16cebac7d743c",
        ),
    ];
    for (charset, bytes, expected) in cases {
        let content_type = format!("application/json; charset={charset}");
        let body = decoded_body(Some(&content_type), bytes);
        assert_eq!(
            delivery_hash(TicketProvider::Jira, &body),
            *expected,
            "{charset} {bytes:?}"
        );
    }
    // No charset named: UTF-8, as Spring Boot configures the string converter.
    assert_eq!(
        delivery_hash(
            TicketProvider::Jira,
            &decoded_body(Some("application/json"), &[233, 108, 97, 110])
        ),
        "1dc74c3c65873a61e8425a98527fe4079bf5dc3ecc6a7019406c25d9340566e3"
    );
}

#[test]
fn the_score_and_the_grade_are_the_jvms() {
    let cases: &[([u64; 6], i64, &str)] = &[
        ([0, 0, 0, 0, 0, 0], 100, "A_PLUS"),
        ([1, 0, 0, 0, 0, 0], 54, "D"),
        ([0, 1, 0, 0, 0, 0], 83, "B"),
        ([0, 0, 1, 0, 0, 0], 93, "A"),
        ([0, 0, 0, 1, 0, 0], 99, "A_PLUS"),
        ([0, 0, 0, 0, 1, 0], 100, "A_PLUS"),
        ([0, 0, 0, 0, 0, 1], 93, "A"),
        ([1, 1, 0, 0, 0, 0], 53, "D"),
        ([0, 0, 0, 50, 0, 0], 63, "C"),
        ([0, 2, 3, 7, 11, 1], 48, "D"),
        ([0, 0, 0, 0, 0, 1000], 1, "F"),
        ([3, 40, 400, 4000, 40000, 4], 1, "F"),
        ([0, 0, 0, 0, 3, 0], 99, "A_PLUS"),
        ([0, 0, 0, 0, 44, 0], 90, "A"),
        ([0, 0, 1, 1, 0, 0], 92, "A"),
        ([0, 0, 0, 0, 0, 5], 70, "B"),
        ([0, 0, 2, 0, 0, 0], 86, "A"),
        ([0, 0, 0, 22, 0, 0], 82, "B"),
        ([0, 0, 0, 9, 1, 0], 92, "A"),
    ];
    for ([exploited, critical, high, medium, low, licences], score, grade) in cases {
        let counts = Counts {
            exploited: *exploited,
            critical: *critical,
            high: *high,
            medium: *medium,
            low: *low,
            licences: *licences,
        };
        assert_eq!(counts.score(WEIGHTS), *score, "{counts:?}");
        assert_eq!(SecurityGrade::from_score(*score).wire_name(), *grade);
    }
}

/// Every risk total in eighths to 1,000: `Math.exp` and the platform's `exp` must round each to the same
/// score — they could only part at a half.
#[test]
fn the_exponential_rounds_as_the_jvms_over_the_whole_range() {
    let mut all = String::new();
    for eighth in 0..=8000_u32 {
        let exact = 100.0 * (-(f64::from(eighth) / 8.0) / 55.0).exp();
        #[allow(clippy::cast_possible_truncation)]
        let score = (exact.round() as i64).max(1);
        all.push_str(&format!("{score},"));
    }
    assert_eq!(
        sha256(&all),
        "6949a246ca49a3543aca13268c2664e38eeff93659e8d1dbb98beb6d8410d2cf"
    );
}

#[test]
fn the_badge_is_the_jvms_to_the_byte() {
    let cases: &[(Option<SecurityGrade>, usize, &str)] = &[
        (
            Some(SecurityGrade::APlus),
            1212,
            "5e30024e2b6ccbb1345b3a86f0db34ead97c65abaea72a6b11addf3f91c85d91",
        ),
        (
            Some(SecurityGrade::A),
            1211,
            "68c1caf00a83bb26d98b88021c786a09349f05a25c95938971069e9953d312a0",
        ),
        (
            Some(SecurityGrade::B),
            1211,
            "8a9a665d4d866042607c40d9eb113af09e7fca7f7015843b4ca149d4ad5e3ff3",
        ),
        (
            Some(SecurityGrade::C),
            1211,
            "7d457ce3105050a2bdbc93d1b57924db86bf94f8820ee58f832c77f3c6694386",
        ),
        (
            Some(SecurityGrade::D),
            1211,
            "b85a7a2a6afb9872ff6fcc78a7a10f77f471d8cb884d7c36f7a9b00c286278d6",
        ),
        (
            Some(SecurityGrade::F),
            1211,
            "984402eb8e509dc97bc420937493e53ee471179469e51aae924e4b3b8b154f8d",
        ),
        (
            Some(SecurityGrade::NoData),
            1235,
            "600f22ddc7566b587bc0e94629a44589c93dff66a8a1a9ac50d73506ecee68b0",
        ),
        (
            None,
            1232,
            "25b31361c247a0a4b60be87407216b9ada482f53cb7f05d2d45359fa4671a4f8",
        ),
    ];
    for (grade, length, expected) in cases {
        let svg = badge(*grade);
        assert_eq!(svg.encode_utf16().count(), *length, "{grade:?}");
        assert_eq!(sha256(&svg), *expected, "{grade:?}");
    }
    assert_eq!(
        badge(Some(SecurityGrade::D)),
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"129\" height=\"20\" role=\"img\" aria-label=\"security grade: D\">\u{a}  <title>security grade: D</title>\u{a}  <linearGradient id=\"s\" x2=\"0\" y2=\"100%\">\u{a}    <stop offset=\"0\" stop-color=\"#bbb\" stop-opacity=\".1\"/>\u{a}    <stop offset=\"1\" stop-opacity=\".1\"/>\u{a}  </linearGradient>\u{a}  <clipPath id=\"r\">\u{a}    <rect width=\"129\" height=\"20\" rx=\"3\" fill=\"#fff\"/>\u{a}  </clipPath>\u{a}  <g clip-path=\"url(#r)\">\u{a}    <rect width=\"104\" height=\"20\" fill=\"#555\"/>\u{a}    <rect x=\"104\" width=\"25\" height=\"20\" fill=\"#e05d44\"/>\u{a}    <rect width=\"129\" height=\"20\" fill=\"url(#s)\"/>\u{a}  </g>\u{a}  <g fill=\"#fff\" text-anchor=\"middle\" font-family=\"Verdana,Geneva,DejaVu Sans,sans-serif\" text-rendering=\"geometricPrecision\" font-size=\"110\">\u{a}    <text aria-hidden=\"true\" x=\"520\" y=\"150\" fill=\"#010101\" fill-opacity=\".3\" transform=\"scale(.1)\" textLength=\"940\">security grade</text>\u{a}    <text x=\"520\" y=\"140\" transform=\"scale(.1)\" fill=\"#fff\" textLength=\"940\">security grade</text>\u{a}    <text aria-hidden=\"true\" x=\"1165\" y=\"150\" fill=\"#010101\" fill-opacity=\".3\" transform=\"scale(.1)\" textLength=\"150\">D</text>\u{a}    <text x=\"1165\" y=\"140\" transform=\"scale(.1)\" fill=\"#fff\" font-weight=\"bold\" textLength=\"150\">D</text>\u{a}  </g>\u{a}</svg>"
    );
}

#[test]
fn licences_are_classified_as_the_jvm_classifies_them() {
    let cases: &[(&str, &str)] = &[
        ("MIT", "PERMISSIVE"),
        (" mit ", "PERMISSIVE"),
        ("(Apache-2.0)", "PERMISSIVE"),
        ("GPL-3.0-or-later", "STRONG_COPYLEFT"),
        ("LGPL-2.1-only", "WEAK_COPYLEFT"),
        ("MPL-2.0 OR MIT", "WEAK_COPYLEFT"),
        ("Proprietary EULA", "FORBIDDEN"),
        ("BUSL-1.1", "FORBIDDEN"),
        ("UNKNOWN", "UNKNOWN"),
        ("", "UNKNOWN"),
        ("   ", "UNKNOWN"),
        ("BSD-3-Clause AND GPL-2.0", "PERMISSIVE"),
        ("AGPL-3.0", "STRONG_COPYLEFT"),
        ("EPL-2.0", "WEAK_COPYLEFT"),
        ("Boost-1.0", "PERMISSIVE"),
        ("CC-BY-NC-4.0", "FORBIDDEN"),
        ("gpl", "STRONG_COPYLEFT"),
        ("Zlib", "PERMISSIVE"),
        ("commons-clause", "FORBIDDEN"),
        ("WTFPL", "PERMISSIVE"),
        ("SomethingElse", "UNKNOWN"),
        ("\u{fb01}sc", "PERMISSIVE"),
        ("stra\u{df}e", "UNKNOWN"),
    ];
    for (expression, category) in cases {
        assert_eq!(
            LicenseRiskCategory::classify(expression).wire_name(),
            *category,
            "{expression:?}"
        );
    }
}

#[test]
fn the_policy_judges_as_the_jvms() {
    let cases: &[(&str, &str, &str, &str, bool)] = &[
        ("STRONG_COPYLEFT,FORBIDDEN", "", "", "GPL-3.0", false),
        ("STRONG_COPYLEFT,FORBIDDEN", "", "", "MIT", true),
        (
            "STRONG_COPYLEFT,FORBIDDEN",
            " gpl-3.0 , ",
            "",
            "GPL-3.0",
            true,
        ),
        ("STRONG_COPYLEFT,FORBIDDEN", "", "mit", " MIT ", false),
        ("STRONG_COPYLEFT , UNKNOWN,BOGUS", "", "", "UNKNOWN", false),
        ("WEAK_COPYLEFT", "", "", "LGPL-2.1-only", false),
        ("", "", "", "Proprietary", true),
        ("FORBIDDEN", "", "", "stra\u{df}e", true),
        ("PERMISSIVE", "", "STRASSE", "stra\u{df}e", false),
    ];
    for (categories, allowed, disallowed, licence, compliant) in cases {
        let policy = LicensePolicy::stored(Some(categories), Some(allowed), Some(disallowed));
        assert_eq!(
            policy.is_compliant(licence),
            *compliant,
            "{categories} {licence:?}"
        );
    }
}

#[test]
fn a_comment_is_clipped_where_the_jvm_clips_it() {
    let cases: &[(&str, usize, &str)] = &[
        ("abcdef", 3, "abc"),
        ("a\u{1f600}b", 2, "a"),
        ("a\u{1f600}b", 3, "a\u{1f600}"),
        ("\u{e9}lan", 2, "\u{e9}l"),
        ("short", 16000, "short"),
    ];
    for (value, max, clipped) in cases {
        assert_eq!(truncate_utf16(value, *max), *clipped);
    }
}

#[test]
fn an_address_spends_the_bucket_the_jvm_gives_it() {
    let cases: &[(&str, &str)] = &[
        ("10.0.0.7", "10.0.0.7"),
        ("2001:db8:1234:5678:9abc:def0:1:2", "20010db812345678::/64"),
        ("2001:db8:1234:5678::1", "20010db812345678::/64"),
        ("::1", "0000000000000000::/64"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
        ("fe80::1", "fe80000000000000::/64"),
        ("unknown", "unknown"),
    ];
    for (address, bucket) in cases {
        assert_eq!(client_bucket(address), *bucket);
    }
}

#[test]
fn case_is_ignored_as_the_jvm_ignores_it() {
    let cases: &[(&str, bool, bool)] = &[
        ("closed", true, false),
        ("CLOSED", true, false),
        ("Clo\u{17f}ed", true, false),
        ("closed ", false, false),
        ("FALSE POSITIVE", false, true),
        ("False Pos\u{130}tive", false, false),
        ("faLSE positive!", false, true),
    ];
    for (value, closed, false_positive) in cases {
        assert_eq!(
            java_equals_ignore_case("closed", value),
            *closed,
            "{value:?}"
        );
        assert_eq!(
            value.to_lowercase().contains("false positive"),
            *false_positive,
            "{value:?}"
        );
    }
}
