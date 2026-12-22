//! The second factor against the JVM's own values — `java parity/Totp.java` (OpenJDK 25.0.4), its
//! output pasted below unchanged. `Totp` is copied there with its logic untouched: RFC 6238 over the JDK's
//! HmacSHA1, Java's lenient Base32, `URLEncoder` for the otpauth URI; and `SecretCipher.encrypt` as
//! `TotpService` calls it. Nothing here is computed from the Rust formula.

#![expect(clippy::expect_used)]

use vectispire_crypto::totp::{
    ISSUER, base32_decode, base32_encode, code_at, matching_step, otpauth_uri,
};
use vectispire_crypto::{Context, EncryptionKey, open};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;

fn at(seconds: i64) -> Instant {
    Instant::from_unix_millis(seconds * 1000).expect("instant")
}

/// `DECODE secret hex`: what `decodeBase32` reads — lower case, spaces, dashes and padding ignored, `ß`
/// upper-cased to `SS`, `ı` to `I`, `é` dropped.
const DECODE: &[(&str, &str)] = &[
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "3132333435363738393031323334353637383930",
    ),
    (
        "gezdgnbvgy3tqojqgezdgnbvgy3tqojq",
        "3132333435363738393031323334353637383930",
    ),
    (
        "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq",
        "3132333435363738393031323334353637383930",
    ),
    ("JBSWY3DPEHPK3PXP", "48656c6c6f21deadbeef"),
    (
        "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
        "48656c6c6f21deadbeef48656c6c6f21deadbeef",
    ),
    ("A", ""),
    ("AB", "00"),
    ("ABCDEFGH", "00443214c7"),
    ("MZXW6===", "666f6f"),
    ("\u{fb00}", "29"),
    ("\u{df}", "94"),
    (
        "\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}",
        "4210842108",
    ),
    ("\u{e9}t\u{e9}", ""),
    ("", ""),
];

/// `CODE secret epoch-second code`: `Totp.generateCode` — RFC 6238's SHA-1 vectors among them.
const CODE: &[(&str, i64, &str)] = &[
    ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59, "287082"),
    ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1111111109, "081804"),
    ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1111111111, "050471"),
    ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1234567890, "005924"),
    ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 2000000000, "279037"),
    ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 20000000000, "353130"),
    ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1780315200, "496105"),
    ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 29, "755224"),
    ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 30, "287082"),
    ("gezdgnbvgy3tqojqgezdgnbvgy3tqojq", 59, "287082"),
    ("gezdgnbvgy3tqojqgezdgnbvgy3tqojq", 1111111109, "081804"),
    ("gezdgnbvgy3tqojqgezdgnbvgy3tqojq", 1111111111, "050471"),
    ("gezdgnbvgy3tqojqgezdgnbvgy3tqojq", 1234567890, "005924"),
    ("gezdgnbvgy3tqojqgezdgnbvgy3tqojq", 2000000000, "279037"),
    ("gezdgnbvgy3tqojqgezdgnbvgy3tqojq", 20000000000, "353130"),
    ("gezdgnbvgy3tqojqgezdgnbvgy3tqojq", 1780315200, "496105"),
    ("gezdgnbvgy3tqojqgezdgnbvgy3tqojq", 29, "755224"),
    ("gezdgnbvgy3tqojqgezdgnbvgy3tqojq", 30, "287082"),
    ("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq", 59, "287082"),
    (
        "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq",
        1111111109,
        "081804",
    ),
    (
        "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq",
        1111111111,
        "050471",
    ),
    (
        "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq",
        1234567890,
        "005924",
    ),
    (
        "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq",
        2000000000,
        "279037",
    ),
    (
        "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq",
        20000000000,
        "353130",
    ),
    (
        "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq",
        1780315200,
        "496105",
    ),
    ("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq", 29, "755224"),
    ("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq", 30, "287082"),
    ("JBSWY3DPEHPK3PXP", 59, "996554"),
    ("JBSWY3DPEHPK3PXP", 1111111109, "071271"),
    ("JBSWY3DPEHPK3PXP", 1111111111, "358462"),
    ("JBSWY3DPEHPK3PXP", 1234567890, "742275"),
    ("JBSWY3DPEHPK3PXP", 2000000000, "890699"),
    ("JBSWY3DPEHPK3PXP", 20000000000, "752434"),
    ("JBSWY3DPEHPK3PXP", 1780315200, "014775"),
    ("JBSWY3DPEHPK3PXP", 29, "282760"),
    ("JBSWY3DPEHPK3PXP", 30, "996554"),
    ("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", 59, "503347"),
    ("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", 1111111109, "088309"),
    ("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", 1111111111, "474382"),
    ("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", 1234567890, "401544"),
    ("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", 2000000000, "978524"),
    ("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", 20000000000, "890933"),
    ("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", 1780315200, "923441"),
    ("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", 29, "702218"),
    ("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", 30, "503347"),
    ("AB", 59, "812658"),
    ("AB", 1111111109, "743009"),
    ("AB", 1111111111, "762433"),
    ("AB", 1234567890, "712049"),
    ("AB", 2000000000, "543824"),
    ("AB", 20000000000, "373122"),
    ("AB", 1780315200, "964799"),
    ("AB", 29, "328482"),
    ("AB", 30, "812658"),
    ("ABCDEFGH", 59, "233946"),
    ("ABCDEFGH", 1111111109, "995860"),
    ("ABCDEFGH", 1111111111, "531848"),
    ("ABCDEFGH", 1234567890, "723946"),
    ("ABCDEFGH", 2000000000, "256501"),
    ("ABCDEFGH", 20000000000, "811325"),
    ("ABCDEFGH", 1780315200, "270171"),
    ("ABCDEFGH", 29, "058591"),
    ("ABCDEFGH", 30, "233946"),
    ("MZXW6===", 59, "398408"),
    ("MZXW6===", 1111111109, "352179"),
    ("MZXW6===", 1111111111, "255070"),
    ("MZXW6===", 1234567890, "252675"),
    ("MZXW6===", 2000000000, "215058"),
    ("MZXW6===", 20000000000, "426436"),
    ("MZXW6===", 1780315200, "728408"),
    ("MZXW6===", 29, "937425"),
    ("MZXW6===", 30, "398408"),
    ("\u{fb00}", 59, "464730"),
    ("\u{fb00}", 1111111109, "230579"),
    ("\u{fb00}", 1111111111, "523251"),
    ("\u{fb00}", 1234567890, "752242"),
    ("\u{fb00}", 2000000000, "469358"),
    ("\u{fb00}", 20000000000, "391447"),
    ("\u{fb00}", 1780315200, "054174"),
    ("\u{fb00}", 29, "335828"),
    ("\u{fb00}", 30, "464730"),
    ("\u{df}", 59, "113747"),
    ("\u{df}", 1111111109, "512538"),
    ("\u{df}", 1111111111, "855488"),
    ("\u{df}", 1234567890, "383858"),
    ("\u{df}", 2000000000, "873616"),
    ("\u{df}", 20000000000, "368497"),
    ("\u{df}", 1780315200, "277668"),
    ("\u{df}", 29, "311057"),
    ("\u{df}", 30, "113747"),
    (
        "\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}",
        59,
        "561157",
    ),
    (
        "\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}",
        1111111109,
        "995661",
    ),
    (
        "\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}",
        1111111111,
        "051686",
    ),
    (
        "\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}",
        1234567890,
        "083327",
    ),
    (
        "\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}",
        2000000000,
        "397151",
    ),
    (
        "\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}",
        20000000000,
        "881891",
    ),
    (
        "\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}",
        1780315200,
        "777351",
    ),
    (
        "\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}",
        29,
        "202132",
    ),
    (
        "\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}\u{131}",
        30,
        "561157",
    ),
];

/// `MATCH secret code epoch-second step`: `Totp.matchingStep` — the window, the trim, the length in UTF-16
/// units, a no-break space kept, other digits refused.
const MATCH: &[(&str, &str, i64, Option<i64>)] = &[
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "496105",
        1780315200,
        Some(59343840),
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "644080",
        1780315200,
        Some(59343839),
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "467775",
        1780315200,
        Some(59343841),
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "198790",
        1780315200,
        None,
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        " 496105 ",
        1780315200,
        Some(59343840),
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "\u{9}496105\u{a}",
        1780315200,
        Some(59343840),
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "496 105",
        1780315200,
        None,
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "4961050",
        1780315200,
        None,
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "96105",
        1780315200,
        None,
    ),
    ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "", 1780315200, None),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "      ",
        1780315200,
        None,
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "\u{661}\u{662}\u{663}\u{664}\u{665}\u{666}",
        1780315200,
        None,
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "\u{a0}496105",
        1780315200,
        None,
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "496105",
        1780315229,
        Some(59343840),
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "496105",
        1780315230,
        Some(59343840),
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "496105",
        1780315199,
        Some(59343840),
    ),
    (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "496105",
        1780315169,
        None,
    ),
];

/// `ENCODE hex base32`: `Totp.encodeBase32`.
const ENCODE: &[(&str, &str)] = &[
    ("", ""),
    ("66", "MY"),
    ("666f", "MZXQ"),
    ("666f6f", "MZXW6"),
    ("666f6f62", "MZXW6YQ"),
    ("666f6f6261", "MZXW6YTB"),
    ("666f6f626172", "MZXW6YTBOI"),
    (
        "fa0714212e3b4855626f7c8996a3b0bdcad7e4f1",
        "7IDRIIJOHNEFKYTPPSEZNI5QXXFNPZHR",
    ),
];

/// `URI username uri`: `Totp.qrCodeUri(username, "JBSWY3DPEHPK3PXP", "Vectispire")`.
const URI: &[(&str, &str)] = &[
    (
        "alice",
        "otpauth://totp/Vectispire:alice?secret=JBSWY3DPEHPK3PXP&issuer=Vectispire&algorithm=SHA1&digits=6&period=30",
    ),
    (
        "a b",
        "otpauth://totp/Vectispire:a+b?secret=JBSWY3DPEHPK3PXP&issuer=Vectispire&algorithm=SHA1&digits=6&period=30",
    ),
    (
        "a+b",
        "otpauth://totp/Vectispire:a%2Bb?secret=JBSWY3DPEHPK3PXP&issuer=Vectispire&algorithm=SHA1&digits=6&period=30",
    ),
    (
        "\u{e9}lodie",
        "otpauth://totp/Vectispire:%C3%A9lodie?secret=JBSWY3DPEHPK3PXP&issuer=Vectispire&algorithm=SHA1&digits=6&period=30",
    ),
    (
        "x@y.z",
        "otpauth://totp/Vectispire:x%40y.z?secret=JBSWY3DPEHPK3PXP&issuer=Vectispire&algorithm=SHA1&digits=6&period=30",
    ),
    (
        "a/b?c&d=e#f",
        "otpauth://totp/Vectispire:a%2Fb%3Fc%26d%3De%23f?secret=JBSWY3DPEHPK3PXP&issuer=Vectispire&algorithm=SHA1&digits=6&period=30",
    ),
    (
        "~*._-",
        "otpauth://totp/Vectispire:%7E*._-?secret=JBSWY3DPEHPK3PXP&issuer=Vectispire&algorithm=SHA1&digits=6&period=30",
    ),
    (
        "\u{4e2d}\u{6587}",
        "otpauth://totp/Vectispire:%E4%B8%AD%E6%96%87?secret=JBSWY3DPEHPK3PXP&issuer=Vectispire&algorithm=SHA1&digits=6&period=30",
    ),
    (
        "%41",
        "otpauth://totp/Vectispire:%2541?secret=JBSWY3DPEHPK3PXP&issuer=Vectispire&algorithm=SHA1&digits=6&period=30",
    ),
];

/// `SEALED context plain ciphertext`: `SecretCipher.encrypt` with the key all ones and the nonce 0..11.
pub const SEALED: &[(&str, &str, &str)] = &[
    (
        "user:totp_secret:42",
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "v2:AAECAwQFBgcICQoL/OPPYmewRC+5M9SQcSaC8umDMU6y3wdWNpML1PDId+MoCUzT8sPmQYzX+zVVHYWk",
    ),
    (
        "user:totp_secret:7",
        "gezd gnbv gy3t qojq",
        "v2:AAECAwQFBgcICQoL3MPvQgCZaBuISoC9Ex3o0sGsGtUZgTYb5OzPybBJi0+C2Ro=",
    ),
    (
        "user:backup_codes:42",
        "a1b2-c3d4,e5f6-g7h8,i9j0-k1l2,m3n4-o5p6,q7r8-s9t0,u1v2-w3x4,y5z6-a7b8,c9d0-e1f2",
        "v2:AAECAwQFBgcICQoL2pf3FA2dNR3KRoLxRl/lxJmuUyacqC8wXKEJ7JOrUIE85/fLRLMkhHtgdq3cc7n3ZtslFjCRWvL3h+4suGN3lHZuyKuVtA0LErRSSwBjUuvFSbphD+3wwWkHU2CZj2U=",
    ),
    (
        "user:backup_codes:42",
        "a1b2-c3d4,u1v2-w3x4",
        "v2:AAECAwQFBgcICQoL2pf3FA2dNR3KRpL1Vlvl1J2+X2K8EJMdObhQFkO55kiUpwM=",
    ),
];

#[test]
fn base32_is_read_as_java_reads_it() {
    for (secret, hex) in DECODE {
        assert_eq!(hex::encode(base32_decode(secret)), *hex, "{secret:?}");
    }
    for (hex, base32) in ENCODE {
        assert_eq!(
            base32_encode(&hex::decode(hex).expect("hex")),
            *base32,
            "{hex}"
        );
    }
}

#[test]
fn the_codes_are_the_jvms() {
    for (secret, seconds, code) in CODE {
        assert_eq!(
            code_at(secret, at(*seconds)).as_deref(),
            Some(*code),
            "{secret:?} at {seconds}"
        );
    }
    assert_eq!(
        code_at("A", at(59)),
        None,
        "a secret with no key has no code"
    );
    assert_eq!(code_at("", at(59)), None);
}

#[test]
fn the_window_and_the_reading_of_a_code_are_the_jvms() {
    for (secret, code, seconds, step) in MATCH {
        assert_eq!(
            matching_step(secret, code, at(*seconds)),
            *step,
            "{code:?} at {seconds}"
        );
    }
    assert_eq!(matching_step("A", "123456", at(59)), None);
}

#[test]
fn the_enrolment_uri_is_the_jvms() {
    assert_eq!(ISSUER, "Vectispire");
    for (username, uri) in URI {
        assert_eq!(otpauth_uri(username, "JBSWY3DPEHPK3PXP", ISSUER), *uri);
    }
}

/// What Java sealed, opened here under the account's context and refused under another account's: a
/// relocated secret does not open. The sealing itself is held byte for byte in `cipher.rs`'s tests.
#[test]
fn what_java_sealed_opens_here_and_only_for_its_account() {
    use base64::Engine as _;
    let key = EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([1_u8; 32]))
        .expect("key");
    for (context, plain, sealed) in SEALED {
        let (place, id) = context.rsplit_once(':').expect("an id");
        let id: i64 = id.parse().expect("numeric");
        let (own, other) = match place {
            "user:totp_secret" => (Context::totp_secret(id), Context::totp_secret(id + 1)),
            _ => (
                Context::mfa_backup_codes(id),
                Context::mfa_backup_codes(id + 1),
            ),
        };
        assert_eq!(
            open(&key, sealed, &own).as_ref().map(Secret::expose),
            Some(*plain),
            "{context}"
        );
        assert_eq!(open(&key, sealed, &other), None, "{context}");
    }
}
