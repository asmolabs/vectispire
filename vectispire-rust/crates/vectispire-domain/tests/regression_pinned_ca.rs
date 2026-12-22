//! A pinned CA read as Java reads it — every value below printed by the JVM running vectispire-common's own
//! `PinnedCa` on BouncyCastle 1.80 (`parity/PinnedCas.java`): the certificates were made by BouncyCastle's
//! builder in the same run, and each bundle was read for the three fields that pin one (the tracker, a forge,
//! the SIEM's collector) by `read`, `parse` and `parsePasted` at 2026-12-08T10:00:00Z. Regenerate with the
//! command in that file and paste its whole output; never edit a value by hand.

#![expect(clippy::unwrap_used, dead_code)]

use vectispire_domain::pinned_ca::{PinnedCa, Subject};
use vectispire_kernel::instant::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// The first certificate's subject, the earliest expiry, how many certificates.
    Ok(&'static str, &'static str, usize),
    /// The exception's simple name and its sentence.
    Refused(&'static str),
}
use Outcome::{Ok, Refused};

struct Reading {
    field: &'static str,
    read: Outcome,
    parse: Outcome,
    pasted: Outcome,
}

struct Case {
    name: &'static str,
    input: &'static str,
    readings: [Reading; 3],
}

fn subject_of(field: &str) -> Subject {
    [Subject::TRACKER, Subject::FORGE, Subject::COLLECTOR]
        .into_iter()
        .find(|subject| subject.field == field)
        .unwrap()
}

fn outcome(reading: Result<PinnedCa, vectispire_domain::pinned_ca::Refused>) -> String {
    match reading {
        Result::Ok(ca) => format!(
            "Ok({}, {}, {})",
            ca.subject(),
            ca.not_after().java_string(),
            ca.anchors().len()
        ),
        Err(refused) => format!("Refused(InvalidInputException: {refused})"),
    }
}

fn expected(outcome: Outcome) -> String {
    match outcome {
        Ok(subject, not_after, count) => format!("Ok({subject}, {not_after}, {count})"),
        Refused(sentence) => format!("Refused({sentence})"),
    }
}

#[test]
fn every_bundle_reads_as_the_jvm_read_it() {
    let now = Instant::parse("2026-12-08T10:00:00Z").unwrap();
    for case in CASES {
        for reading in &case.readings {
            let subject = subject_of(reading.field);
            let at = format!("{} / {}", case.name, reading.field);
            assert_eq!(
                outcome(PinnedCa::read(case.input, subject)),
                expected(reading.read),
                "read: {at}"
            );
            assert_eq!(
                outcome(PinnedCa::parse(case.input, now, subject)),
                expected(reading.parse),
                "parse: {at}"
            );
            assert_eq!(
                outcome(PinnedCa::parse_pasted(case.input, now, subject)),
                expected(reading.pasted),
                "parsePasted: {at}"
            );
        }
    }
}

#[test]
fn an_anchor_keeps_the_certificates_der() {
    let ca = PinnedCa::read(ROOT, Subject::FORGE).unwrap();
    let body: String = ROOT
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    use base64::Engine as _;
    assert_eq!(
        ca.anchors()[0].der,
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap()
    );
    assert_eq!(ca.pem(), ROOT);
}

// ---- printed by parity/PinnedCas.java ----

const ROOT: &str = "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----";
const INTERMEDIATE: &str = "-----BEGIN CERTIFICATE-----\nMIIB5zCCAY2gAwIBAgIBKjAKBggqhkjOPQQDAjBxMRcwFQYKCZImiZPyLGQBGRYH\nZXhhbXBsZTETMBEGCgmSJomT8ixkARkWA29yZzEhMAoGA1UECwwDUEtJMBMGA1UE\nAwwMSXNzdWluZyBDQSAxMR4wHAYJKoZIhvcNAQkBFg9wa2lAZXhhbXBsZS5vcmcw\nHhcNMjYwMTAxMDAwMDAwWhcNMzEwNjMwMTIwMDAwWjBxMRcwFQYKCZImiZPyLGQB\nGRYHZXhhbXBsZTETMBEGCgmSJomT8ixkARkWA29yZzEhMAoGA1UECwwDUEtJMBMG\nA1UEAwwMSXNzdWluZyBDQSAxMR4wHAYJKoZIhvcNAQkBFg9wa2lAZXhhbXBsZS5v\ncmcwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARX1/rz2ayJIjJNKLXblyUImBTS\nDD0AGKOkn70gcjZTyDLTwX7XRZSFarWABXYM2NXVNeD+F5o+MqhyfLoJq3HBoxYw\nFDASBgNVHRMBAf8ECDAGAQH/AgEAMAoGCCqGSM49BAMCA0gAMEUCIE9Y75qoW1st\nptMs4ns90ytJdjruPwxAQ7GDo028hjoiAiEA2GBO/VF0hppJbIYcpmFo1O//I+jY\n9JBCmqTV7IJFlt4=\n-----END CERTIFICATE-----";
const STRINGS: &str = "-----BEGIN CERTIFICATE-----\nMIICIjCCAcigAwIBAgIBKjAKBggqhkjOPQQDAjCBhzEpMCcGA1UECh4gAFMAbwBj\nAGkA6QB0AOkAIABHAOkAbgDpAHIAYQBsAGUxDjAMBgNVBAsUBVQ2MSDpMQwwCgYE\nKgMEBgQCAQIxEDAOBgQqAwQFDAZjdXN0b20xGjAYBgNVBAgMESAgcGFkZGVkICI9\nOzw+XCAgMQ4wDAYDVQQDDAUjaGFzaDAeFw0yNjAxMDEwMDAwMDBaFw0zNjAxMDEw\nMDAwMDBaMIGHMSkwJwYDVQQKHiAAUwBvAGMAaQDpAHQA6QAgAEcA6QBuAOkAcgBh\nAGwAZTEOMAwGA1UECxQFVDYxIOkxDDAKBgQqAwQGBAIBAjEQMA4GBCoDBAUMBmN1\nc3RvbTEaMBgGA1UECAwRICBwYWRkZWQgIj07PD5cICAxDjAMBgNVBAMMBSNoYXNo\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGc8wRPp07lYU9I7fRaGGhgUQesKr\n/shF862R3uYmK64h+T4vUqRyIQa+xtfKOUg+GZDfrEswQbUVBfpPocL1YaMjMCEw\nDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAw\nRQIhAO+OrguCSxUwPpdiAZNnqu0JXYelPV9m5TMWMwN9yfwcAiAmNBU9iztW0Ax9\n4g8I+leZlN9iH/ouMN/NC7iD6jQjPA==\n-----END CERTIFICATE-----";
const LEAF: &str = "-----BEGIN CERTIFICATE-----\nMIIBPjCB5aADAgECAgEqMAoGCCqGSM49BAMCMCAxHjAcBgNVBAMMFWNvbGxlY3Rv\nci5leGFtcGxlLm9yZzAeFw0yNjAxMDEwMDAwMDBaFw0zNjAxMDEwMDAwMDBaMCAx\nHjAcBgNVBAMMFWNvbGxlY3Rvci5leGFtcGxlLm9yZzBZMBMGByqGSM49AgEGCCqG\nSM49AwEHA0IABCuY45c7vv9cUTkA+fqnZc9+BgjmwyzlU1ftI+zY2bb9K0FGfD0J\nLIW5ub9fbvGimQYx3URTtgkZIArIufJ9KiOjEDAOMAwGA1UdEwEB/wQCMAAwCgYI\nKoZIzj0EAwIDSAAwRQIgB9bjw7LY0IMnHbAQ+2uNsvyIflw2x8e5R7Lnjd4+oYgC\nIQCW2mqlROlWpMJMvwU0GP0mKFhICxA3/WMogx5xxiP5ig==\n-----END CERTIFICATE-----";
const NO_CONSTRAINTS: &str = "-----BEGIN CERTIFICATE-----\nMIIBMTCB2aADAgECAgEqMAoGCCqGSM49BAMCMBkxFzAVBgNVBAMMDk5vIGNvbnN0\ncmFpbnRzMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowGTEXMBUGA1UE\nAwwOTm8gY29uc3RyYWludHMwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQW1pUG\njZjOH4l8rHqz+IieIU++5hUTl8B7Ko1GtmsnofpuX5XoTY4tyhddLS5ZyNOFPm9M\nH3EQLLFuh6Kb7nmKoxIwEDAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDRwAw\nRAIgA3mBfQbWrAPaYLvfv9janqt5/kUJJh4PC1SfGuzpDTACIAqbDL1bkq2g0hsB\ntGksSgMoLfsTwK3BfKKlOx+dxlcH\n-----END CERTIFICATE-----";
const NO_SIGNING: &str = "-----BEGIN CERTIFICATE-----\nMIIBQTCB6KADAgECAgEqMAoGCCqGSM49BAMCMBgxFjAUBgNVBAMMDVNpZ25zIG5v\ndGhpbmcwHhcNMjYwMTAxMDAwMDAwWhcNMzYwMTAxMDAwMDAwWjAYMRYwFAYDVQQD\nDA1TaWducyBub3RoaW5nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEh+xDY3JO\nNh/2UY0TIMVGVW0XNWbIbfwWvcZpFKsUdix9epAWBs2f6UYhKPVEPJmUcBPlBOLG\nDul2sfdGdi5KvKMjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCB4Aw\nCgYIKoZIzj0EAwIDSAAwRQIgOG6QhbnS9gt22WB4HmEPPTLe+4lXTZSAp6+poP1y\nSNICIQDZHLcOUoNp+aaB0+zRYc8XysboHHcObu83SwiiY3Mr0g==\n-----END CERTIFICATE-----";
const EXPIRED: &str = "-----BEGIN CERTIFICATE-----\nMIIBOzCB4qADAgECAgEqMAoGCCqGSM49BAMCMBUxEzARBgNVBAMMCkV4cGlyZWQg\nQ0EwHhcNMTYwMTAxMDAwMDAwWhcNMjYxMjA4MTAwMDAwWjAVMRMwEQYDVQQDDApF\neHBpcmVkIENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECc65p17/zAa81lvg\ncVIeVeTWlnDRMYcdGAf/7citK1cUQWK/khsmTqgKhuA+sXeXxVxrbB7lnctaAGjF\n4h3AoKMjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZI\nzj0EAwIDSAAwRQIhAKPIKONBsI7gJtggGpxsBzNiulGLNDB9mZwoENkMg+IEAiAo\nZRN8kfJoTVrdnx5hin5HwlTQ+vFqsjnm/ElulRVQDA==\n-----END CERTIFICATE-----";
const NOT_YET: &str = "-----BEGIN CERTIFICATE-----\nMIIBOTCB4KADAgECAgEqMAoGCCqGSM49BAMCMBQxEjAQBgNVBAMMCUZ1dHVyZSBD\nQTAeFw0yNzAxMDEwMDAwMDBaFw0zNjAxMDEwMDAwMDBaMBQxEjAQBgNVBAMMCUZ1\ndHVyZSBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABOQQ/JMG6oeOSZFUUKof\nQueJyBEPEOxR09wxJ6WR3Dv4DoHcnJmWDTI5trT7kaaa70roptb6+90RPOlPkkgE\n76SjIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49\nBAMCA0gAMEUCIQDCE5kbW9NgfOM1w/ciOENvu54gjZN4621NXiJHrRGvuAIgOAge\nUmqlD8Ri604jhjJ13S4EziC7qYBosYp4QrHRrrQ=\n-----END CERTIFICATE-----";
const VERSION_ONE: &str = "-----BEGIN CERTIFICATE-----\nMIIBEjCBugIBATAKBggqhkjOPQQDAjAWMRQwEgYDVQQDDAtWZXJzaW9uIG9uZTAe\nFw0yNjAxMDEwMDAwMDBaFw0zNjAxMDEwMDAwMDBaMBYxFDASBgNVBAMMC1ZlcnNp\nb24gb25lMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE/d0uod3eloYvSsqiI8YI\nWYNZp7Skik5TXggfW5enICYdcmuQ8AOuYvnHFqbvbaavOTQr13CFiZT0wyBjfq1y\nZTAKBggqhkjOPQQDAgNHADBEAiBARuTlIMPY6PAyk84nqAwms35elP+ktv0QAh8G\nnSKU/AIgZhvZ5QQYzkSyThMgillmL+kM5hyuV6aMlBTuTQE5k9k=\n-----END CERTIFICATE-----";
const KEY: &str = "-----BEGIN EC PRIVATE KEY-----\nMCUCAQEEIJkNsghhozr2rmmYIOGM4EG0YRW/DfOJvBExCVLQthjV\n-----END EC PRIVATE KEY-----";

const CASES: &[Case] = &[
    Case {
        name: "root",
        input: "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
            Reading {
                field: "The collector CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
        ],
    },
    Case {
        name: "root, surrounded by text and blank lines",
        input: "Our CA:\r\n\r\n  -----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\r\n\r\nthanks\n",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: The tracker CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
                parse: Refused(
                    "InvalidInputException: The tracker CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: The forge's CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
                parse: Refused(
                    "InvalidInputException: The forge's CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: The collector CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
                parse: Refused(
                    "InvalidInputException: The collector CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
            },
        ],
    },
    Case {
        name: "a chain",
        input: "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIB5zCCAY2gAwIBAgIBKjAKBggqhkjOPQQDAjBxMRcwFQYKCZImiZPyLGQBGRYH\nZXhhbXBsZTETMBEGCgmSJomT8ixkARkWA29yZzEhMAoGA1UECwwDUEtJMBMGA1UE\nAwwMSXNzdWluZyBDQSAxMR4wHAYJKoZIhvcNAQkBFg9wa2lAZXhhbXBsZS5vcmcw\nHhcNMjYwMTAxMDAwMDAwWhcNMzEwNjMwMTIwMDAwWjBxMRcwFQYKCZImiZPyLGQB\nGRYHZXhhbXBsZTETMBEGCgmSJomT8ixkARkWA29yZzEhMAoGA1UECwwDUEtJMBMG\nA1UEAwwMSXNzdWluZyBDQSAxMR4wHAYJKoZIhvcNAQkBFg9wa2lAZXhhbXBsZS5v\ncmcwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARX1/rz2ayJIjJNKLXblyUImBTS\nDD0AGKOkn70gcjZTyDLTwX7XRZSFarWABXYM2NXVNeD+F5o+MqhyfLoJq3HBoxYw\nFDASBgNVHRMBAf8ECDAGAQH/AgEAMAoGCCqGSM49BAMCA0gAMEUCIE9Y75qoW1st\nptMs4ns90ytJdjruPwxAQ7GDo028hjoiAiEA2GBO/VF0hppJbIYcpmFo1O//I+jY\n9JBCmqTV7IJFlt4=\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2031-06-30T12:00:00Z",
                    2,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2031-06-30T12:00:00Z",
                    2,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2031-06-30T12:00:00Z",
                    2,
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2031-06-30T12:00:00Z",
                    2,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2031-06-30T12:00:00Z",
                    2,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2031-06-30T12:00:00Z",
                    2,
                ),
            },
            Reading {
                field: "The collector CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2031-06-30T12:00:00Z",
                    2,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2031-06-30T12:00:00Z",
                    2,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2031-06-30T12:00:00Z",
                    2,
                ),
            },
        ],
    },
    Case {
        name: "the strings",
        input: "-----BEGIN CERTIFICATE-----\nMIICIjCCAcigAwIBAgIBKjAKBggqhkjOPQQDAjCBhzEpMCcGA1UECh4gAFMAbwBj\nAGkA6QB0AOkAIABHAOkAbgDpAHIAYQBsAGUxDjAMBgNVBAsUBVQ2MSDpMQwwCgYE\nKgMEBgQCAQIxEDAOBgQqAwQFDAZjdXN0b20xGjAYBgNVBAgMESAgcGFkZGVkICI9\nOzw+XCAgMQ4wDAYDVQQDDAUjaGFzaDAeFw0yNjAxMDEwMDAwMDBaFw0zNjAxMDEw\nMDAwMDBaMIGHMSkwJwYDVQQKHiAAUwBvAGMAaQDpAHQA6QAgAEcA6QBuAOkAcgBh\nAGwAZTEOMAwGA1UECxQFVDYxIOkxDDAKBgQqAwQGBAIBAjEQMA4GBCoDBAUMBmN1\nc3RvbTEaMBgGA1UECAwRICBwYWRkZWQgIj07PD5cICAxDjAMBgNVBAMMBSNoYXNo\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGc8wRPp07lYU9I7fRaGGhgUQesKr\n/shF862R3uYmK64h+T4vUqRyIQa+xtfKOUg+GZDfrEswQbUVBfpPocL1YaMjMCEw\nDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAw\nRQIhAO+OrguCSxUwPpdiAZNnqu0JXYelPV9m5TMWMwN9yfwcAiAmNBU9iztW0Ax9\n4g8I+leZlN9iH/ouMN/NC7iD6jQjPA==\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Ok(
                    "O=Société Générale,OU=T61 é,1.2.3.4.6=#04020102,1.2.3.4.5=custom,ST=\\ \\ padded \\\"\\=\\;\\<\\>\\\\\\ \\ ,CN=\\#hash",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "O=Société Générale,OU=T61 é,1.2.3.4.6=#04020102,1.2.3.4.5=custom,ST=\\ \\ padded \\\"\\=\\;\\<\\>\\\\\\ \\ ,CN=\\#hash",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "O=Société Générale,OU=T61 é,1.2.3.4.6=#04020102,1.2.3.4.5=custom,ST=\\ \\ padded \\\"\\=\\;\\<\\>\\\\\\ \\ ,CN=\\#hash",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Ok(
                    "O=Société Générale,OU=T61 é,1.2.3.4.6=#04020102,1.2.3.4.5=custom,ST=\\ \\ padded \\\"\\=\\;\\<\\>\\\\\\ \\ ,CN=\\#hash",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "O=Société Générale,OU=T61 é,1.2.3.4.6=#04020102,1.2.3.4.5=custom,ST=\\ \\ padded \\\"\\=\\;\\<\\>\\\\\\ \\ ,CN=\\#hash",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "O=Société Générale,OU=T61 é,1.2.3.4.6=#04020102,1.2.3.4.5=custom,ST=\\ \\ padded \\\"\\=\\;\\<\\>\\\\\\ \\ ,CN=\\#hash",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
            Reading {
                field: "The collector CA",
                read: Ok(
                    "O=Société Générale,OU=T61 é,1.2.3.4.6=#04020102,1.2.3.4.5=custom,ST=\\ \\ padded \\\"\\=\\;\\<\\>\\\\\\ \\ ,CN=\\#hash",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "O=Société Générale,OU=T61 é,1.2.3.4.6=#04020102,1.2.3.4.5=custom,ST=\\ \\ padded \\\"\\=\\;\\<\\>\\\\\\ \\ ,CN=\\#hash",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "O=Société Générale,OU=T61 é,1.2.3.4.6=#04020102,1.2.3.4.5=custom,ST=\\ \\ padded \\\"\\=\\;\\<\\>\\\\\\ \\ ,CN=\\#hash",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
        ],
    },
    Case {
        name: "empty",
        input: "",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused("InvalidInputException: The tracker CA is empty."),
                parse: Refused("InvalidInputException: The tracker CA is empty."),
                pasted: Refused("InvalidInputException: The tracker CA is empty."),
            },
            Reading {
                field: "The forge's CA",
                read: Refused("InvalidInputException: The forge's CA is empty."),
                parse: Refused("InvalidInputException: The forge's CA is empty."),
                pasted: Refused("InvalidInputException: The forge's CA is empty."),
            },
            Reading {
                field: "The collector CA",
                read: Refused("InvalidInputException: The collector CA is empty."),
                parse: Refused("InvalidInputException: The collector CA is empty."),
                pasted: Refused("InvalidInputException: The collector CA is empty."),
            },
        ],
    },
    Case {
        name: "blank",
        input: " \t\n ",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused("InvalidInputException: The tracker CA is empty."),
                parse: Refused("InvalidInputException: The tracker CA is empty."),
                pasted: Refused("InvalidInputException: The tracker CA is empty."),
            },
            Reading {
                field: "The forge's CA",
                read: Refused("InvalidInputException: The forge's CA is empty."),
                parse: Refused("InvalidInputException: The forge's CA is empty."),
                pasted: Refused("InvalidInputException: The forge's CA is empty."),
            },
            Reading {
                field: "The collector CA",
                read: Refused("InvalidInputException: The collector CA is empty."),
                parse: Refused("InvalidInputException: The collector CA is empty."),
                pasted: Refused("InvalidInputException: The collector CA is empty."),
            },
        ],
    },
    Case {
        name: "no certificate",
        input: "hello",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: The tracker CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
                parse: Refused(
                    "InvalidInputException: The tracker CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: The forge's CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
                parse: Refused(
                    "InvalidInputException: The forge's CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: The collector CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
                parse: Refused(
                    "InvalidInputException: The collector CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA holds no certificate. Paste it in PEM form, -----BEGIN CERTIFICATE----- included.",
                ),
            },
        ],
    },
    Case {
        name: "a damaged body",
        input: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: The tracker CA is not a readable PEM certificate.",
                ),
                parse: Refused(
                    "InvalidInputException: The tracker CA is not a readable PEM certificate.",
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA is not a readable PEM certificate.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: The forge's CA is not a readable PEM certificate.",
                ),
                parse: Refused(
                    "InvalidInputException: The forge's CA is not a readable PEM certificate.",
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA is not a readable PEM certificate.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: The collector CA is not a readable PEM certificate.",
                ),
                parse: Refused(
                    "InvalidInputException: The collector CA is not a readable PEM certificate.",
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA is not a readable PEM certificate.",
                ),
            },
        ],
    },
    Case {
        name: "no end",
        input: "-----BEGIN CERTIFICATE-----\nAAAA\n",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: The tracker CA is not a readable PEM certificate.",
                ),
                parse: Refused(
                    "InvalidInputException: The tracker CA is not a readable PEM certificate.",
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA is not a readable PEM certificate.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: The forge's CA is not a readable PEM certificate.",
                ),
                parse: Refused(
                    "InvalidInputException: The forge's CA is not a readable PEM certificate.",
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA is not a readable PEM certificate.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: The collector CA is not a readable PEM certificate.",
                ),
                parse: Refused(
                    "InvalidInputException: The collector CA is not a readable PEM certificate.",
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA is not a readable PEM certificate.",
                ),
            },
        ],
    },
    Case {
        name: "a private key",
        input: "-----BEGIN EC PRIVATE KEY-----\nMCUCAQEEIJkNsghhozr2rmmYIOGM4EG0YRW/DfOJvBExCVLQthjV\n-----END EC PRIVATE KEY-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: The tracker CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
                parse: Refused(
                    "InvalidInputException: The tracker CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: The forge's CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
                parse: Refused(
                    "InvalidInputException: The forge's CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: The collector CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
                parse: Refused(
                    "InvalidInputException: The collector CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
            },
        ],
    },
    Case {
        name: "a root then a key",
        input: "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN EC PRIVATE KEY-----\nMCUCAQEEIJkNsghhozr2rmmYIOGM4EG0YRW/DfOJvBExCVLQthjV\n-----END EC PRIVATE KEY-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: The tracker CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
                parse: Refused(
                    "InvalidInputException: The tracker CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: The forge's CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
                parse: Refused(
                    "InvalidInputException: The forge's CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: The collector CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
                parse: Refused(
                    "InvalidInputException: The collector CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA holds something other than certificates. Paste the CA's certificate in PEM form (-----BEGIN CERTIFICATE-----); a private key never belongs here.",
                ),
            },
        ],
    },
    Case {
        name: "an unknown type",
        input: "-----BEGIN SOMETHING-----\nAAAA\n-----END SOMETHING-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: The tracker CA is not a readable PEM certificate.",
                ),
                parse: Refused(
                    "InvalidInputException: The tracker CA is not a readable PEM certificate.",
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA is not a readable PEM certificate.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: The forge's CA is not a readable PEM certificate.",
                ),
                parse: Refused(
                    "InvalidInputException: The forge's CA is not a readable PEM certificate.",
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA is not a readable PEM certificate.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: The collector CA is not a readable PEM certificate.",
                ),
                parse: Refused(
                    "InvalidInputException: The collector CA is not a readable PEM certificate.",
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA is not a readable PEM certificate.",
                ),
            },
        ],
    },
    Case {
        name: "a leaf",
        input: "-----BEGIN CERTIFICATE-----\nMIIBPjCB5aADAgECAgEqMAoGCCqGSM49BAMCMCAxHjAcBgNVBAMMFWNvbGxlY3Rv\nci5leGFtcGxlLm9yZzAeFw0yNjAxMDEwMDAwMDBaFw0zNjAxMDEwMDAwMDBaMCAx\nHjAcBgNVBAMMFWNvbGxlY3Rvci5leGFtcGxlLm9yZzBZMBMGByqGSM49AgEGCCqG\nSM49AwEHA0IABCuY45c7vv9cUTkA+fqnZc9+BgjmwyzlU1ftI+zY2bb9K0FGfD0J\nLIW5ub9fbvGimQYx3URTtgkZIArIufJ9KiOjEDAOMAwGA1UdEwEB/wQCMAAwCgYI\nKoZIzj0EAwIDSAAwRQIgB9bjw7LY0IMnHbAQ+2uNsvyIflw2x8e5R7Lnjd4+oYgC\nIQCW2mqlROlWpMJMvwU0GP0mKFhICxA3/WMogx5xxiP5ig==\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: \"CN=collector.example.org\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the tracker's certificate, not the tracker's own.",
                ),
                parse: Refused(
                    "InvalidInputException: \"CN=collector.example.org\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the tracker's certificate, not the tracker's own.",
                ),
                pasted: Refused(
                    "InvalidInputException: \"CN=collector.example.org\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the tracker's certificate, not the tracker's own.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: \"CN=collector.example.org\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the forge's certificate, not the forge's own.",
                ),
                parse: Refused(
                    "InvalidInputException: \"CN=collector.example.org\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the forge's certificate, not the forge's own.",
                ),
                pasted: Refused(
                    "InvalidInputException: \"CN=collector.example.org\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the forge's certificate, not the forge's own.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: \"CN=collector.example.org\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the collector's certificate, not the collector's own.",
                ),
                parse: Refused(
                    "InvalidInputException: \"CN=collector.example.org\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the collector's certificate, not the collector's own.",
                ),
                pasted: Refused(
                    "InvalidInputException: \"CN=collector.example.org\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the collector's certificate, not the collector's own.",
                ),
            },
        ],
    },
    Case {
        name: "no basic constraints",
        input: "-----BEGIN CERTIFICATE-----\nMIIBMTCB2aADAgECAgEqMAoGCCqGSM49BAMCMBkxFzAVBgNVBAMMDk5vIGNvbnN0\ncmFpbnRzMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowGTEXMBUGA1UE\nAwwOTm8gY29uc3RyYWludHMwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQW1pUG\njZjOH4l8rHqz+IieIU++5hUTl8B7Ko1GtmsnofpuX5XoTY4tyhddLS5ZyNOFPm9M\nH3EQLLFuh6Kb7nmKoxIwEDAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDRwAw\nRAIgA3mBfQbWrAPaYLvfv9janqt5/kUJJh4PC1SfGuzpDTACIAqbDL1bkq2g0hsB\ntGksSgMoLfsTwK3BfKKlOx+dxlcH\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: \"CN=No constraints\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the tracker's certificate, not the tracker's own.",
                ),
                parse: Refused(
                    "InvalidInputException: \"CN=No constraints\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the tracker's certificate, not the tracker's own.",
                ),
                pasted: Refused(
                    "InvalidInputException: \"CN=No constraints\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the tracker's certificate, not the tracker's own.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: \"CN=No constraints\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the forge's certificate, not the forge's own.",
                ),
                parse: Refused(
                    "InvalidInputException: \"CN=No constraints\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the forge's certificate, not the forge's own.",
                ),
                pasted: Refused(
                    "InvalidInputException: \"CN=No constraints\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the forge's certificate, not the forge's own.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: \"CN=No constraints\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the collector's certificate, not the collector's own.",
                ),
                parse: Refused(
                    "InvalidInputException: \"CN=No constraints\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the collector's certificate, not the collector's own.",
                ),
                pasted: Refused(
                    "InvalidInputException: \"CN=No constraints\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the collector's certificate, not the collector's own.",
                ),
            },
        ],
    },
    Case {
        name: "a key usage without keyCertSign",
        input: "-----BEGIN CERTIFICATE-----\nMIIBQTCB6KADAgECAgEqMAoGCCqGSM49BAMCMBgxFjAUBgNVBAMMDVNpZ25zIG5v\ndGhpbmcwHhcNMjYwMTAxMDAwMDAwWhcNMzYwMTAxMDAwMDAwWjAYMRYwFAYDVQQD\nDA1TaWducyBub3RoaW5nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEh+xDY3JO\nNh/2UY0TIMVGVW0XNWbIbfwWvcZpFKsUdix9epAWBs2f6UYhKPVEPJmUcBPlBOLG\nDul2sfdGdi5KvKMjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCB4Aw\nCgYIKoZIzj0EAwIDSAAwRQIgOG6QhbnS9gt22WB4HmEPPTLe+4lXTZSAp6+poP1y\nSNICIQDZHLcOUoNp+aaB0+zRYc8XysboHHcObu83SwiiY3Mr0g==\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: \"CN=Signs nothing\" may not sign certificates (its key usage lacks keyCertSign), so it cannot have issued the tracker's.",
                ),
                parse: Refused(
                    "InvalidInputException: \"CN=Signs nothing\" may not sign certificates (its key usage lacks keyCertSign), so it cannot have issued the tracker's.",
                ),
                pasted: Refused(
                    "InvalidInputException: \"CN=Signs nothing\" may not sign certificates (its key usage lacks keyCertSign), so it cannot have issued the tracker's.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: \"CN=Signs nothing\" may not sign certificates (its key usage lacks keyCertSign), so it cannot have issued the forge's.",
                ),
                parse: Refused(
                    "InvalidInputException: \"CN=Signs nothing\" may not sign certificates (its key usage lacks keyCertSign), so it cannot have issued the forge's.",
                ),
                pasted: Refused(
                    "InvalidInputException: \"CN=Signs nothing\" may not sign certificates (its key usage lacks keyCertSign), so it cannot have issued the forge's.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: \"CN=Signs nothing\" may not sign certificates (its key usage lacks keyCertSign), so it cannot have issued the collector's.",
                ),
                parse: Refused(
                    "InvalidInputException: \"CN=Signs nothing\" may not sign certificates (its key usage lacks keyCertSign), so it cannot have issued the collector's.",
                ),
                pasted: Refused(
                    "InvalidInputException: \"CN=Signs nothing\" may not sign certificates (its key usage lacks keyCertSign), so it cannot have issued the collector's.",
                ),
            },
        ],
    },
    Case {
        name: "version one",
        input: "-----BEGIN CERTIFICATE-----\nMIIBEjCBugIBATAKBggqhkjOPQQDAjAWMRQwEgYDVQQDDAtWZXJzaW9uIG9uZTAe\nFw0yNjAxMDEwMDAwMDBaFw0zNjAxMDEwMDAwMDBaMBYxFDASBgNVBAMMC1ZlcnNp\nb24gb25lMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE/d0uod3eloYvSsqiI8YI\nWYNZp7Skik5TXggfW5enICYdcmuQ8AOuYvnHFqbvbaavOTQr13CFiZT0wyBjfq1y\nZTAKBggqhkjOPQQDAgNHADBEAiBARuTlIMPY6PAyk84nqAwms35elP+ktv0QAh8G\nnSKU/AIgZhvZ5QQYzkSyThMgillmL+kM5hyuV6aMlBTuTQE5k9k=\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: \"CN=Version one\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the tracker's certificate, not the tracker's own.",
                ),
                parse: Refused(
                    "InvalidInputException: \"CN=Version one\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the tracker's certificate, not the tracker's own.",
                ),
                pasted: Refused(
                    "InvalidInputException: \"CN=Version one\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the tracker's certificate, not the tracker's own.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: \"CN=Version one\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the forge's certificate, not the forge's own.",
                ),
                parse: Refused(
                    "InvalidInputException: \"CN=Version one\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the forge's certificate, not the forge's own.",
                ),
                pasted: Refused(
                    "InvalidInputException: \"CN=Version one\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the forge's certificate, not the forge's own.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: \"CN=Version one\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the collector's certificate, not the collector's own.",
                ),
                parse: Refused(
                    "InvalidInputException: \"CN=Version one\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the collector's certificate, not the collector's own.",
                ),
                pasted: Refused(
                    "InvalidInputException: \"CN=Version one\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the collector's certificate, not the collector's own.",
                ),
            },
        ],
    },
    Case {
        name: "expired at this instant",
        input: "-----BEGIN CERTIFICATE-----\nMIIBOzCB4qADAgECAgEqMAoGCCqGSM49BAMCMBUxEzARBgNVBAMMCkV4cGlyZWQg\nQ0EwHhcNMTYwMTAxMDAwMDAwWhcNMjYxMjA4MTAwMDAwWjAVMRMwEQYDVQQDDApF\neHBpcmVkIENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECc65p17/zAa81lvg\ncVIeVeTWlnDRMYcdGAf/7citK1cUQWK/khsmTqgKhuA+sXeXxVxrbB7lnctaAGjF\n4h3AoKMjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZI\nzj0EAwIDSAAwRQIhAKPIKONBsI7gJtggGpxsBzNiulGLNDB9mZwoENkMg+IEAiAo\nZRN8kfJoTVrdnx5hin5HwlTQ+vFqsjnm/ElulRVQDA==\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Ok("CN=Expired CA", "2026-12-08T10:00:00Z", 1),
                parse: Refused(
                    "InvalidInputException: The tracker CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.",
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Ok("CN=Expired CA", "2026-12-08T10:00:00Z", 1),
                parse: Refused(
                    "InvalidInputException: The forge's CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.",
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Ok("CN=Expired CA", "2026-12-08T10:00:00Z", 1),
                parse: Refused(
                    "InvalidInputException: The collector CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.",
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.",
                ),
            },
        ],
    },
    Case {
        name: "not yet valid",
        input: "-----BEGIN CERTIFICATE-----\nMIIBOTCB4KADAgECAgEqMAoGCCqGSM49BAMCMBQxEjAQBgNVBAMMCUZ1dHVyZSBD\nQTAeFw0yNzAxMDEwMDAwMDBaFw0zNjAxMDEwMDAwMDBaMBQxEjAQBgNVBAMMCUZ1\ndHVyZSBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABOQQ/JMG6oeOSZFUUKof\nQueJyBEPEOxR09wxJ6WR3Dv4DoHcnJmWDTI5trT7kaaa70roptb6+90RPOlPkkgE\n76SjIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49\nBAMCA0gAMEUCIQDCE5kbW9NgfOM1w/ciOENvu54gjZN4621NXiJHrRGvuAIgOAge\nUmqlD8Ri604jhjJ13S4EziC7qYBosYp4QrHRrrQ=\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Ok("CN=Future CA", "2036-01-01T00:00:00Z", 1),
                parse: Refused(
                    "InvalidInputException: The tracker CA \"CN=Future CA\" is not valid before 2027-01-01T00:00:00Z.",
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA \"CN=Future CA\" is not valid before 2027-01-01T00:00:00Z.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Ok("CN=Future CA", "2036-01-01T00:00:00Z", 1),
                parse: Refused(
                    "InvalidInputException: The forge's CA \"CN=Future CA\" is not valid before 2027-01-01T00:00:00Z.",
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA \"CN=Future CA\" is not valid before 2027-01-01T00:00:00Z.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Ok("CN=Future CA", "2036-01-01T00:00:00Z", 1),
                parse: Refused(
                    "InvalidInputException: The collector CA \"CN=Future CA\" is not valid before 2027-01-01T00:00:00Z.",
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA \"CN=Future CA\" is not valid before 2027-01-01T00:00:00Z.",
                ),
            },
        ],
    },
    Case {
        name: "a root, then an expired one",
        input: "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBOzCB4qADAgECAgEqMAoGCCqGSM49BAMCMBUxEzARBgNVBAMMCkV4cGlyZWQg\nQ0EwHhcNMTYwMTAxMDAwMDAwWhcNMjYxMjA4MTAwMDAwWjAVMRMwEQYDVQQDDApF\neHBpcmVkIENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECc65p17/zAa81lvg\ncVIeVeTWlnDRMYcdGAf/7citK1cUQWK/khsmTqgKhuA+sXeXxVxrbB7lnctaAGjF\n4h3AoKMjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZI\nzj0EAwIDSAAwRQIhAKPIKONBsI7gJtggGpxsBzNiulGLNDB9mZwoENkMg+IEAiAo\nZRN8kfJoTVrdnx5hin5HwlTQ+vFqsjnm/ElulRVQDA==\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2026-12-08T10:00:00Z",
                    2,
                ),
                parse: Refused(
                    "InvalidInputException: The tracker CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.",
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2026-12-08T10:00:00Z",
                    2,
                ),
                parse: Refused(
                    "InvalidInputException: The forge's CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.",
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2026-12-08T10:00:00Z",
                    2,
                ),
                parse: Refused(
                    "InvalidInputException: The collector CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.",
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.",
                ),
            },
        ],
    },
    Case {
        name: "eight",
        input: "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    8,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    8,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    8,
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    8,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    8,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    8,
                ),
            },
            Reading {
                field: "The collector CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    8,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    8,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    8,
                ),
            },
        ],
    },
    Case {
        name: "nine",
        input: "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: The tracker CA holds more than 8 certificates.",
                ),
                parse: Refused(
                    "InvalidInputException: The tracker CA holds more than 8 certificates.",
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA holds more than 8 certificates.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: The forge's CA holds more than 8 certificates.",
                ),
                parse: Refused(
                    "InvalidInputException: The forge's CA holds more than 8 certificates.",
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA holds more than 8 certificates.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: The collector CA holds more than 8 certificates.",
                ),
                parse: Refused(
                    "InvalidInputException: The collector CA holds more than 8 certificates.",
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA holds more than 8 certificates.",
                ),
            },
        ],
    },
    Case {
        name: "a damaged second marker",
        input: "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE----\nMIIB5zCCAY2gAwIBAgIBKjAKBggqhkjOPQQDAjBxMRcwFQYKCZImiZPyLGQBGRYH\nZXhhbXBsZTETMBEGCgmSJomT8ixkARkWA29yZzEhMAoGA1UECwwDUEtJMBMGA1UE\nAwwMSXNzdWluZyBDQSAxMR4wHAYJKoZIhvcNAQkBFg9wa2lAZXhhbXBsZS5vcmcw\nHhcNMjYwMTAxMDAwMDAwWhcNMzEwNjMwMTIwMDAwWjBxMRcwFQYKCZImiZPyLGQB\nGRYHZXhhbXBsZTETMBEGCgmSJomT8ixkARkWA29yZzEhMAoGA1UECwwDUEtJMBMG\nA1UEAwwMSXNzdWluZyBDQSAxMR4wHAYJKoZIhvcNAQkBFg9wa2lAZXhhbXBsZS5v\ncmcwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARX1/rz2ayJIjJNKLXblyUImBTS\nDD0AGKOkn70gcjZTyDLTwX7XRZSFarWABXYM2NXVNeD+F5o+MqhyfLoJq3HBoxYw\nFDASBgNVHRMBAf8ECDAGAQH/AgEAMAoGCCqGSM49BAMCA0gAMEUCIE9Y75qoW1st\nptMs4ns90ytJdjruPwxAQ7GDo028hjoiAiEA2GBO/VF0hppJbIYcpmFo1O//I+jY\n9JBCmqTV7IJFlt4=\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA has a -----BEGIN line that cannot be read, and what follows it would be ignored. Paste each certificate whole, from its -----BEGIN CERTIFICATE----- line to its -----END CERTIFICATE----- line.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA has a -----BEGIN line that cannot be read, and what follows it would be ignored. Paste each certificate whole, from its -----BEGIN CERTIFICATE----- line to its -----END CERTIFICATE----- line.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA has a -----BEGIN line that cannot be read, and what follows it would be ignored. Paste each certificate whole, from its -----BEGIN CERTIFICATE----- line to its -----END CERTIFICATE----- line.",
                ),
            },
        ],
    },
    Case {
        name: "a lower-case second marker",
        input: "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\n-----begin CERTIFICATE-----\nMIIB5zCCAY2gAwIBAgIBKjAKBggqhkjOPQQDAjBxMRcwFQYKCZImiZPyLGQBGRYH\nZXhhbXBsZTETMBEGCgmSJomT8ixkARkWA29yZzEhMAoGA1UECwwDUEtJMBMGA1UE\nAwwMSXNzdWluZyBDQSAxMR4wHAYJKoZIhvcNAQkBFg9wa2lAZXhhbXBsZS5vcmcw\nHhcNMjYwMTAxMDAwMDAwWhcNMzEwNjMwMTIwMDAwWjBxMRcwFQYKCZImiZPyLGQB\nGRYHZXhhbXBsZTETMBEGCgmSJomT8ixkARkWA29yZzEhMAoGA1UECwwDUEtJMBMG\nA1UEAwwMSXNzdWluZyBDQSAxMR4wHAYJKoZIhvcNAQkBFg9wa2lAZXhhbXBsZS5v\ncmcwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARX1/rz2ayJIjJNKLXblyUImBTS\nDD0AGKOkn70gcjZTyDLTwX7XRZSFarWABXYM2NXVNeD+F5o+MqhyfLoJq3HBoxYw\nFDASBgNVHRMBAf8ECDAGAQH/AgEAMAoGCCqGSM49BAMCA0gAMEUCIE9Y75qoW1st\nptMs4ns90ytJdjruPwxAQ7GDo028hjoiAiEA2GBO/VF0hppJbIYcpmFo1O//I+jY\n9JBCmqTV7IJFlt4=\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA has a -----BEGIN line that cannot be read, and what follows it would be ignored. Paste each certificate whole, from its -----BEGIN CERTIFICATE----- line to its -----END CERTIFICATE----- line.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA has a -----BEGIN line that cannot be read, and what follows it would be ignored. Paste each certificate whole, from its -----BEGIN CERTIFICATE----- line to its -----END CERTIFICATE----- line.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA has a -----BEGIN line that cannot be read, and what follows it would be ignored. Paste each certificate whole, from its -----BEGIN CERTIFICATE----- line to its -----END CERTIFICATE----- line.",
                ),
            },
        ],
    },
    Case {
        name: "a header line",
        input: "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
            Reading {
                field: "The collector CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
        ],
    },
    Case {
        name: "trailing spaces on the end line",
        input: "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----   ",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
            Reading {
                field: "The collector CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
        ],
    },
    Case {
        name: "too long",
        input: "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Refused(
                    "InvalidInputException: The tracker CA is 17019 characters long; at most 16384 are accepted.",
                ),
                parse: Refused(
                    "InvalidInputException: The tracker CA is 17019 characters long; at most 16384 are accepted.",
                ),
                pasted: Refused(
                    "InvalidInputException: The tracker CA is 17019 characters long; at most 16384 are accepted.",
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Refused(
                    "InvalidInputException: The forge's CA is 17019 characters long; at most 16384 are accepted.",
                ),
                parse: Refused(
                    "InvalidInputException: The forge's CA is 17019 characters long; at most 16384 are accepted.",
                ),
                pasted: Refused(
                    "InvalidInputException: The forge's CA is 17019 characters long; at most 16384 are accepted.",
                ),
            },
            Reading {
                field: "The collector CA",
                read: Refused(
                    "InvalidInputException: The collector CA is 17019 characters long; at most 16384 are accepted.",
                ),
                parse: Refused(
                    "InvalidInputException: The collector CA is 17019 characters long; at most 16384 are accepted.",
                ),
                pasted: Refused(
                    "InvalidInputException: The collector CA is 17019 characters long; at most 16384 are accepted.",
                ),
            },
        ],
    },
    Case {
        name: "exactly the limit",
        input: "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        readings: [
            Reading {
                field: "The tracker CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
            Reading {
                field: "The forge's CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
            Reading {
                field: "The collector CA",
                read: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                parse: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
                pasted: Ok(
                    "C=BE,O=Acme\\, Inc.,OU=Sec\\+Ops,CN=Acme Root CA",
                    "2036-01-01T00:00:00Z",
                    1,
                ),
            },
        ],
    },
];
