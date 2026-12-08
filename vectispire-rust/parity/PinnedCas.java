// Golden vectors for a pinned certificate authority (`PinnedCa`): the bundles a person pastes for a tracker, a
// forge or a SIEM collector, read by vectispire-common's own `PinnedCa` — BouncyCastle's PEM reader, its X.500
// names written by `BCStyle`, its basic constraints and key usage — and what it answers: the subject, the earliest
// expiry, the number of certificates, or the refusal's sentence.
//
// **Not JDK only**: `PinnedCa` is compiled from the sources of this commit, on the BouncyCastle the build pins. The
// certificates are made here too, with BouncyCastle's builder, so every name, string type and extension below is
// what a real CA would carry; the keys are fresh at each run, so the PEMs change with every regeneration and the
// whole output is pasted at once.
//
//   R=vectispire-java/vectispire-common/src/main/java; M=~/.m2/repository
//   CP=$M/org/bouncycastle/bcprov-jdk18on/1.80/bcprov-jdk18on-1.80.jar:$M/org/bouncycastle/bcutil-jdk18on/1.80/bcutil-jdk18on-1.80.jar:\
//   $M/org/bouncycastle/bcpkix-jdk18on/1.80/bcpkix-jdk18on-1.80.jar
//   javac -nowarn -proc:none -d /tmp/pinned -cp $CP -sourcepath $R $R/com/asmolabs/vectispire/common/domain/net/PinnedCa.java
//   java -cp /tmp/pinned:$CP vectispire-rust/parity/PinnedCas.java
//
// Output: Rust constants and cases to paste into vectispire-domain/tests/java_parity_pinned_ca.rs.
import com.asmolabs.vectispire.common.domain.net.PinnedCa;
import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x500.*;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v1CertificateBuilder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

public class PinnedCas {

    static final Instant NOW = Instant.parse("2026-12-08T10:00:00Z");

    static KeyPair key() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    static String pem(Object object) throws Exception {
        StringWriter out = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(out)) {
            writer.writeObject(object);
        }
        return out.toString().trim();
    }

    /** A certificate; `constraints` null for none, `usage` null for none. */
    static String certificate(X500Name subject, Instant from, Instant until, BasicConstraints constraints,
            KeyUsage usage) throws Exception {
        KeyPair pair = key();
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(subject, BigInteger.valueOf(42),
                Date.from(from), Date.from(until), subject,
                SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded()));
        if (constraints != null) {
            builder.addExtension(Extension.basicConstraints, true, constraints);
        }
        if (usage != null) {
            builder.addExtension(Extension.keyUsage, true, usage);
        }
        X509CertificateHolder holder = builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate()));
        return pem(holder);
    }

    static String version1(X500Name subject) throws Exception {
        KeyPair pair = key();
        X509CertificateHolder holder = new X509v1CertificateBuilder(subject, BigInteger.ONE,
                Date.from(Instant.parse("2026-01-01T00:00:00Z")), Date.from(Instant.parse("2036-01-01T00:00:00Z")), subject,
                SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded()))
                .build(new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate()));
        return pem(holder);
    }

    static final BasicConstraints CA = new BasicConstraints(true);
    static final KeyUsage SIGNS = new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign);
    static final Instant FROM = Instant.parse("2026-01-01T00:00:00Z");
    static final Instant UNTIL = Instant.parse("2036-01-01T00:00:00.000Z");

    static String rust(String value) {
        StringBuilder out = new StringBuilder("\"");
        value.codePoints().forEach(c -> {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20 || c == 0x7f) out.append(String.format("\\u{%x}", c));
                    else out.appendCodePoint(c);
                }
            }
        });
        return out.append('"').toString();
    }

    static final PinnedCa.Subject[] FIELDS = {
        new PinnedCa.Subject("The tracker CA", "the tracker"),
        new PinnedCa.Subject("The forge's CA", "the forge"),
        new PinnedCa.Subject("The collector CA", "the collector"),
    };

    /** One reading: `Ok(subject, notAfter, count)` or `Refused(sentence)`. */
    static String outcome(java.util.function.Supplier<PinnedCa> reading) {
        try {
            PinnedCa ca = reading.get();
            return "Ok(" + rust(ca.subject()) + ", " + rust(ca.notAfter().toString()) + ", " + ca.anchors().size() + ")";
        } catch (RuntimeException refused) {
            return "Refused(" + rust(refused.getClass().getSimpleName() + ": " + refused.getMessage()) + ")";
        }
    }

    public static void main(String[] args) throws Exception {
        Map<String, String> pems = new LinkedHashMap<>();
        pems.put("ROOT", certificate(new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.C, "BE").addRDN(BCStyle.O, "Acme, Inc.").addRDN(BCStyle.OU, "Sec+Ops")
                .addRDN(BCStyle.CN, "Acme Root CA").build(), FROM, UNTIL, CA, SIGNS));
        pems.put("INTERMEDIATE", certificate(new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.DC, "example").addRDN(BCStyle.DC, "org")
                .addMultiValuedRDN(new ASN1ObjectIdentifier[] {BCStyle.CN, BCStyle.OU}, new String[] {"Issuing CA 1", "PKI"})
                .addRDN(BCStyle.EmailAddress, "pki@example.org").build(),
                FROM, Instant.parse("2031-06-30T12:00:00Z"), new BasicConstraints(0), null));
        // The string types a name may carry, an attribute BCStyle has no symbol for, and the escapes.
        pems.put("STRINGS", certificate(new X500Name(new RDN[] {
            new RDN(new AttributeTypeAndValue(BCStyle.O, new DERBMPString("Société Générale"))),
            new RDN(new AttributeTypeAndValue(BCStyle.OU, new DERT61String("T61 é"))),
            // Not a string: written as `#` and its DER in hex. (A UniversalString or a GraphicString would be too, by
            // BouncyCastle; the `der` crate does not decode those two tags, and the Rust side refuses such a name as
            // unreadable — a difference written down in ARCHITECTURE.md.)
            new RDN(new AttributeTypeAndValue(new ASN1ObjectIdentifier("1.2.3.4.6"), new DEROctetString(new byte[] {1, 2}))),
            new RDN(new AttributeTypeAndValue(new ASN1ObjectIdentifier("1.2.3.4.5"), new DERUTF8String("custom"))),
            new RDN(new AttributeTypeAndValue(BCStyle.ST, new DERUTF8String("  padded \"=;<>\\  "))),
            new RDN(new AttributeTypeAndValue(BCStyle.CN, new DERUTF8String("#hash"))),
        }), FROM, UNTIL, CA, SIGNS));
        pems.put("LEAF", certificate(new X500Name("CN=collector.example.org"), FROM, UNTIL, new BasicConstraints(false), null));
        pems.put("NO_CONSTRAINTS", certificate(new X500Name("CN=No constraints"), FROM, UNTIL, null, SIGNS));
        pems.put("NO_SIGNING", certificate(new X500Name("CN=Signs nothing"), FROM, UNTIL, CA,
                new KeyUsage(KeyUsage.digitalSignature)));
        pems.put("EXPIRED", certificate(new X500Name("CN=Expired CA"), Instant.parse("2016-01-01T00:00:00Z"),
                Instant.parse("2026-12-08T10:00:00Z"), CA, SIGNS));
        pems.put("NOT_YET", certificate(new X500Name("CN=Future CA"), Instant.parse("2027-01-01T00:00:00Z"), UNTIL, CA, SIGNS));
        pems.put("VERSION_ONE", version1(new X500Name("CN=Version one")));
        pems.put("KEY", pem(key().getPrivate()));

        for (Map.Entry<String, String> entry : pems.entrySet()) {
            System.out.println("pub const " + entry.getKey() + ": &str = " + rust(entry.getValue()) + ";");
        }
        System.out.println();

        String root = pems.get("ROOT");
        String intermediate = pems.get("INTERMEDIATE");
        String nine = String.join("\n", Collections.nCopies(9, root));
        String eight = String.join("\n", Collections.nCopies(8, root));
        String damaged = root + "\n" + intermediate.replace("-----BEGIN CERTIFICATE-----", "-----BEGIN CERTIFICATE----");
        Map<String, String> inputs = new LinkedHashMap<>();
        inputs.put("root", root);
        inputs.put("root, surrounded by text and blank lines", "Our CA:\r\n\r\n  " + root + "\r\n\r\nthanks\n");
        inputs.put("a chain", root + "\n" + intermediate);
        inputs.put("the strings", pems.get("STRINGS"));
        inputs.put("empty", "");
        inputs.put("blank", " \t\n ");
        inputs.put("no certificate", "hello");
        inputs.put("a damaged body", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----");
        inputs.put("no end", "-----BEGIN CERTIFICATE-----\nAAAA\n");
        inputs.put("a private key", pems.get("KEY"));
        inputs.put("a root then a key", root + "\n" + pems.get("KEY"));
        inputs.put("an unknown type", "-----BEGIN SOMETHING-----\nAAAA\n-----END SOMETHING-----");
        inputs.put("a leaf", pems.get("LEAF"));
        inputs.put("no basic constraints", pems.get("NO_CONSTRAINTS"));
        inputs.put("a key usage without keyCertSign", pems.get("NO_SIGNING"));
        inputs.put("version one", pems.get("VERSION_ONE"));
        inputs.put("expired at this instant", pems.get("EXPIRED"));
        inputs.put("not yet valid", pems.get("NOT_YET"));
        inputs.put("a root, then an expired one", root + "\n" + pems.get("EXPIRED"));
        inputs.put("eight", eight);
        inputs.put("nine", nine);
        inputs.put("a damaged second marker", damaged);
        inputs.put("a lower-case second marker", root + "\n" + intermediate.replace("-----BEGIN", "-----begin"));
        inputs.put("a header line", root.replace("-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n"));
        inputs.put("trailing spaces on the end line", root.replace("-----END CERTIFICATE-----", "-----END CERTIFICATE-----   "));
        inputs.put("too long", root + "\n" + "x".repeat(PinnedCa.MAX_LENGTH));
        inputs.put("exactly the limit", root + "\n" + "x".repeat(PinnedCa.MAX_LENGTH - root.length() - 1));

        System.out.println("pub const CASES: &[Case] = &[");
        for (Map.Entry<String, String> entry : inputs.entrySet()) {
            String pem = entry.getValue();
            System.out.println("    Case {");
            System.out.println("        name: " + rust(entry.getKey()) + ",");
            System.out.println("        input: " + rust(pem) + ",");
            System.out.println("        readings: [");
            for (PinnedCa.Subject field : FIELDS) {
                System.out.println("            Reading {");
                System.out.println("                field: " + rust(field.field()) + ",");
                System.out.println("                read: " + outcome(() -> PinnedCa.read(pem, field)) + ",");
                System.out.println("                parse: " + outcome(() -> PinnedCa.parse(pem, NOW, field)) + ",");
                System.out.println("                pasted: " + outcome(() -> PinnedCa.parsePasted(pem, NOW, field)) + ",");
                System.out.println("            },");
            }
            System.out.println("        ],");
            System.out.println("    },");
        }
        System.out.println("];");
    }
}
