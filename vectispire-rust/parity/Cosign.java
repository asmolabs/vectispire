// The document signing key, both directions (vectispire-crypto/tests/java_parity_cosign.rs):
//
//   java … Cosign.java            — the JVM generates a key as SigningKeyService does, seals its PEM into its row
//                                    with SecretCipher (ENCRYPTION_KEY = base64 of 32 bytes 0x01), seals a record of
//                                    published keys, signs payloads and wraps one in DSSE. Rust reads, opens and
//                                    verifies all of it.
//   java … Cosign.java <file>     — the other way: reads what Rust generated, sealed and signed (the lines
//                                    `cargo test -p vectispire-crypto --test java_parity_cosign -- --ignored
//                                    --nocapture print_rust_vectors` prints), opens it with SecretCipher, parses the
//                                    key with CosignSigner, recomputes the id and the PEM, verifies every signature
//                                    and the DSSE envelope. Prints "OK <what>" per check, "FAIL <what>" otherwise.
//
// ECDSA signatures are randomized on the JVM and deterministic (RFC 6979) in Rust: no signature is compared, each
// is verified by the other side. Compared byte for byte: the key id, the public PEM, the PAE.
//
// **Not JDK only**: CosignSigner and SecretCipher are vectispire-common's own classes, on BouncyCastle as the build
// pins it. Compile, then run:
//
//   R=vectispire-java/vectispire-common/src/main/java; M=~/.m2/repository/org/bouncycastle
//   CP=$M/bcprov-jdk18on/1.80/bcprov-jdk18on-1.80.jar:$M/bcutil-jdk18on/1.80/bcutil-jdk18on-1.80.jar:\
//   $M/bcpkix-jdk18on/1.80/bcpkix-jdk18on-1.80.jar
//   javac -nowarn -proc:none -d /tmp/common -cp $CP -sourcepath $R $R/com/asmolabs/vectispire/common/domain/crypto/*.java
//   java -cp /tmp/common:$CP vectispire-rust/parity/Cosign.java [rust-vectors.txt]
import com.asmolabs.vectispire.common.domain.attestation.DsseEnvelope;
import com.asmolabs.vectispire.common.domain.crypto.CosignSigner;
import com.asmolabs.vectispire.common.domain.crypto.EncryptionKey;
import com.asmolabs.vectispire.common.domain.crypto.SecretCipher;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.*;

public class Cosign {

    static final String KEY_CONTEXT = "internal:document_signing_key";
    static final String RECORD_CONTEXT = "internal:document_signing_keys";
    static final String[] PAYLOADS = {"", "{\"status\": \"passed\", \"scanId\": 42}", "été — ünïcödé ✓", "x".repeat(200)};

    static String rust(String s) {
        StringBuilder out = new StringBuilder("\"");
        s.codePoints().forEach(c -> {
            if (c == '"' || c == '\\') {
                out.append('\\').appendCodePoint(c);
            } else if (c == '\n') {
                out.append("\\n");
            } else if (c < 0x20 || c > 0x7e) {
                out.append(String.format("\\u{%x}", c));
            } else {
                out.appendCodePoint(c);
            }
        });
        return out.append('"').toString();
    }

    static EncryptionKey key() {
        byte[] ones = new byte[32];
        Arrays.fill(ones, (byte) 1);
        return EncryptionKey.derive(Base64.getEncoder().encodeToString(ones));
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 1) {
            verifyRust(Path.of(args[0]));
            return;
        }
        SecretCipher cipher = new SecretCipher();
        KeyPair pair = CosignSigner.generateKeyPair();
        String privatePem = CosignSigner.toPem(pair.getPrivate());
        PublicKey derived = CosignSigner.derivePublicKey(CosignSigner.parsePrivateKey(privatePem));
        String keyId = CosignSigner.computeKeyId(derived);
        System.out.println("// JVM: CosignSigner.generateKeyPair, toPem, derivePublicKey, computeKeyId");
        System.out.println("pub const JVM_PRIVATE_PEM: &str = " + rust(privatePem) + ";");
        System.out.println("pub const JVM_PUBLIC_PEM: &str = " + rust(CosignSigner.toPem(derived)) + ";");
        System.out.println("pub const JVM_KEY_ID: &str = " + rust(keyId) + ";");
        System.out.println("pub const JVM_PUBLIC_DER_BASE64: &str = "
                + rust(Base64.getEncoder().encodeToString(derived.getEncoded())) + ";");
        System.out.println("// SecretCipher.encrypt(key 0x01…, the PEM, \"" + KEY_CONTEXT + "\"): t_setting's "
                + "internal.document_signing_key as a Java control plane stored it");
        System.out.println("pub const JVM_SEALED_KEY: &str = " + rust(cipher.encrypt(key(), privatePem, KEY_CONTEXT)) + ";");
        String record = keyId + ";2026-01-02T03:04:05.123456Z;-;" + Base64.getEncoder().encodeToString(derived.getEncoded());
        System.out.println("pub const JVM_RECORD: &str = " + rust(record) + ";");
        System.out.println("pub const JVM_SEALED_RECORD: &str = " + rust(cipher.encrypt(key(), record, RECORD_CONTEXT)) + ";");
        System.out.println("// CosignSigner.sign over each payload, twice: the JVM's signatures are randomized");
        System.out.println("pub const JVM_SIGNATURES: &[(&str, &str)] = &[");
        for (String payload : PAYLOADS) {
            for (int i = 0; i < 2; i++) {
                System.out.println("    (" + rust(payload) + ", "
                        + rust(CosignSigner.sign(payload.getBytes(StandardCharsets.UTF_8), pair.getPrivate())) + "),");
            }
        }
        System.out.println("];");
        DsseEnvelope envelope = CosignSigner.wrapAndSignDsse("application/vnd.in-toto+json",
                "{\"_type\":\"x\"}".getBytes(StandardCharsets.UTF_8), pair.getPrivate(), keyId);
        System.out.println("// CosignSigner.wrapAndSignDsse(\"application/vnd.in-toto+json\", {\"_type\":\"x\"})");
        System.out.println("pub const JVM_DSSE: (&str, &str, &str, &str) = (" + rust(envelope.payloadType()) + ", "
                + rust(envelope.payload()) + ", " + rust(envelope.signatures().getFirst().keyid()) + ", "
                + rust(envelope.signatures().getFirst().sig()) + ");");
        System.out.println("// CosignSigner.preAuthenticationEncoding, hex");
        System.out.println("pub const JVM_PAE: &[(&str, &str, &str)] = &[");
        for (String[] pae : new String[][] {{"application/vnd.in-toto+json", "{}"}, {"t", ""}, {"é", "ü"}}) {
            System.out.println("    (" + rust(pae[0]) + ", " + rust(pae[1]) + ", " + rust(HexFormat.of().formatHex(
                    CosignSigner.preAuthenticationEncoding(pae[0], pae[1].getBytes(StandardCharsets.UTF_8)))) + "),");
        }
        System.out.println("];");
    }

    /** Lines `NAME value`, the value Rust-escaped as printed by the Rust test (only \n and \\ escaped). */
    static Map<String, List<String>> read(Path file) throws Exception {
        Map<String, List<String>> values = new LinkedHashMap<>();
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            int space = line.indexOf(' ');
            if (space < 0) {
                continue;
            }
            String value = line.substring(space + 1).replace("\\n", "\n").replace("\\\\", "\\");
            values.computeIfAbsent(line.substring(0, space), k -> new ArrayList<>()).add(value);
        }
        return values;
    }

    static int failures = 0;

    static void check(boolean ok, String what) {
        System.out.println((ok ? "OK " : "FAIL ") + what);
        if (!ok) {
            failures++;
        }
    }

    static void verifyRust(Path file) throws Exception {
        Map<String, List<String>> v = read(file);
        SecretCipher cipher = new SecretCipher();
        String pem = cipher.decrypt(key(), v.get("SEALED_KEY").getFirst(), KEY_CONTEXT).orElse(null);
        check(pem != null, "SecretCipher opens the key Rust sealed into internal.document_signing_key");
        check(pem != null && pem.equals(v.get("PRIVATE_PEM").getFirst()), "and it is the PEM Rust wrote");
        PrivateKey privateKey = CosignSigner.parsePrivateKey(pem);
        PublicKey derived = CosignSigner.derivePublicKey(privateKey);
        check(CosignSigner.computeKeyId(derived).equals(v.get("KEY_ID").getFirst()), "computeKeyId equals Rust's key id");
        check(CosignSigner.toPem(derived).equals(v.get("PUBLIC_PEM").getFirst()), "toPem(public) equals Rust's public PEM");
        PublicKey published = CosignSigner.parsePublicKey(v.get("PUBLIC_PEM").getFirst());
        check(Arrays.equals(published.getEncoded(), derived.getEncoded()), "parsePublicKey reads Rust's public PEM");
        String record = cipher.decrypt(key(), v.get("SEALED_RECORD").getFirst(), RECORD_CONTEXT).orElse(null);
        check(record != null && record.equals(v.get("RECORD").getFirst()), "the record Rust sealed opens to its lines");
        List<String> signed = v.get("SIGNED");
        for (String entry : signed) {
            int tab = entry.indexOf('\t');
            String payload = entry.substring(0, tab);
            String signature = entry.substring(tab + 1);
            check(CosignSigner.verify(payload.getBytes(StandardCharsets.UTF_8), signature, published),
                    "CosignSigner.verify accepts Rust's signature over " + payload.length() + " chars");
            check(!CosignSigner.verify((payload + "!").getBytes(StandardCharsets.UTF_8), signature, published),
                    "and refuses it over another payload");
        }
        String[] dsse = v.get("DSSE").getFirst().split("\t");
        DsseEnvelope envelope = new DsseEnvelope(dsse[0], dsse[1], List.of(new DsseEnvelope.SignatureEntry(dsse[2], dsse[3])));
        check(CosignSigner.verifyDsse(envelope, published), "CosignSigner.verifyDsse accepts Rust's envelope");
        check(dsse[2].equals(v.get("KEY_ID").getFirst()), "the envelope names the key by its id");
        System.out.println(failures == 0 ? "ALL OK" : failures + " FAILED");
        if (failures > 0) {
            System.exit(1);
        }
    }
}
