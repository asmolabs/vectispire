// Golden vectors for the sealed envelope and the sealing key's attestation, from the JDK's own X25519,
// HKDF-SHA256, AES-GCM and Ed25519 — the standards BouncyCastle implements for the Java control plane
// (SealedEnvelope, SealingKeyAttestation). Fixed keys and nonce, so the envelope is deterministic.
// Regenerate: java parity/Sealing.java
import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.util.*;

public class Sealing {
    static final byte[] SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b656e032100");

    static byte[] filled(int n, int v) { byte[] b = new byte[n]; Arrays.fill(b, (byte) v); return b; }
    static byte[] concat(byte[]... parts) {
        int n = 0; for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n]; int i = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, out, i, p.length); i += p.length; }
        return out;
    }
    static byte[] sha256(byte[]... parts) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (byte[] p : parts) md.update(p);
        return md.digest();
    }
    static PrivateKey xPrivate(byte[] scalar) throws Exception {
        return KeyFactory.getInstance("XDH").generatePrivate(new XECPrivateKeySpec(NamedParameterSpec.X25519, scalar));
    }
    static PublicKey xPublic(byte[] u) throws Exception {
        byte[] be = u.clone(); for (int i = 0; i < be.length / 2; i++) { byte t = be[i]; be[i] = be[be.length - 1 - i]; be[be.length - 1 - i] = t; }
        return KeyFactory.getInstance("XDH").generatePublic(new XECPublicKeySpec(NamedParameterSpec.X25519, new BigInteger(1, be)));
    }
    static byte[] agree(byte[] scalar, byte[] u) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("XDH");
        ka.init(xPrivate(scalar)); ka.doPhase(xPublic(u), true);
        return ka.generateSecret();
    }
    /** The public half, as the u-coordinate: the scalar times the base point 9. */
    static byte[] publicOf(byte[] scalar) throws Exception {
        byte[] nine = new byte[32]; nine[0] = 9;
        return agree(scalar, nine);
    }
    static String lengthPrefixed(String part) { return part == null ? "-;" : part.length() + ":" + part + ";"; }

    static String seal(byte[] recipientSpki, byte[] ephemeralScalar, byte[] nonce, String plain, String context) throws Exception {
        byte[] ephemeralSpki = concat(SPKI_PREFIX, publicOf(ephemeralScalar));
        byte[] shared = agree(ephemeralScalar, Arrays.copyOfRange(recipientSpki, 12, 44));
        byte[] salt = sha256(ephemeralSpki, recipientSpki);
        KDF hkdf = KDF.getInstance("HKDF-SHA256");
        byte[] key = hkdf.deriveData(HKDFParameterSpec.ofExtract().addIKM(shared).addSalt(salt)
                .thenExpand("vectispire:sealed-envelope:v2".getBytes(StandardCharsets.UTF_8), 32));
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        gcm.updateAAD(concat(ephemeralSpki, context.getBytes(StandardCharsets.UTF_8)));
        byte[] body = gcm.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        return "sealed:v2:" + Base64.getEncoder().encodeToString(concat(ephemeralSpki, nonce, body));
    }

    static String signSealingKey(String context, byte[] seed, String agentId, long generation, byte[] sealingSpki) throws Exception {
        byte[] sep = {0};
        byte[] message = sha256(context.getBytes(StandardCharsets.UTF_8), sep, agentId.getBytes(StandardCharsets.UTF_8), sep,
                Long.toString(generation).getBytes(StandardCharsets.UTF_8), sep, sha256(sealingSpki));
        PrivateKey priv = KeyFactory.getInstance("Ed25519").generatePrivate(new EdECPrivateKeySpec(NamedParameterSpec.ED25519, seed));
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(priv); signer.update(message);
        return Base64.getEncoder().encodeToString(signer.sign());
    }

    public static void main(String[] a) throws Exception {
        byte[] recipientScalar = filled(32, 0x09);
        byte[] recipientSpki = concat(SPKI_PREFIX, publicOf(recipientScalar));
        System.out.println("RECIPIENT_PUBLIC " + Base64.getEncoder().encodeToString(recipientSpki));
        byte[] ephemeral = filled(32, 0x05);
        byte[] nonce = filled(12, 0x01);
        String[][] cases = {
            {"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----\n", "deployment-key"},
            {"glpat-é中文token", "https-token:" + lengthPrefixed("gitlab.example.org") + lengthPrefixed("oauth2")},
            {"ghp_token", "https-token:" + lengthPrefixed("github.com") + lengthPrefixed(null)},
            {"x", "https-token:" + lengthPrefixed("hôst.example") + lengthPrefixed("ü𝔘ser")},
        };
        for (String[] c : cases) {
            System.out.println("CONTEXT " + c[1]);
            System.out.println("SEALED " + seal(recipientSpki, ephemeral, nonce, c[0], c[1]));
        }
        byte[] seed = filled(32, 7);
        for (String context : new String[]{"vectispire:agent-sealing-key:v2", "vectispire:agent-sealing-key:v1"})
            System.out.println("SEALING_KEY_SIGNATURE " + context + " "
                    + signSealingKey(context, seed, "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0001", 1767225600000L, recipientSpki));
    }
}
