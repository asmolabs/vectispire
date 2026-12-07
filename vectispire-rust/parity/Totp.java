// Golden values for the second factor, from the JDK: `Totp` (vectispire-common) copied below with its
// logic unchanged — RFC 6238 over the JDK's HmacSHA1, its lenient Base32, `URLEncoder` for the otpauth
// URI — and `SecretCipher.encrypt` as `TotpService` calls it, sealing a TOTP secret and the backup codes
// under `user:totp_secret:<id>` and `user:backup_codes:<id>` (key all ones, nonce 0..11).
// Regenerate: java parity/Totp.java
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.OptionalLong;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class Totp {

    private static final String HMAC_ALGO = "HmacSHA1";
    private static final int TIME_STEP_SECONDS = 30;
    private static final int CODE_DIGITS = 6;
    private static final int DIGIT_MODULO = 1_000_000;
    private static final String BASE32_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    static String qrCodeUri(String username, String secret, String issuer) {
        String encodedIssuer = URLEncoder.encode(issuer, StandardCharsets.UTF_8);
        String encodedUser = URLEncoder.encode(username, StandardCharsets.UTF_8);
        return "otpauth://totp/" + encodedIssuer + ":" + encodedUser
                + "?secret=" + secret
                + "&issuer=" + encodedIssuer
                + "&algorithm=SHA1&digits=6&period=30";
    }

    static String generateCode(String secret, Instant instant) {
        long timeStep = instant.getEpochSecond() / TIME_STEP_SECONDS;
        return codeForStep(decodeBase32(secret), timeStep);
    }

    static OptionalLong matchingStep(String secret, String submittedCode, Instant instant) {
        if (secret == null || submittedCode == null || submittedCode.trim().length() != CODE_DIGITS) {
            return OptionalLong.empty();
        }
        byte[] key = decodeBase32(secret);
        if (key.length == 0) {
            return OptionalLong.empty();
        }
        String cleaned = submittedCode.trim();
        long currentStep = instant.getEpochSecond() / TIME_STEP_SECONDS;
        for (long step = currentStep - 1; step <= currentStep + 1; step++) {
            if (cleaned.equals(codeForStep(key, step))) {
                return OptionalLong.of(step);
            }
        }
        return OptionalLong.empty();
    }

    static String codeForStep(byte[] key, long step) {
        byte[] data = ByteBuffer.allocate(8).putLong(step).array();
        try {
            Mac mac = Mac.getInstance(HMAC_ALGO);
            mac.init(new SecretKeySpec(key, HMAC_ALGO));
            byte[] hash = mac.doFinal(data);
            int offset = hash[hash.length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);
            int otp = binary % DIGIT_MODULO;
            return String.format("%06d", otp);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to calculate HMAC-SHA1", e);
        }
    }

    static String encodeBase32(byte[] data) {
        StringBuilder result = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0;
        int bitsLeft = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                bitsLeft -= 5;
                result.append(BASE32_CHARS.charAt((buffer >> bitsLeft) & 0x1F));
            }
        }
        if (bitsLeft > 0) {
            buffer <<= (5 - bitsLeft);
            result.append(BASE32_CHARS.charAt(buffer & 0x1F));
        }
        return result.toString();
    }

    static byte[] decodeBase32(String base32) {
        String clean = base32.toUpperCase(Locale.ROOT).replaceAll("[^A-Z2-7]", "");
        ByteBuffer buffer = ByteBuffer.allocate((clean.length() * 5) / 8);
        int cur = 0;
        int bitsLeft = 0;
        for (char c : clean.toCharArray()) {
            int val = BASE32_CHARS.indexOf(c);
            if (val < 0) continue;
            cur = (cur << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                bitsLeft -= 8;
                buffer.put((byte) ((cur >> bitsLeft) & 0xFF));
            }
        }
        return buffer.array();
    }

    // ---- printing: every text as a Rust string literal, non-ASCII escaped as Rust writes it.
    static String q(String s) {
        if (s == null) return "-";
        StringBuilder b = new StringBuilder("\"");
        s.codePoints().forEach(cp -> {
            if (cp == '"' || cp == '\\') b.append('\\').appendCodePoint(cp);
            else if (cp >= 0x20 && cp < 0x7f) b.appendCodePoint(cp);
            else b.append(String.format("\\u{%x}", cp));
        });
        return b.append('"').toString();
    }

    static String hex(byte[] bytes) {
        StringBuilder s = new StringBuilder();
        for (byte x : bytes) s.append(String.format("%02x", x));
        return s.toString();
    }

    public static void main(String[] args) throws Exception {
        // RFC 6238's SHA-1 seed, "12345678901234567890", in Base32 — and the same written as people paste it.
        String rfc = encodeBase32("12345678901234567890".getBytes(StandardCharsets.US_ASCII));
        String[] secrets = {
            rfc, rfc.toLowerCase(Locale.ROOT), "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq", "JBSWY3DPEHPK3PXP",
            "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "A", "AB", "ABCDEFGH", "MZXW6===", "ﬀ", "ß",
            "ıııııııı", "été", "",
        };
        long[] instants = {59L, 1111111109L, 1111111111L, 1234567890L, 2000000000L, 20000000000L, 1780315200L, 29L, 30L};
        for (String secret : secrets) {
            System.out.println("DECODE " + q(secret) + " " + hex(decodeBase32(secret)));
            if (decodeBase32(secret).length == 0) continue;
            for (long at : instants) {
                System.out.println("CODE " + q(secret) + " " + at + " " + generateCode(secret, Instant.ofEpochSecond(at)));
            }
        }
        // The window and the code's reading: the code of the step before, the step after, two away; a
        // code with spaces around it, inside it, in other digits, of another length.
        long at = 1780315200L;
        String now = generateCode(rfc, Instant.ofEpochSecond(at));
        String before = generateCode(rfc, Instant.ofEpochSecond(at - 30));
        String after = generateCode(rfc, Instant.ofEpochSecond(at + 30));
        String far = generateCode(rfc, Instant.ofEpochSecond(at + 60));
        String[] codes = {
            now, before, after, far, " " + now + " ", "\t" + now + "\n", now.substring(0, 3) + " " + now.substring(3),
            now + "0", now.substring(1), "", "      ", "١٢٣٤٥٦", " " + now,
        };
        for (String code : codes) {
            OptionalLong step = matchingStep(rfc, code, Instant.ofEpochSecond(at));
            System.out.println("MATCH " + q(rfc) + " " + q(code) + " " + at + " "
                    + (step.isPresent() ? Long.toString(step.getAsLong()) : "-"));
        }
        for (long edge : new long[] {at + 29, at + 30, at - 1, at - 31}) {
            OptionalLong step = matchingStep(rfc, now, Instant.ofEpochSecond(edge));
            System.out.println("MATCH " + q(rfc) + " " + q(now) + " " + edge + " "
                    + (step.isPresent() ? Long.toString(step.getAsLong()) : "-"));
        }
        System.out.println("ENCODE " + hex(new byte[0]) + " " + q(encodeBase32(new byte[0])));
        for (String plain : new String[] {"f", "fo", "foo", "foob", "fooba", "foobar"}) {
            byte[] raw = plain.getBytes(StandardCharsets.US_ASCII);
            System.out.println("ENCODE " + hex(raw) + " " + q(encodeBase32(raw)));
        }
        byte[] twenty = new byte[20];
        for (int i = 0; i < 20; i++) twenty[i] = (byte) (i * 13 + 250);
        System.out.println("ENCODE " + hex(twenty) + " " + q(encodeBase32(twenty)));
        for (String user : new String[] {"alice", "a b", "a+b", "élodie", "x@y.z", "a/b?c&d=e#f", "~*._-", "中文", "%41"}) {
            System.out.println("URI " + q(user) + " " + q(qrCodeUri(user, "JBSWY3DPEHPK3PXP", "Vectispire")));
        }
        // SecretCipher.encrypt as TotpService calls it: the secret as the client sent it, the codes joined by commas.
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 1);
        String[][] sealed = {
            {"user:totp_secret:42", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"},
            {"user:totp_secret:7", "gezd gnbv gy3t qojq"},
            {"user:backup_codes:42", "a1b2-c3d4,e5f6-g7h8,i9j0-k1l2,m3n4-o5p6,q7r8-s9t0,u1v2-w3x4,y5z6-a7b8,c9d0-e1f2"},
            {"user:backup_codes:42", "a1b2-c3d4,u1v2-w3x4"},
        };
        for (String[] row : sealed) {
            byte[] nonce = new byte[12];
            for (int i = 0; i < 12; i++) nonce[i] = (byte) i;
            Cipher sealer = Cipher.getInstance("AES/GCM/NoPadding");
            sealer.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            sealer.updateAAD(row[0].getBytes(StandardCharsets.UTF_8));
            byte[] body = sealer.doFinal(row[1].getBytes(StandardCharsets.UTF_8));
            byte[] whole = new byte[12 + body.length];
            System.arraycopy(nonce, 0, whole, 0, 12);
            System.arraycopy(body, 0, whole, 12, body.length);
            System.out.println("SEALED " + row[0] + " " + q(row[1]) + " v2:" + Base64.getEncoder().encodeToString(whole));
        }
    }
}
