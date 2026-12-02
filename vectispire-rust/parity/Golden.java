// Golden vectors for the Rust parity tests, from the JDK's own AES-GCM and SHA-256 (the
// standards BouncyCastle implements for the Java control plane). Regenerate: java parity/Golden.java
import javax.crypto.Cipher;
import javax.crypto.spec.*;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.time.*;
import java.time.format.*;

public class Golden {
    static String hex(byte[] b){StringBuilder s=new StringBuilder();for(byte x:b)s.append(String.format("%02x",x));return s.toString();}
    static String sha(String v) throws Exception {return hex(MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.UTF_8)));}
    static String fields(String... f) throws Exception {StringBuilder j=new StringBuilder();for(int i=0;i<f.length;i++){if(i>0)j.append('\0');j.append(f[i]==null?"":f[i]);}return sha(j.toString());}
    public static void main(String[] a) throws Exception {
        byte[] key=new byte[32]; Arrays.fill(key,(byte)1);
        byte[] nonce=new byte[12];
        Cipher c=Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,nonce));
        c.updateAAD("git_token:a:token".getBytes(StandardCharsets.UTF_8));
        byte[] out=c.doFinal("secret".getBytes(StandardCharsets.UTF_8));
        byte[] all=new byte[12+out.length]; System.arraycopy(out,0,all,12,out.length);
        System.out.println("SEALED v2:"+Base64.getEncoder().encodeToString(all));
        System.out.println("FINGERPRINT "+fields("repo:42","vulnerability","CVE-2024-1","pkg:npm/a","package-lock.json"));
        System.out.println("FINGERPRINT_UNICODE "+fields("container:7","secret","generic-api-key",null,"src/é/中文.env"));
        DateTimeFormatter f=new DateTimeFormatterBuilder().appendInstant(3).toFormatter();
        Instant t=Instant.parse("2026-01-01T00:00:01.123456Z");
        String ts=f.format(t);
        System.out.println("INSTANT "+ts);
        System.out.println("AUDIT "+fields(null,ts,"LOGIN_SUCCESS","1","alice",null,null,"a"));
        // Instant.toString, as GatePoliciesController writes created_at: the fraction's width varies.
        for (String i : new String[]{"2026-01-01T00:00:00Z","2026-01-01T00:00:00.100Z","2026-01-01T00:00:00.123400Z","2026-01-01T00:00:00.000001Z","2026-01-01T00:00:00.123456789Z"})
            System.out.println("INSTANT_STRING " + i + " " + Instant.parse(i).toString());
        // RepositoryUrl.displayName(null, url): redact, drop .git and trailing slashes, last two segments.
        for (String u : new String[]{"https://github.com/org/project.git","https://token@host/project","ssh://git@host:2222/team/sub/repo.git/","git@host:team/subgroup/project","https://user:pw@gitlab.example/a/b/","plain"})
            System.out.println("SHORT_NAME " + u + " " + shortName(u));
        // ResultAttestation: Ed25519 (deterministic) over sha256(context NUL scanId NUL sha256(body)), seed all 7s.
        byte[] seed = new byte[32]; java.util.Arrays.fill(seed, (byte) 7);
        var priv = java.security.KeyFactory.getInstance("Ed25519").generatePrivate(
                new java.security.spec.EdECPrivateKeySpec(java.security.spec.NamedParameterSpec.ED25519, seed));
        for (String ctx : new String[]{"vectispire:agent-result:v1", "vectispire:agent-failure:v1"}) {
            var signer = java.security.Signature.getInstance("Ed25519");
            signer.initSign(priv);
            signer.update(attestationMessage(ctx, 42L, "{\"attempt\":1}".getBytes(StandardCharsets.UTF_8)));
            System.out.println("ATTESTATION " + ctx + " " + Base64.getEncoder().encodeToString(signer.sign()));
        }
        // FailureReason.scrub, with its own patterns.
        String[] reasons = {
            "clone failed: https://oauth2:ghp_abcdefghij@github.com/org/repo.git returned 401",
            "auth Bearer eyJhbGciOi.payload.sig rejected; password=hunter2xyz; api-key: K-123456",
            "key -----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY----- leaked",
            "ssh://git@host/repo and ssh://user:pw@host/repo and sealed:v2:QUJD==",
            "line1\n\tline2\u0001  end   ",
            "the secret S3cr3tValue appears here",
            "x".repeat(1200)
        };
        for (String r : reasons) System.out.println("SCRUB " + r.length() + " " + scrub(r, java.util.List.of("S3cr3tValue")));
    }
    static byte[] attestationMessage(String ctx, long scanId, byte[] body) throws Exception {
        var md = MessageDigest.getInstance("SHA-256");
        byte[] bodyHash = MessageDigest.getInstance("SHA-256").digest(body);
        md.update(ctx.getBytes(StandardCharsets.UTF_8)); md.update((byte) 0);
        md.update(Long.toString(scanId).getBytes(StandardCharsets.UTF_8)); md.update((byte) 0);
        md.update(bodyHash);
        return md.digest();
    }
    static final java.util.regex.Pattern PEM_BLOCK = java.util.regex.Pattern.compile(
            "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|\\z)", java.util.regex.Pattern.DOTALL);
    static final java.util.regex.Pattern UI = java.util.regex.Pattern.compile("(?i)\\b([a-z][a-z0-9+.-]*://)([^\\s/@]+)@");
    static final java.util.regex.Pattern SEALED = java.util.regex.Pattern.compile("sealed:v[0-9]+:[A-Za-z0-9+/=]+");
    static final java.util.regex.Pattern BEARER = java.util.regex.Pattern.compile("(?i)\\b(bearer\\s+)[A-Za-z0-9._~+/=-]+");
    static final java.util.regex.Pattern ASSIGNMENT = java.util.regex.Pattern.compile(
            "(?i)\\b(token|password|passwd|secret|api[_-]?key|private[_-]?key)(\\s*[=:]\\s*)[^\\s,;&\"']+");
    static String scrub(String raw, java.util.List<String> secrets) {
        if (raw == null || raw.isBlank()) return "";
        String text = raw;
        for (String secret : secrets) {
            String trimmed = secret.trim();
            String result = trimmed.length() >= 6 ? text.replace(trimmed, "***") : text;
            for (String line : trimmed.split("\\R")) { String part = line.trim(); if (part.length() >= 6 && !part.startsWith("-----")) result = result.replace(part, "***"); }
            text = result;
        }
        text = PEM_BLOCK.matcher(text).replaceAll("[private key removed]");
        text = SEALED.matcher(text).replaceAll("sealed:***");
        text = BEARER.matcher(text).replaceAll("$1***");
        text = ASSIGNMENT.matcher(text).replaceAll("$1$2***");
        java.util.regex.Matcher m = UI.matcher(text); StringBuilder out = new StringBuilder();
        while (m.find()) { boolean ssh = m.group(1).equalsIgnoreCase("ssh://") && !m.group(2).contains(":");
            m.appendReplacement(out, java.util.regex.Matcher.quoteReplacement(ssh ? m.group() : m.group(1) + "***@")); }
        m.appendTail(out); text = out.toString();
        text = text.replaceAll("[\\p{Cntrl}\\u2028\\u2029]+", " ").replaceAll(" {2,}", " ").trim();
        if (text.length() <= 1000) return text;
        int end = 999; if (Character.isHighSurrogate(text.charAt(end - 1))) end--;
        return text.substring(0, end) + "…";
    }
    static final java.util.regex.Pattern USER_INFO = java.util.regex.Pattern.compile("^([A-Za-z][A-Za-z0-9+.-]*://)([^/]*)@");
    static String redact(String url) {
        java.util.regex.Matcher m = USER_INFO.matcher(url);
        if (!m.find()) return url;
        boolean sshLogin = m.group(1).equalsIgnoreCase("ssh://") && !m.group(2).contains(":");
        return sshLogin ? url : m.group(1) + "***@" + url.substring(m.end());
    }
    static String shortName(String url) {
        String w = redact(url).replaceAll("\\.git$", "").replaceAll("/+$", "");
        java.util.List<String> parts = java.util.Arrays.stream(w.split("[/:]")).filter(x -> !x.isEmpty()).toList();
        if (parts.size() < 2) return parts.isEmpty() ? w : parts.getLast();
        return String.join("/", parts.subList(parts.size() - 2, parts.size()));
    }
}
