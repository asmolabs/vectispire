// Golden values for single sign-on, by the JVM's own String.trim, toLowerCase(Locale.ROOT), String.split,
// String.join, URLEncoder, Base64 and SHA-256. The logic below is copied from vectispire-core's
// ExternalIdentityService (nameToMatch, the lookup's name check), FederatedSecondFactorPolicy (values,
// normalized, evidence, require), SignOnReturn.loginRedirect, vectispire-common's ReturnPath, and Spring
// Security's DefaultOAuth2AuthorizationRequestResolver.createHash (the nonce sent to the provider) and
// DefaultOAuth2TokenRequestHeadersConverter (client_secret_basic, each half form-encoded before Base64) —
// JDK only, no classpath.
//
// The name looked up, the collation's check, the second factor and the page remembered are written to
// vectispire-domain/tests/golden/oidc_*.jsonl and return_paths.jsonl (parity/Jsonl.java), read by
// java_parity_oidc.rs. The client_secret_basic header and the nonce are still printed as Rust tuples, pasted into
// vectispire-server/tests/single_sign_on.rs and vectispire-crypto/tests/oidc.rs.
// Regenerate: java vectispire-rust/parity/Oidc.java
import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.stream.Collectors;

public class Oidc {

    public static void main(String[] args) throws Exception {
        names();
        sameName();
        secondFactors();
        returnPaths();
        basic();
        nonces();
    }

    static Jsonl golden(String name) { return new Jsonl("vectispire-domain", name); }

    /** A refusal is `!code`: the code apart, or the value. */
    static Object[] outcome(String name, String out) {
        return out.startsWith("!") ? new Object[] {"refusal", out.substring(1)} : new Object[] {name, out};
    }

    static Object[] with(Object[] members, Object[] more) {
        Object[] all = Arrays.copyOf(members, members.length + more.length);
        System.arraycopy(more, 0, all, members.length, more.length);
        return all;
    }

    static String q(String s) {
        if (s == null) return "None";
        StringBuilder b = new StringBuilder("Some(\"");
        s.codePoints().forEach(c -> {
            if (c == '"') b.append("\\\"");
            else if (c == '\\') b.append("\\\\");
            else if (c >= 0x20 && c < 0x7f) b.appendCodePoint(c);
            else b.append(String.format("\\u{%x}", c));
        });
        return b.append("\")").toString();
    }

    // ExternalIdentityService.nameToMatch: the name looked up, or the refusal's code.
    static String nameToMatch(String username, String email, boolean verified) {
        String u = username == null ? "" : username.trim();
        if (!u.isEmpty()) return u.toLowerCase(Locale.ROOT);
        String e = email == null ? "" : email.trim();
        if (!e.isEmpty() && verified) return e.toLowerCase(Locale.ROOT);
        return e.isEmpty() ? "!no_username" : "!unverified_email";
    }

    static void names() {
        Jsonl golden = golden("oidc_names.jsonl");
        Object[][] cases = {
            {"Alice", null, false}, {"  BOB  ", null, false}, {" carl ", null, false},
            {"\u001fdave\u001f", null, false}, {"İstanbul", null, false}, {"ΟΔΟΣ", null, false},
            {"Kelvin", null, false}, {"ǅungla", null, false}, {"ß-user", null, false},
            {"", "Alice@Example.com", true}, {"   ", " alice@example.com ", true},
            {null, "alice@example.com", false}, {null, null, true}, {" ", " ", true}, {null, "", false},
            {"x", "alice@example.com", false}, {" em", null, false},
        };
        for (int i = 0; i < cases.length; i++) {
            Object[] c = cases[i];
            String out = nameToMatch((String) c[0], (String) c[1], (Boolean) c[2]);
            golden.add("claims-%02d".formatted(i), with(new Object[] {"preferredUsername", c[0], "email", c[1],
                    "emailVerified", c[2]}, outcome("name", out)));
        }
        golden.close();
    }

    // The lookup's second check: the collation found an account; its name, lowered, must be the one sought.
    static void sameName() {
        Jsonl golden = golden("oidc_same_names.jsonl");
        String[][] cases = {
            {"alice", "alice"}, {"Alice", "alice"}, {"ALICE", "alice"}, {"álice", "alice"}, {"alice", "álice"},
            {"KELVIN", "kelvin"}, {"Kelvin", "kelvin"}, {"İstanbul", "i̇stanbul"}, {"İstanbul", "istanbul"},
            {"alice@example.com", "alice@example.com"}, {"Alice.Martin", "alice.martin"},
        };
        for (int i = 0; i < cases.length; i++) {
            String[] c = cases[i];
            boolean same = c[0].toLowerCase(Locale.ROOT).equals(c[1]);
            golden.add("name-%02d".formatted(i), "found", c[0], "sought", c[1], "same", same);
        }
        golden.close();
    }

    // FederatedSecondFactorPolicy
    static Set<String> values(String configured) {
        return Arrays.stream(configured == null ? new String[0] : configured.split(","))
                .map(Oidc::normalized).filter(v -> !v.isEmpty()).collect(Collectors.toUnmodifiableSet());
    }

    static String normalized(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }

    static String require(boolean required, String amrConfig, String acrConfig, List<String> amr, String acr) {
        Set<String> acceptedAmr = values(amrConfig);
        Set<String> acceptedAcr = values(acrConfig);
        List<String> methods = amr == null ? List.of() : amr;
        boolean byMethod = methods.stream().map(Oidc::normalized).anyMatch(acceptedAmr::contains);
        boolean byLevel = acr != null && acceptedAcr.contains(normalized(acr));
        Optional<String> evidence = (!byMethod && !byLevel) ? Optional.empty()
                : Optional.of(byMethod ? "amr=" + String.join(",", methods) : "acr=" + acr);
        if (evidence.isEmpty() && required) return "!mfa_required";
        return evidence.map(found -> "second factor stated by the provider (" + found + ")")
                .orElse("no second factor stated by the provider");
    }

    static void secondFactors() {
        Jsonl golden = golden("oidc_second_factors.jsonl");
        String defaults = "mfa,otp,hwk,fido";
        Object[][] cases = {
            {false, defaults, "", List.of("pwd", "otp"), null},
            {false, defaults, "", List.of("pwd"), "1"},
            {false, defaults, "", null, null},
            {true, defaults, "", List.of("pwd"), "1"},
            {true, defaults, "", List.of("pwd", "hwk"), null},
            {true, defaults, "gold", List.of("pwd"), "GOLD"},
            {true, defaults, "gold", List.of("pwd"), " Gold "},
            {true, defaults, " Gold , silver,, ", List.of(), "silver"},
            {true, " MFA ,OTP", "", List.of(" OTP "), null},
            {true, defaults, "", List.of("OTP", "pwd"), "gold"},
            {true, defaults, "gold", List.of("otp"), "gold"},
            {true, "", "", List.of("otp"), null},
            {false, defaults, "", List.of(), null},
            {true, defaults, "", List.of("İ"), null},
            {true, "i̇", "", List.of("İ"), null},
            {true, defaults, "", List.of(" otp"), null},
        };
        for (int i = 0; i < cases.length; i++) {
            Object[] c = cases[i];
            @SuppressWarnings("unchecked")
            List<String> amr = (List<String>) c[3];
            String out = require((Boolean) c[0], (String) c[1], (String) c[2], amr, (String) c[4]);
            golden.add("factor-%02d".formatted(i), with(new Object[] {"required", c[0], "mfaAmr", c[1], "mfaAcr", c[2],
                    "amr", amr, "acr", c[4]}, outcome("audit", out)));
        }
        golden.close();
    }

    // ReturnPath
    static final int MAX_LENGTH = 1024;
    static final int MAX_DECODINGS = 3;

    static boolean acceptable(String candidate) {
        if (candidate == null || candidate.isEmpty() || candidate.length() > MAX_LENGTH) return false;
        for (int i = 0; i < candidate.length(); i++) {
            char c = candidate.charAt(i);
            if (c <= 0x20 || c >= 0x7f) return false;
        }
        String form = candidate;
        for (int round = 0; ; round++) {
            if (!sameOriginPath(form)) return false;
            Optional<String> decoded = percentDecoded(form);
            if (decoded.isEmpty()) return false;
            if (decoded.get().equals(form)) break;
            if (round == MAX_DECODINGS) return false;
            form = decoded.get();
        }
        return true;
    }

    static boolean sameOriginPath(String form) {
        if (form.length() < 2 || form.charAt(0) != '/' || form.charAt(1) == '/') return false;
        for (int i = 0; i < form.length(); i++) {
            char c = form.charAt(i);
            if (c == '\\' || c < 0x20 || c == 0x7f) return false;
        }
        int end = form.length();
        for (char stop : new char[] {'?', '#'}) {
            int at = form.indexOf(stop);
            if (at >= 0 && at < end) end = at;
        }
        String path = form.substring(0, end);
        if (path.equals("/") || path.equals("/login") || path.startsWith("/login/")) return false;
        for (String segment : path.substring(1).split("/", -1)) {
            if (segment.equals(".") || segment.equals("..")) return false;
        }
        return true;
    }

    static Optional<String> percentDecoded(String form) {
        if (form.indexOf('%') < 0) return Optional.of(form);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(form.length());
        for (int i = 0; i < form.length(); i++) {
            char c = form.charAt(i);
            if (c != '%') { bytes.write(c); continue; }
            if (i + 2 >= form.length()) return Optional.empty();
            int high = Character.digit(form.charAt(i + 1), 16);
            int low = Character.digit(form.charAt(i + 2), 16);
            if (high < 0 || low < 0) return Optional.empty();
            bytes.write(high << 4 | low);
            i += 2;
        }
        return Optional.of(bytes.toString(StandardCharsets.UTF_8));
    }

    static String loginRedirect(String remembered, String query) {
        return (remembered != null && acceptable(remembered))
                ? "/login?" + query + "&returnUrl=" + URLEncoder.encode(remembered, StandardCharsets.UTF_8)
                : "/login?" + query;
    }

    static void returnPaths() {
        Jsonl golden = golden("return_paths.jsonl");
        String[] cases = {
            "/projects/1/checklist?tab=open", "/issues", "/dashboard", "/a/b#frag", "/x*y-z_.~!$&'()+,;=:@",
            "/search?q=a%20b", "/%41", "/%2541", "/%252541", "/%25252541", "/a%", "/a%4", "/a%zz",
            "//evil.example", "/\\evil.example", "https://evil.example", "%2F%2Fevil.example", "/%2F%2Fevil.example",
            "/\t/evil.example", "/login", "/login/x", "/login?x", "/loginx", "/", "/a/../b", "/a/./b", "/a/%2e%2e/b",
            "/%2e%2e", "/é", "/a b", "", null, "/" + "a".repeat(1023), "/" + "a".repeat(1024), "/a?x=/../", "/a#/..",
            "/%5Cevil", "/%2F", "/%0a", "/%7f",
        };
        for (int i = 0; i < cases.length; i++) {
            golden.add("page-%02d".formatted(i), "remembered", cases[i], "query", "sso=complete",
                    "redirect", loginRedirect(cases[i], "sso=complete"));
        }
        // A refusal carries it beside its reason.
        golden.add("refused-beside-its-reason", "remembered", "/issues", "query", "sso=refused&reason=no_account",
                "redirect", loginRedirect("/issues", "sso=refused&reason=no_account"));
        golden.close();
    }

    static void basic() {
        System.out.println("// (client_id, client_secret, the Authorization header)");
        String[][] cases = {
            {"vectispire", "test-secret"}, {"vectispire-ui", "s3cr:t é+/ =&"}, {"client:id", "p%ss"}, {"a*b~c", "~*"},
        };
        for (String[] c : cases) {
            String id = URLEncoder.encode(c[0], StandardCharsets.UTF_8);
            String secret = URLEncoder.encode(c[1], StandardCharsets.UTF_8);
            String header = "Basic " + Base64.getEncoder().encodeToString((id + ":" + secret).getBytes(StandardCharsets.UTF_8));
            System.out.println("    (" + q(c[0]) + ", " + q(c[1]) + ", " + q(header) + "),");
        }
    }

    // DefaultOAuth2AuthorizationRequestResolver.createHash: what the provider is sent, and the ID token carries.
    static void nonces() throws Exception {
        System.out.println("// (the nonce kept, the nonce sent)");
        String[] cases = {"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "abc", "x".repeat(96)};
        for (String c : cases) {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(c.getBytes(StandardCharsets.US_ASCII));
            System.out.println("    (" + q(c) + ", " + q(Base64.getUrlEncoder().withoutPadding().encodeToString(digest)) + "),");
        }
    }
}
