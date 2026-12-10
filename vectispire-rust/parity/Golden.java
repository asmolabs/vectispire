// Golden vectors for the Rust parity tests, from the JDK's own AES-GCM and SHA-256 (the
// standards BouncyCastle implements for the Java control plane). Regenerate: java parity/Golden.java
import javax.crypto.Cipher;
import javax.crypto.spec.*;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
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
        // SecretCipher.encrypt as the credentials' and the forge connections' administrations call it: privateKeyContext,
        // gitTokenContext and forgeConnectionContext
        // naming the row, a PEM with its line breaks and a non-ASCII comment, nonce 0..11.
        String[][] credentials = {
            {"ssh_key:0b4e7c1a-3f2d-4e5b-9a8c-1d2e3f4a5b6c:private_key",
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nécrit à la main\n-----END OPENSSH PRIVATE KEY-----"},
            {"git_token:7c9e6679-7425-40de-944b-e07fc1f90ae7:token", "glpat-Abc_123-xyz"},
            // SecretCipher.forgeConnectionContext: a forge connection's token, bound to the connection's id.
            {"forge_connection:3f2504e0-4f89-11d3-9a0c-0305e82c3301:token", "github_pat_11ABCDEFG0_é-ünïcode"},
        };
        for (String[] credential : credentials) {
            byte[] counting = new byte[12]; for (int i = 0; i < 12; i++) counting[i] = (byte) i;
            Cipher sealer = Cipher.getInstance("AES/GCM/NoPadding");
            sealer.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, counting));
            sealer.updateAAD(credential[0].getBytes(StandardCharsets.UTF_8));
            byte[] body = sealer.doFinal(credential[1].getBytes(StandardCharsets.UTF_8));
            byte[] whole = new byte[12 + body.length];
            System.arraycopy(counting, 0, whole, 0, 12); System.arraycopy(body, 0, whole, 12, body.length);
            System.out.println("SEALED_CREDENTIAL " + credential[0] + " v2:" + Base64.getEncoder().encodeToString(whole));
        }
        // IssueFingerprint: SHA-256 of target NUL type NUL identifier NUL package NUL path.
        Jsonl fingerprints = new Jsonl("vectispire-domain", "fingerprints.jsonl");
        String[][] identities = {
            {"vulnerability-in-a-package", "repo:42", "vulnerability", "CVE-2024-1", "pkg:npm/a", "package-lock.json"},
            {"secret-in-a-non-ascii-path", "container:7", "secret", "generic-api-key", null, "src/é/中文.env"},
        };
        for (String[] i : identities)
            fingerprints.add(i[0], "target", i[1], "type", i[2], "identifier", i[3], "package", i[4], "filePath", i[5],
                    "fingerprint", fields(i[1], i[2], i[3], i[4], i[5]));
        fingerprints.close();
        // AuditChain: the timestamp at milliseconds, then SHA-256 of the entry's fields.
        DateTimeFormatter f=new DateTimeFormatterBuilder().appendInstant(3).toFormatter();
        String at="2026-01-01T00:00:01.123456Z";
        String ts=f.format(Instant.parse(at));
        Jsonl audit = new Jsonl("vectispire-domain", "audit_hashes.jsonl");
        audit.add("first-entry-of-a-chain", "previousHash", null, "timestamp", at, "canonicalTimestamp", ts,
                "operationType", "LOGIN_SUCCESS", "resourceId", "1", "userId", "alice", "ipAddress", null, "userAgent", null,
                "description", "a", "hash", fields(null,ts,"LOGIN_SUCCESS","1","alice",null,null,"a"));
        audit.close();
        // Instant.toString, as GatePoliciesController writes created_at: the fraction's width varies.
        Jsonl instants = new Jsonl("vectispire-domain", "instant_strings.jsonl");
        String[][] widths = {{"whole-seconds", "2026-01-01T00:00:00Z"}, {"milliseconds", "2026-01-01T00:00:00.100Z"},
                {"microseconds-ending-in-zero", "2026-01-01T00:00:00.123400Z"}, {"one-microsecond", "2026-01-01T00:00:00.000001Z"},
                {"nanoseconds", "2026-01-01T00:00:00.123456789Z"}};
        for (String[] i : widths) instants.add(i[0], "instant", i[1], "javaString", Instant.parse(i[1]).toString());
        instants.close();
        // RepositoryUrl.displayName(null, url): redact, drop .git and trailing slashes, last two segments.
        Jsonl shortNames = new Jsonl("vectispire-domain", "short_names.jsonl");
        String[] named = {"https://github.com/org/project.git","https://token@host/project","ssh://git@host:2222/team/sub/repo.git/","git@host:team/subgroup/project","https://user:pw@gitlab.example/a/b/","plain"};
        for (int i = 0; i < named.length; i++) shortNames.add("short-name-%d".formatted(i), "url", named[i], "shortName", shortName(named[i]));
        shortNames.close();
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
        String[][] reasons = {
            {"credential-in-a-clone-url", "clone failed: https://oauth2:ghp_abcdefghij@github.com/org/repo.git returned 401"},
            {"bearer-password-api-key", "auth Bearer eyJhbGciOi.payload.sig rejected; password=hunter2xyz; api-key: K-123456"},
            {"private-key-block", "key -----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY----- leaked"},
            {"ssh-login-kept-sealed-value-removed", "ssh://git@host/repo and ssh://user:pw@host/repo and sealed:v2:QUJD=="},
            {"control-characters-and-spaces", "line1\n\tline2\u0001  end   "},
            {"a-known-secret", "the secret S3cr3tValue appears here"},
            {"truncated-at-999-units", "x".repeat(1200)}
        };
        Jsonl scrubbed = new Jsonl("vectispire-domain", "scrubbed_reasons.jsonl");
        for (String[] r : reasons)
            scrubbed.add(r[0], "reason", r[1], "secrets", List.of("S3cr3tValue"), "scrubbed", scrub(r[1], List.of("S3cr3tValue")));
        scrubbed.close();
        repositoryUrls();
        outbound();
    }

    // ---- RepositoryUrl, LinkLocalHosts, IpAddresses, GitHostAllowlist (vectispire-common), copied below
    // as nested classes with their logic unchanged; java.net.URI and InetAddress.ofLiteral are the JDK's.
    // Every value is printed as a Rust string literal ("…", non-ASCII escaped as Rust writes it), or - for empty.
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
    static final String[] URLS = {
        // accepted
        "https://github.com/org/project.git", "ssh://git@github.com/org/project.git", "git://example.com/project",
        "git@github.com:org/project.git", "https://10.0.0.5/org/project.git", "https://user:token@github.com/org/project.git",
        "ssh://git@gitlab.example.org:2222/team/api.git", "https://gitlab.example.org:8443/Team/API.git/",
        "https://GitLab.Example.ORG./team//api.git", "git@GITLAB.example.org:/Team/Api", "git@...:a/b",
        "https://[2001:db8::1]/org/p.git", "https://user@[::1]:8443/x", "https://github.com:99999/a", "https://github.com:0/a",
        "https://github.com:/a", "https://github.com", "ssh://gitlab.example.org/team/api", "https://xn--bcher-kva.example/x",
        "https://github.com/Ünïcode/Straße.GIT", "https://github.com/a%2Fb/c", "https://github.com/org/p@1.git",
        "https://***@github.com/x", "ssh://git:hunter2@host/p.git", "https://github.com/a.git.git", "https://h/İ/ΣΣ/𐐀",
        // refused, or no host
        "", "   ", "not a url at all", "file:///etc/passwd", "ext::sh -c whoami", "https:///no-host", "http://github.com/a",
        "git+ssh://host/x", "HTTPS://allowed.example/repo.git", "Https://allowed.example/repo.git",
        "  https://gitlab.example.org/team/api.git  ", "https://git_lab.example/x", "https://bücher.example/x",
        "https://github.com/a%zz", "https://github.com/a b", "https://github.com/a b", "https://github.com/aéb",
        "https://1.2.3.4.5/x", "https://-bad.example/x", "https://exa-.com/x", "https://example.123/x", "https://0x7f.0.0.1/x",
        "ssh://git@host.example:22:33/x", "https://[::1/x", "https://[%25x]/x", "https://host.example\\@evil/x",
        "git@host:org/repo name", "git@host://other/x", "git@ho_st:a/b",
        // link-local and metadata, every spelling
        "https://169.254.169.254/latest/meta-data", "https://[fe80::1]/org/project.git",
        "https://[::ffff:169.254.169.254]/org/project.git", "git@169.254.169.254:org/project.git",
        "https://100.100.100.200/latest/meta-data", "https://[fd00:ec2::254]/latest/meta-data", "https://192.0.0.192/x",
        "https://168.63.129.16/x", "https://2852039166/x", "git@2852039166:a/b", "git@169.254.43518:a/b", "https://169.254.43518/x",
        "https://[64:ff9b::a9fe:a9fe]/x", "https://[2002:a9fe:a9fe::1]/x", "https://[2001:0:1:2::5601:5601]/x",
        "https://[64:ff9b:1::a9fe:a9fe]/x", "https://[::169.254.169.254]/x", "ssh://git@[::ffff:a9fe:a9fe]:22/x",
        "https://[febf::1]/x", "https://[fec0::1]/x", "https://0169.254.169.254/x", "git@0169.254.169.254:a/b",
        "git@169.254.169.254.:a/b", "https://[fe80::1%25eth0]/x",
        // read as one host by java.net.URI and another by JGit
        "https://allowed.example#@other.example/repo.git", "https://allowed.example?@other.example/repo.git",
        "ssh://git@allowed.example#@other.example/repo.git", "git://allowed.example?@other.example/repo",
        "https://a@allowed.example@other.example/repo.git", "https://allowed%2eexample/repo.git",
        "git@allowed.example://other.example/repo.git", "https://user:secret#@host.example/repo.git",
        "https://token?@host.example/repo.git", "//github.com/x", "https://github.com/x\u007f",
    };
    static Jsonl domain(String name) { return new Jsonl("vectispire-domain", name); }

    static void repositoryUrls() {
        Jsonl urls = domain("repository_urls.jsonl");
        for (int i = 0; i < URLS.length; i++) {
            String u = URLS[i];
            var port = RepositoryUrl.port(u);
            urls.add("url-%02d".formatted(i), "url", u, "refusal", RepositoryUrl.validate(u).orElse(null),
                    "host", RepositoryUrl.host(u).orElse(null), "port", port.isPresent() ? port.getAsInt() : null,
                    "identity", RepositoryUrl.identity(u).orElse(null), "https", RepositoryUrl.isHttps(u),
                    "carriesCredential", RepositoryUrl.carriesCredential(u));
        }
        urls.close();
        Jsonl hosts = domain("normalized_hosts.jsonl");
        String[] typed = {"GitLab.Example.ORG.", "  host  ", "\u212Aorg.example" /* KELVIN SIGN */, "a_b", "1.2.3.4", "169.254.169.254",
                "2852039166", "", "a".repeat(254), "a".repeat(253), "host:443", "-a.com", "a-.com", "xn--x.com", "a..b", "[::1]",
                "fe80::1", "https://h", "hé", "İx.com", "trailing..."};
        for (int i = 0; i < typed.length; i++) {
            String h = typed[i];
            try { hosts.add("host-%02d".formatted(i), "host", h, "normalized", RepositoryUrl.normalizeHost(h)); }
            catch (IllegalArgumentException e) { hosts.add("host-%02d".formatted(i), "host", h, "error", e.getMessage()); }
        }
        hosts.close();
        Jsonl hasHost = domain("has_host.jsonl");
        String[][] pairs = {{"https://GitHub.com./x", "github.com"}, {"git@github.com:a/b", "GITHUB.COM."},
                {"https://github.com/x", "gitlab.com"}, {"https://[::1]/x", "[::1]"}, {"https://allowed.example#@x/y", "allowed.example"}};
        for (int i = 0; i < pairs.length; i++)
            hasHost.add("has-host-%d".formatted(i), "url", pairs[i][0], "host", pairs[i][1], "hasHost", RepositoryUrl.hasHost(pairs[i][0], pairs[i][1]));
        hasHost.close();
        String[] lists = {"", "  ", "GitLab.Corp.Example, *.forge.example", "gitlab.corp.example", "10.0.0.5", "github.com.,GITHUB.com",
                "*.example.org", "https://gitlab.corp.example", "*.", "*", "169.254.169.254", "a..b", "[::1]", "a,,b", "x,*.169.254.169.254"};
        String[] probes = {"https://gitlab.corp.example/team/a.git", "git@gitlab.corp.example:team/a.git",
                "ssh://git@gitlab.corp.example:2222/team/a.git", "https://eu.forge.example/a.git", "https://forge.example/a.git",
                "https://gitlab.corp.example.evil.net/a.git", "https://evilforge.example/a.git", "https://github.com/a/b.git",
                "https://GitHub.com./a/b.git", "https://10.0.0.5/x", "https://gitlab.corp.example#@evil.example/a.git",
                "https://gitlab.corp.example?@evil.example/a.git", "https://a.b.example.org/x", "https://[::1]/x", "not a url", ""};
        Jsonl allowlists = domain("allowlists.jsonl");
        Jsonl decisions = domain("allowlist_decisions.jsonl");
        for (int i = 0; i < lists.length; i++) {
            String l = lists[i];
            String id = "allowlist-%02d".formatted(i);
            GitHostAllowlist list;
            try { list = GitHostAllowlist.parse(l); } catch (IllegalArgumentException e) {
                allowlists.add(id, "setting", l, "error", e.getMessage()); continue; }
            allowlists.add(id, "setting", l, "entries", list.entries(), "restricts", list.restricts());
            for (int j = 0; j < probes.length; j++) {
                String u = probes[j];
                decisions.add(id + "/probe-%02d".formatted(j), "setting", l, "url", u, "permits", list.permits(u),
                        "refusal", list.permits(u) ? null : list.refusal(u));
            }
        }
        allowlists.close();
        decisions.close();
        GitHostAllowlist.Reserved database = (host, port) -> host.equals("db.internal") && port == 3306
                ? Optional.of("db.internal:3306 is the database") : Optional.empty();
        Jsonl reservedByDatabase = domain("allowlist_reserved.jsonl");
        String[] settings = {"", "db.internal"};
        String[] onDatabase = {"http://db.internal:3306/x.git", "https://db.internal/x.git", "git@db.internal:a/b"};
        for (int i = 0; i < settings.length; i++)
            for (int j = 0; j < onDatabase.length; j++) {
                GitHostAllowlist list = GitHostAllowlist.parse(settings[i]).refusing(database);
                String u = onDatabase[j];
                reservedByDatabase.add("setting-%d/url-%d".formatted(i, j), "setting", settings[i], "url", u,
                        "permits", list.permits(u), "refusal", list.refusal(u));
            }
        reservedByDatabase.close();
    }

    static final class RepositoryUrl {
        private static final Set<String> ALLOWED_SCHEMES = Set.of("https", "ssh", "git");
        private static final java.util.regex.Pattern SCP_FORM =
                java.util.regex.Pattern.compile("^[A-Za-z0-9._-]+@([A-Za-z0-9.-]+):(?!//)([A-Za-z0-9._/-]+)$");
        private static final String LINK_LOCAL_REFUSED =
                "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the "
                        + "forge's own address.";
        static Optional<String> validate(String url) {
            if (url == null || url.isBlank()) return Optional.of("The repository URL is required.");
            java.util.regex.Matcher scp = SCP_FORM.matcher(url);
            if (scp.matches()) return LinkLocalHosts.isLinkLocalLiteral(scp.group(1)) ? Optional.of(LINK_LOCAL_REFUSED) : Optional.empty();
            java.net.URI parsed;
            try { parsed = new java.net.URI(url); } catch (Exception unreadable) {
                return Optional.of("Invalid URL. Expected \"https://…\", \"ssh://…\" or \"git@host:path\".");
            }
            String scheme = parsed.getScheme() == null ? "" : parsed.getScheme().toLowerCase(Locale.ROOT);
            if (!ALLOWED_SCHEMES.contains(scheme)) return Optional.of("Scheme \"" + scheme + "\" is not allowed. Expected https, ssh or git.");
            if (parsed.getHost() == null || parsed.getHost().isEmpty()) return Optional.of("The URL must name a host.");
            Optional<String> ambiguous = ambiguity(url, parsed);
            if (ambiguous.isPresent()) return ambiguous;
            if (LinkLocalHosts.isLinkLocalLiteral(parsed.getHost())) return Optional.of(LINK_LOCAL_REFUSED);
            return Optional.empty();
        }
        static Optional<String> host(String url) {
            if (url == null) return Optional.empty();
            java.util.regex.Matcher scp = SCP_FORM.matcher(url);
            if (scp.matches()) return Optional.of(scp.group(1));
            try {
                java.net.URI parsed = new java.net.URI(url);
                if (parsed.getHost() == null || parsed.getHost().isEmpty() || ambiguity(url, parsed).isPresent()) return Optional.empty();
                return Optional.of(parsed.getHost());
            } catch (Exception unreadable) { return Optional.empty(); }
        }
        static OptionalInt port(String url) {
            if (host(url).isEmpty()) return OptionalInt.empty();
            if (SCP_FORM.matcher(url).matches()) return OptionalInt.of(22);
            try {
                java.net.URI parsed = new java.net.URI(url);
                if (parsed.getPort() > 0) return OptionalInt.of(parsed.getPort());
                return switch (parsed.getScheme().toLowerCase(Locale.ROOT)) {
                    case "https" -> OptionalInt.of(443);
                    case "http" -> OptionalInt.of(80);
                    case "git" -> OptionalInt.of(9418);
                    case "ssh", "git+ssh", "ssh+git" -> OptionalInt.of(22);
                    default -> OptionalInt.empty();
                };
            } catch (Exception unreadable) { return OptionalInt.empty(); }
        }
        private static Optional<String> ambiguity(String url, java.net.URI parsed) {
            for (int index = 0; index < url.length(); index++) {
                char c = url.charAt(index);
                if (c <= 0x20 || c == 0x7f || c == '#' || c == '?' || c == '\\')
                    return Optional.of("The URL contains a character a repository address does not need"
                            + " (a space, '#', '?' or '\\'). Use the address the forge gives for cloning.");
            }
            int schemeEnd = url.indexOf("://");
            if (schemeEnd < 0) return Optional.of("The URL must name a host.");
            String scheme = url.substring(0, schemeEnd);
            if (!scheme.equals(scheme.toLowerCase(Locale.ROOT)))
                return Optional.of("Write the scheme in lower case: \"" + scheme.toLowerCase(Locale.ROOT) + "://\".");
            int authorityEnd = url.indexOf('/', schemeEnd + 3);
            String authority = url.substring(schemeEnd + 3, authorityEnd < 0 ? url.length() : authorityEnd);
            int at = authority.indexOf('@');
            if (at != authority.lastIndexOf('@') || authority.indexOf('%') >= 0)
                return Optional.of("The URL's host part is ambiguous: at most one '@', and no escaped character.");
            String hostAndPort = authority.substring(at + 1);
            String spelled;
            if (hostAndPort.startsWith("[")) { int close = hostAndPort.indexOf(']'); spelled = close < 0 ? hostAndPort : hostAndPort.substring(0, close + 1); }
            else { int colon = hostAndPort.indexOf(':'); spelled = colon < 0 ? hostAndPort : hostAndPort.substring(0, colon); }
            if (!spelled.equalsIgnoreCase(parsed.getHost()))
                return Optional.of("The URL's host part is ambiguous. Use the address the forge gives for cloning.");
            return Optional.empty();
        }
        private static final java.util.regex.Pattern USER_INFO = java.util.regex.Pattern.compile("^([A-Za-z][A-Za-z0-9+.-]*://)([^/]*)@");
        private static final java.util.regex.Pattern HOST_NAME = java.util.regex.Pattern.compile("^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$");
        static boolean isHttps(String url) { return url != null && url.trim().toLowerCase(Locale.ROOT).startsWith("https://"); }
        static boolean carriesCredential(String url) {
            if (url == null) return false;
            java.util.regex.Matcher userInfo = USER_INFO.matcher(url.trim());
            if (!userInfo.find()) return false;
            boolean ssh = userInfo.group(1).equalsIgnoreCase("ssh://");
            return !ssh || userInfo.group(2).contains(":");
        }
        static String normalizeHost(String host) {
            String value = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
            while (value.endsWith(".")) value = value.substring(0, value.length() - 1);
            if (value.isEmpty() || value.length() > 253 || !HOST_NAME.matcher(value).matches())
                throw new IllegalArgumentException("Expected a host name such as gitlab.example.com — no scheme, port or path.");
            if (LinkLocalHosts.isLinkLocalLiteral(value)) throw new IllegalArgumentException(LINK_LOCAL_REFUSED);
            return value;
        }
        static boolean hasHost(String url, String host) {
            return host(url).map(found -> {
                try { return normalizeHost(found).equals(normalizeHost(host)); } catch (IllegalArgumentException unusable) { return false; }
            }).orElse(false);
        }
        static Optional<String> identity(String url) {
            if (url == null) return Optional.empty();
            String trimmed = url.trim();
            java.util.regex.Matcher scp = SCP_FORM.matcher(trimmed);
            String path;
            if (scp.matches()) path = scp.group(2);
            else {
                if (host(trimmed).isEmpty()) return Optional.empty();
                try { path = new java.net.URI(trimmed).getRawPath(); } catch (Exception unreadable) { return Optional.empty(); }
            }
            String host = host(trimmed).orElseThrow().toLowerCase(Locale.ROOT);
            while (host.endsWith(".")) host = host.substring(0, host.length() - 1);
            if (host.isEmpty()) return Optional.empty();
            return Optional.of(host + "/" + identityPath(path == null ? "" : path));
        }
        private static String identityPath(String path) {
            String folded = path.toLowerCase(Locale.ROOT).replaceAll("/{2,}", "/");
            folded = stripSlashes(folded);
            if (folded.endsWith(".git")) folded = stripSlashes(folded.substring(0, folded.length() - ".git".length()));
            return folded;
        }
        private static String stripSlashes(String value) {
            int start = 0; int end = value.length();
            while (start < end && value.charAt(start) == '/') start++;
            while (end > start && value.charAt(end - 1) == '/') end--;
            return value.substring(start, end);
        }
    }

    static final class LinkLocalHosts {
        static boolean isLinkLocalLiteral(String host) {
            return IpAddresses.parseLiteral(unbracketed(host)).map(LinkLocalHosts::isMetadata).orElse(false);
        }
        private static boolean isMetadata(byte[] address) { return IpAddresses.isLinkLocal(address) || IpAddresses.isMetadata(address); }
        private static String unbracketed(String host) {
            return host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
        }
    }

    static final class IpAddresses {
        private static final byte[] V4_MAPPED = hx("00000000000000000000ffff");
        private static final byte[] NAT64 = hx("0064ff9b0000000000000000");
        private static final byte[] NAT64_LOCAL = hx("0064ff9b0001");
        private static final byte[] SIX_TO_FOUR = hx("2002");
        private static final byte[] TEREDO = hx("20010000");
        private static final byte[] AWS_METADATA_V6 = hx("fd000ec2000000000000000000000254");
        static Optional<byte[]> parseLiteral(String text) {
            try { return Optional.of(java.net.InetAddress.ofLiteral(text).getAddress()); }
            catch (IllegalArgumentException notALiteral) { return Optional.empty(); }
        }
        private static Optional<byte[]> embeddedV4(byte[] bytes) {
            byte[] prefix = Arrays.copyOf(bytes, 12);
            if (Arrays.equals(prefix, V4_MAPPED) || Arrays.equals(prefix, NAT64) || startsWith(bytes, NAT64_LOCAL))
                return Optional.of(Arrays.copyOfRange(bytes, 12, 16));
            if (startsWith(bytes, SIX_TO_FOUR)) return Optional.of(Arrays.copyOfRange(bytes, 2, 6));
            if (startsWith(bytes, TEREDO)) {
                byte[] client = Arrays.copyOfRange(bytes, 12, 16);
                for (int i = 0; i < client.length; i++) client[i] = (byte) ~client[i];
                return Optional.of(client);
            }
            if (allZero(prefix) && unsignedInt(bytes, 12) > 1) return Optional.of(Arrays.copyOfRange(bytes, 12, 16));
            return Optional.empty();
        }
        static boolean isLinkLocal(byte[] bytes) {
            if (bytes.length == 16) {
                Optional<byte[]> embedded = embeddedV4(bytes);
                if (embedded.isPresent()) return isLinkLocalV4(embedded.get());
                return octet(bytes, 0) == 0xfe && (octet(bytes, 1) & 0xc0) == 0x80;
            }
            return isLinkLocalV4(bytes);
        }
        private static boolean isLinkLocalV4(byte[] bytes) { return octet(bytes, 0) == 169 && octet(bytes, 1) == 254; }
        static boolean isMetadata(byte[] bytes) {
            if (bytes.length == 16) {
                Optional<byte[]> embedded = embeddedV4(bytes);
                if (embedded.isPresent()) return isMetadataV4(embedded.get());
                return Arrays.equals(bytes, AWS_METADATA_V6);
            }
            return isMetadataV4(bytes);
        }
        private static boolean isMetadataV4(byte[] bytes) {
            int value = (int) unsignedInt(bytes, 0);
            return value == v4(100, 100, 100, 200) || value == v4(192, 0, 0, 192) || value == v4(168, 63, 129, 16);
        }
        private static int v4(int a, int b, int c, int d) { return (a << 24) | (b << 16) | (c << 8) | d; }
        private static boolean startsWith(byte[] bytes, byte[] prefix) {
            return bytes.length >= prefix.length && Arrays.equals(Arrays.copyOf(bytes, prefix.length), prefix);
        }
        private static int octet(byte[] bytes, int index) { return bytes[index] & 0xff; }
        private static long unsignedInt(byte[] bytes, int offset) {
            long value = 0; for (int i = 0; i < 4; i++) value = (value << 8) | octet(bytes, offset + i); return value;
        }
        private static boolean allZero(byte[] bytes) { for (byte b : bytes) if (b != 0) return false; return true; }
        // isUnspecified, isLoopback, isGlobal: from IpAddresses.java, unchanged, for the outbound guard below.
        static boolean isUnspecified(byte[] bytes) {
            if (bytes.length == 16) {
                Optional<byte[]> embedded = embeddedV4(bytes);
                return embedded.map(IpAddresses::isUnspecified).orElseGet(() -> allZero(bytes));
            }
            return octet(bytes, 0) == 0;
        }
        static boolean isLoopback(byte[] bytes) {
            if (bytes.length == 16) {
                Optional<byte[]> embedded = embeddedV4(bytes);
                if (embedded.isPresent()) return isLoopback(embedded.get());
                return allZero(Arrays.copyOf(bytes, 15)) && octet(bytes, 15) == 1;
            }
            return octet(bytes, 0) == 127;
        }
        static boolean isGlobal(byte[] bytes) { return bytes.length == 16 ? isGlobalV6(bytes) : isGlobalV4(bytes); }
        private static boolean isGlobalV4(byte[] bytes) {
            int a = octet(bytes, 0);
            int b = octet(bytes, 1);
            if (a == 0 || a == 10 || a == 127) return false;
            if (a == 100 && b >= 64 && b <= 127) return false;
            if (a == 169 && b == 254) return false;
            if (a == 172 && b >= 16 && b <= 31) return false;
            if (a == 192 && b == 168) return false;
            if (a == 192 && b == 0) return false;
            if (a == 198 && (b == 18 || b == 19)) return false;
            if (a == 198 && b == 51) return false;
            if (a == 203 && b == 0) return false;
            return a < 224;
        }
        private static boolean isGlobalV6(byte[] bytes) {
            Optional<byte[]> embedded = embeddedV4(bytes);
            if (embedded.isPresent()) return isGlobalV4(embedded.get());
            if (allZero(bytes)) return false;
            if (allZero(Arrays.copyOf(bytes, 15)) && octet(bytes, 15) == 1) return false;
            if ((octet(bytes, 0) & 0xfe) == 0xfc) return false;
            if (octet(bytes, 0) == 0xfe && (octet(bytes, 1) & 0xc0) == 0x80) return false;
            if (octet(bytes, 0) == 0xfe && (octet(bytes, 1) & 0xc0) == 0xc0) return false;
            if (startsWith(bytes, hx("20010db8"))) return false;
            return octet(bytes, 0) != 0xff;
        }
        private static byte[] hx(String value) { return java.util.HexFormat.of().parseHex(value); }
    }

    record GitHostAllowlist(List<String> entries, Reserved reserved) {
        @FunctionalInterface interface Reserved { Optional<String> reason(String host, int port); Reserved NONE = (host, port) -> Optional.empty(); }
        GitHostAllowlist { entries = List.copyOf(entries); reserved = reserved == null ? Reserved.NONE : reserved; }
        GitHostAllowlist refusing(Reserved reserved) { return new GitHostAllowlist(entries, reserved); }
        static GitHostAllowlist parse(String configured) {
            return new GitHostAllowlist(Arrays.stream(configured == null ? new String[0] : configured.split(","))
                    .map(entry -> entry.trim().toLowerCase(Locale.ROOT))
                    .filter(entry -> !entry.isEmpty())
                    .map(entry -> entry.startsWith("*.") ? "*." + RepositoryUrl.normalizeHost(entry.substring(2))
                            : RepositoryUrl.normalizeHost(entry))
                    .distinct()
                    .toList(), Reserved.NONE);
        }
        boolean restricts() { return !entries.isEmpty(); }
        boolean permits(String url) {
            if (reservedReason(url).isPresent()) return false;
            if (!restricts()) return true;
            String host;
            try { host = RepositoryUrl.host(url).map(RepositoryUrl::normalizeHost).orElse(""); } catch (IllegalArgumentException unusable) { return false; }
            if (host.isEmpty()) return false;
            return entries.stream().anyMatch(entry -> entry.startsWith("*.") ? host.endsWith(entry.substring(1)) : host.equals(entry));
        }
        private Optional<String> reservedReason(String url) {
            Optional<String> host = RepositoryUrl.host(url);
            OptionalInt port = RepositoryUrl.port(url);
            if (host.isEmpty() || port.isEmpty()) return Optional.empty();
            return reserved.reason(host.get(), port.getAsInt());
        }
        String refusal(String url) {
            Optional<String> endpoint = reservedReason(url);
            if (endpoint.isPresent()) return endpoint.get();
            return "Cloning from " + RepositoryUrl.host(url).orElse("this host") + " is not allowed on this instance; "
                    + "allowed hosts: " + String.join(", ", entries) + ".";
        }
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

    // ---- The outbound guard: ReservedEndpoints, OutboundUrlGuard (validate, validateAndResolveEndpoint,
    // reservedReason) and IpAddresses' predicates, on a fixed resolver (OUTBOUND_NAMES; a literal is itself,
    // any other name resolves to nothing) — the outcomes are pure functions of the strings.
    static final Map<String, String[]> OUTBOUND_NAMES = Map.ofEntries(
            Map.entry("docker-proxy", new String[]{"172.18.0.3"}), Map.entry("db", new String[]{"172.18.0.4"}),
            Map.entry("localhost", new String[]{"127.0.0.1", "::1"}), Map.entry("public.example", new String[]{"93.184.216.34"}),
            Map.entry("mixed.example", new String[]{"93.184.216.34", "10.0.0.1"}), Map.entry("meta.example", new String[]{"169.254.169.254"}),
            Map.entry("v6meta.example", new String[]{"fd00:ec2::254"}), Map.entry("rebind.example", new String[]{"127.0.0.1"}),
            Map.entry("zero.example", new String[]{"0.0.0.0"}), Map.entry("teredo.example", new String[]{"2001:0:1:2::5601:5601"}),
            Map.entry("internal.example", new String[]{"10.1.2.3"}), Map.entry("wire.example", new String[]{"168.63.129.16"}));
    static List<byte[]> outboundResolve(String host) {
        Optional<byte[]> literal = IpAddresses.parseLiteral(host);
        if (literal.isPresent()) return List.of(literal.get());
        String[] answers = OUTBOUND_NAMES.get(host);
        if (answers == null) return List.of();
        List<byte[]> out = new ArrayList<>();
        for (String a : answers) out.add(java.net.InetAddress.ofLiteral(a).getAddress());
        return out;
    }
    interface Reading { List<OutboundUrlGuard.ReservedEndpoint> read(); }
    /** The endpoints read (`host` null: every host), or the refusal. */
    static Object[] reading(Reading r) {
        try {
            List<Object> out = new ArrayList<>();
            for (var e : r.read()) out.add(Jsonl.obj("host", e.host(), "port", e.port(), "what", e.what()));
            return new Object[] {"endpoints", out};
        } catch (IllegalArgumentException e) { return new Object[] {"error", e.getMessage()}; }
    }
    static Object[] with(Object[] members, Object... more) {
        Object[] all = Arrays.copyOf(members, members.length + more.length);
        System.arraycopy(more, 0, all, members.length, more.length);
        return all;
    }
    static void outbound() {
        Jsonl reserved = new Jsonl("vectispire-domain", "reserved_endpoints.jsonl");
        int n = 0;
        for (String d : new String[]{"", "  ", "unix:///var/run/docker.sock", "npipe:////./pipe/docker_engine", "tcp://docker_proxy:2375",
                "tcp://docker-proxy", "https://daemon.internal:2376/", "tcp://[fd00::5]:2375", "TCP://Docker-Proxy:2375/v1",
                "tcp://user:pw@daemon:2376", "http://fd00::5", "tcp://daemon:0", "tcp://daemon:x", "tcp://daemon:+2375", "tcp://[fd00::5",
                "tcp://[fd00::5]x", "ssh://admin@docker-host", "tcp://", "tcp://:2375", "docker-proxy:2375", " tcp://daemon:2375 ",
                "tcp://dae mon:2375", "tcp://daemon:99999"}) {
            reserved.add("docker-%02d".formatted(n++), with(new Object[] {"source", "docker", "dockerHost", d}, reading(() -> ReservedEndpoints.ofDockerHost(d))));
        }
        n = 0;
        for (String d : new String[]{"", "jdbc:sqlite:/tmp/v.db", "jdbc:h2:mem:vectispire", "jdbc:h2:tcp://h2host:9093/~/v",
                "jdbc:h2:SSL://h2host/~/v", "jdbc:h2:tcp:h2host", "jdbc:postgresql://pg:6543/v",
                "jdbc:postgresql://pg_primary,pg_standby:5433/v?targetServerType=primary", "jdbc:postgresql://[fd00::7]/v",
                "jdbc:postgresql:vectispire", "jdbc:mysql://db/vectispire", "jdbc:mysql://user:secret@db_1:3307/vectispire",
                "jdbc:mysql://db-a:3306,db-b:3307/vectispire", "jdbc:mysql:replication://primary,replica/vectispire",
                "jdbc:mysql:loadbalance://lb-a,lb-b/vectispire", "jdbc:mysql://address=(host=db_x)(port=3310)(type=source)/vectispire",
                "jdbc:mysql://(host=db-kv,port=3311,user=v)/vectispire", "jdbc:mysql:///vectispire",
                "jdbc:mariadb:sequential://maria-a,maria-b:3307/vectispire", "jdbc:mysqlx://x/v", "JDBC:MySQL://DB:3306/v",
                "jdbc:mysql://Address=(HOST=[fd00::9])(Port= 3312 )/v", "jdbc:mysql://(host=,port=3313)/v", "jdbc:mysql://(port=3314)/v",
                "jdbc:mysql://(host=a,)/v", "jdbc:mysql://(,host=a)/v", "jdbc:mysql://address=/v", "jdbc:mysql://(host=a,port=)/v",
                "jdbc:mysql://a , b:3307 ,/v", "jdbc:mysql://db:3306?user=x", "jdbc:mysql://u:p@(host=a)@b/v",
                "jdbc:mysql+srv://_mysql._tcp.example.com/vectispire", "jdbc:mysqlx+srv://_x._tcp.example.com/v",
                "jdbc:oracle:thin:@db:1521/v", "jdbc:mysql:vectispire", "jdbc:postgresql://pg:notaport/v", "postgresql://pg/v",
                "jdbc:mysql://user:secret@db:0/v", "jdbc:mysql://user:secret@[fd00::1/v", "jdbc:postgresql:/x", "jdbc:", "jdbc:mysql",
                "jdbc:postgresql://pg:65536/v", "jdbc:postgresql://pg:-5432/v", "jdbc:mysql://(host=a,port=x)/v",
                "jdbc:mysql://db/v?x=(a/b)", "jdbc:mysql://a(b/c)d/v"}) {
            reserved.add("datasource-%02d".formatted(n++), with(new Object[] {"source", "datasource", "datasourceUrl", d}, reading(() -> ReservedEndpoints.ofDatasource(d))));
        }
        n = 0;
        for (String[] k : new String[][]{{"", ""}, {"  ", "443"}, {"10.96.0.1", "443"}, {"10.96.0.1", ""}, {"10.96.0.1", " 6443 "},
                {"fd00::1", "443"}, {"[fd00::1]", ""}, {"kubernetes.default.svc", "8443"}, {"10.96.0.1:8443", ""}, {"10.96.0.1", "https"},
                {"10.96.0.1", "0"}, {" 10.96.0.1 ", "443"}, {"a/b", "443"}}) {
            reserved.add("kubernetes-%02d".formatted(n++), with(new Object[] {"source", "kubernetes", "serviceHost", k[0], "servicePort", k[1]},
                    reading(() -> ReservedEndpoints.ofKubernetesService(k[0], k[1]))));
        }
        reserved.close();
        n = 0;
        Jsonl classes = new Jsonl("vectispire-domain", "ip_classes.jsonl");
        for (String a : new String[]{"169.254.169.254", "::ffff:169.254.169.254", "fe80::1", "2002:a9fe:a9fe::1", "2001:0:1:2::5601:5601",
                "100.100.100.200", "fd00:ec2::254", "192.0.0.192", "168.63.129.16", "0.0.0.0", "0.1.2.3", "::", "::0.1.2.3",
                "127.0.0.1", "127.255.0.1", "::1", "::ffff:127.0.0.9", "2002:7f00:1::", "10.0.0.1", "172.16.0.1", "172.32.0.1",
                "192.168.1.1", "100.64.0.1", "100.128.0.1", "198.18.0.1", "198.51.100.1", "203.0.113.5", "192.0.2.1", "224.0.0.1",
                "fc00::1", "fec0::1", "2001:db8::1", "ff02::1", "93.184.216.34", "2606:4700::1111", "2002:0808:0808::1",
                "64:ff9b::10.0.0.1", "64:ff9b:1::a9fe:a9fe", "2001:0:1:2::80ff:fffe", "1:0:0:0:0:0:0:0", "::2"}) {
            byte[] b = IpAddresses.parseLiteral(a).orElseThrow();
            String text;
            try { text = java.net.InetAddress.getByAddress(b).getHostAddress(); } catch (Exception e) { text = "?"; }
            classes.add("ip-%02d".formatted(n++), "literal", a, "linkLocal", IpAddresses.isLinkLocal(b), "metadata", IpAddresses.isMetadata(b),
                    "unspecified", IpAddresses.isUnspecified(b), "loopback", IpAddresses.isLoopback(b), "global", IpAddresses.isGlobal(b),
                    "text", text);
        }
        classes.close();
        List<OutboundUrlGuard.ReservedEndpoint> endpoints = new ArrayList<>();
        endpoints.addAll(ReservedEndpoints.ofDockerHost("tcp://docker-proxy:2375"));
        endpoints.addAll(ReservedEndpoints.ofDatasource("jdbc:mysql://db,localhost:3307/vectispire"));
        endpoints.addAll(ReservedEndpoints.ofKubernetesService("10.96.0.1", "443"));
        OutboundUrlGuard guard = new OutboundUrlGuard(Golden::outboundResolve, endpoints);
        n = 0;
        Jsonl validate = new Jsonl("vectispire-domain", "guard_urls.jsonl");
        for (String u : new String[]{"", "   ", "http://public.example/x", " https://public.example/x ", "https://mixed.example",
                "http://meta.example", "http://wire.example/", "http://v6meta.example/", "http://teredo.example/", "http://zero.example/",
                "http://169.254.169.254/latest", "http://[fe80::1]/", "http://[::ffff:169.254.169.254]/", "http://2852039166/",
                "http://0x7f.0.0.1/", "http://[::]/", "http://0.0.0.0:2375/", "http://docker-proxy:2375/containers/create",
                "http://DOCKER-PROXY:2375/", "http://172.18.0.3:2375/", "http://172.18.0.3:2376/", "http://db:3306/", "http://db:33060/",
                "http://172.18.0.4:3306/", "http://127.0.0.5:3307/", "http://[::1]:3307/", "http://localhost:3307/", "http://localhost:3306/",
                "http://[::ffff:127.0.0.9]:3307/", "https://10.96.0.1/", "http://10.96.0.1/", "https://node.example:6443/",
                "http://10.0.0.7:10250/pods", "https://internal.example:8443/", "http://docker_proxy:2375/", "https://u@public.example:8443/",
                "ftp://x/", "localhost:8080", "mailto:a@b", "http:///x", "http://a b/", "http://a%2eb/", "HTTP://public.example/",
                "https://[2001:db8::1]/", "http://rebind.example:11434/", "https://public.example:99999/", "http://public.example:0/",
                "http://[fe80::1%25eth0]/", "http://internal.example/", "http://unknown.example/", "//public.example/x",
                "http://[v1.x]/", "https://user:pw@[::1]:3307/"}) {
            String id = "url-%02d".formatted(n++);
            for (OutboundPolicy p : OutboundPolicy.values()) {
                try { validate.add(id + "/" + p, "url", u, "policy", p.name(), "label", "Webhook", "destination", guard.validate(u, p, "Webhook")); }
                catch (UnsafeUrlException e) { validate.add(id + "/" + p, "url", u, "policy", p.name(), "label", "Webhook", "refusal", e.getMessage()); }
            }
        }
        validate.close();
        n = 0;
        Jsonl resolved = new Jsonl("vectispire-domain", "guard_endpoints.jsonl");
        for (Object[] e : new Object[][]{{"public.example", 6514}, {"[2606:4700::1111]", 6514}, {"2606:4700::1111", 514},
                {" ", 514}, {"public.example", 0}, {"public.example", 65536}, {"docker-proxy", 2375}, {"172.18.0.4", 3306},
                {"rebind.example", 514}, {"meta.example", 514}, {"node.example", 10250}, {"unknown.example", 514}, {"[::1", 3307}}) {
            String id = "endpoint-%02d".formatted(n++);
            for (OutboundPolicy p : OutboundPolicy.values()) {
                Object[] asked = {"host", e[0], "port", e[1], "policy", p.name(), "label", "SIEM"};
                try {
                    var d = guard.validateAndResolveEndpoint((String) e[0], (Integer) e[1], p, "SIEM");
                    List<String> addresses = new ArrayList<>();
                    for (var a : d.addresses()) addresses.add(a.getHostAddress());
                    resolved.add(id + "/" + p, with(asked, "destination", Jsonl.obj("url", d.url(), "host", d.host(), "addresses", addresses)));
                } catch (UnsafeUrlException x) { resolved.add(id + "/" + p, with(asked, "refusal", x.getMessage())); }
            }
        }
        resolved.close();
        n = 0;
        Jsonl reasons = new Jsonl("vectispire-domain", "guard_reserved.jsonl");
        for (Object[] e : new Object[][]{{"db", 3306}, {"DB", 33060}, {"[::1]", 3307}, {"127.0.0.1", 3307}, {"localhost", 3307},
                {"10.96.0.1", 443}, {"anything.example", 6443}, {"x", 10250}, {" ", 3306}, {"public.example", 3306},
                {"docker-proxy", 2376}, {"172.18.0.3", 2375}, {"[172.18.0.4", 3306}, {"172.18.0.4]", 3306}, {" db ", 3306},
                {"unknown.example", 3307}, {"0.0.0.0", 3307}, {"::ffff:127.0.0.1", 3307}, {"10.96.0.1", 6443}, {"db", 99999}})
            reasons.add("reserved-%02d".formatted(n++), "host", e[0], "port", e[1], "label", "Repository URL",
                    "reason", guard.reservedReason((String) e[0], (Integer) e[1], "Repository URL").orElse(null));
        reasons.close();
        Jsonl clones = new Jsonl("vectispire-domain", "allowlist_guard.jsonl");
        String[] settings = {"", "db,*.example"};
        String[] urls = {"http://db:3306/x.git", "ssh://git@db:33060/x.git", "git@localhost:a/b",
                "https://localhost:3307/x.git", "https://10.96.0.1/x.git", "https://forge.example:6443/x.git",
                "ssh://git@[::1]:3307/x.git", "https://db/x.git", "https://public.example/x.git", "git://docker-proxy:2375/x"};
        for (int i = 0; i < settings.length; i++)
            for (int j = 0; j < urls.length; j++) {
                String l = settings[i], u = urls[j];
                GitHostAllowlist list = GitHostAllowlist.parse(l)
                        .refusing((host, port) -> guard.reservedReason(host, port, "Repository URL"));
                clones.add("setting-%d/url-%02d".formatted(i, j), "setting", l, "url", u, "permits", list.permits(u),
                        "refusal", list.permits(u) ? null : list.refusal(u));
            }
        clones.close();
    }

    // ---- OutboundUrlGuard, OutboundPolicy, ReservedEndpoints (vectispire-common/…/domain/net), copied with their
    // logic unchanged (javadoc and imports dropped; ReservedEndpoint qualified); IpAddresses is the copy above.
    static class UnsafeUrlException extends RuntimeException {
        UnsafeUrlException(String message) { super(message); }
    }
    static enum OutboundPolicy {

        PUBLIC_ONLY,

        INTERNAL_ALLOWED,

        INTERNAL_REQUIRED
    }
    static final class OutboundUrlGuard {

        private static final Set<String> ALLOWED_SCHEMES = Set.of("http", "https");

        @FunctionalInterface
        public interface HostResolver {
            List<byte[]> resolve(String hostname);
        }

        public record ReservedEndpoint(String host, int port, String what) {

            public static final String EVERY_HOST = "*";

            public static ReservedEndpoint onEveryHost(int port, String what) {
                return new ReservedEndpoint(EVERY_HOST, port, what);
            }

            boolean everyHost() {
                return EVERY_HOST.equals(host);
            }
        }

        private final HostResolver resolver;
        private final List<ReservedEndpoint> reserved;

        public OutboundUrlGuard() {
            this(OutboundUrlGuard::resolveHostname);
        }

        public OutboundUrlGuard(HostResolver resolver) {
            this(resolver, List.of());
        }

        public OutboundUrlGuard(List<ReservedEndpoint> reserved) {
            this(OutboundUrlGuard::resolveHostname, reserved);
        }

        public OutboundUrlGuard(HostResolver resolver, List<ReservedEndpoint> reserved) {
            this.resolver = resolver;
            this.reserved = List.copyOf(reserved);
        }

        public record Destination(String url, String host, List<InetAddress> addresses) {}

        public Destination validateAndResolve(String url, OutboundPolicy policy, String label) {
            return pinned(check(url, policy, label), label);
        }

        public Destination validateAndResolveEndpoint(String host, int port, OutboundPolicy policy, String label) {
            String hostname = host == null ? "" : host.trim().replaceAll("^\\[|]$", "");
            if (hostname.isEmpty()) {
                throw new UnsafeUrlException(label + ": missing host.");
            }
            if (port < 1 || port > 65_535) {
                throw new UnsafeUrlException(label + ": the port must be between 1 and 65535.");
            }
            String written = (hostname.contains(":") ? "[" + hostname + "]" : hostname) + ":" + port;
            return pinned(checkHost(written, hostname, port, policy, label), label);
        }

        private Destination pinned(Checked checked, String label) {
            List<InetAddress> addresses = new ArrayList<>();
            for (byte[] address : checked.addresses()) {
                try {
                    addresses.add(InetAddress.getByAddress(checked.host(), address));
                } catch (UnknownHostException impossible) {
                    // `getByAddress` only rejects a wrong length, and these came from a parser.
                    throw new UnsafeUrlException(label + ": unusable address for " + checked.host() + ".");
                }
            }
            return new Destination(checked.url(), checked.host(), List.copyOf(addresses));
        }

        public String validate(String url, OutboundPolicy policy, String label) {
            return check(url, policy, label).url();
        }

        private record Checked(String url, String host, List<byte[]> addresses) {}

        private Checked check(String url, OutboundPolicy policy, String label) {
            String candidate = url == null ? "" : url.trim();
            if (candidate.isEmpty()) {
                throw new UnsafeUrlException(label + ": empty value.");
            }

            URI parsed;
            try {
                parsed = new URI(candidate);
            } catch (Exception unreadable) {
                throw new UnsafeUrlException(label + ": unreadable URL.");
            }

            String scheme = parsed.getScheme() == null ? "" : parsed.getScheme().toLowerCase(Locale.ROOT);
            if (!ALLOWED_SCHEMES.contains(scheme)) {
                throw new UnsafeUrlException(label + ": scheme \"" + (scheme.isEmpty() ? "(none)" : scheme)
                        + "\" is not allowed (expected: https, http).");
            }

            String hostname = hostOf(parsed);
            if (hostname.isEmpty()) {
                throw new UnsafeUrlException(label + ": missing host.");
            }
            return checkHost(candidate, hostname, portOf(parsed, scheme), policy, label);
        }

        private Checked checkHost(String candidate, String hostname, int port, OutboundPolicy policy, String label) {
            List<byte[]> addresses = resolver.resolve(hostname);

            if (policy == OutboundPolicy.INTERNAL_REQUIRED && addresses.isEmpty()) {
                // Failing open is defensible for "is this private?" — the request would fail
                // anyway. It is not defensible for "this *must* be private": an unresolvable name
                // proves nothing, and this check is what separates the scanned source code from an
                // external host.
                throw new UnsafeUrlException(label + ": the host could not be resolved, so it cannot be verified as "
                        + "internal — and this endpoint receives source code.");
            }

            for (byte[] address : addresses) {
                check(address, policy, label);
            }
            refuseReserved(hostname, port, addresses, label);
            return new Checked(candidate, hostname, addresses);
        }

        private static void check(byte[] address, OutboundPolicy policy, String label) {
            String text = textOf(address);

            if (IpAddresses.isLinkLocal(address)) {
                throw new UnsafeUrlException(label + ": the host resolves to a link-local address (" + text
                        + "), used by instance metadata services.");
            }
            if (IpAddresses.isMetadata(address)) {
                throw new UnsafeUrlException(label + ": the host resolves to " + text + ", a cloud provider's instance "
                        + "metadata address.");
            }
            if (IpAddresses.isUnspecified(address)) {
                throw new UnsafeUrlException(label + ": the host resolves to the unspecified address (" + text
                        + "), which reaches this machine. Name the destination itself.");
            }

            boolean global = IpAddresses.isGlobal(address);
            if (policy == OutboundPolicy.PUBLIC_ONLY && !global) {
                throw new UnsafeUrlException(label + ": the host resolves to a private or local address (" + text
                        + "). A public destination is expected here.");
            }
            if (policy == OutboundPolicy.INTERNAL_REQUIRED && global) {
                throw new UnsafeUrlException(label + ": the host resolves to a public address (" + text
                        + "). A local or internal destination is expected here — this endpoint receives source code.");
            }
        }

        private void refuseReserved(String hostname, int port, List<byte[]> addresses, String label) {
            for (ReservedEndpoint endpoint : reserved) {
                if (endpoint.port() != port) {
                    continue;
                }
                boolean sameHost = endpoint.everyHost() || endpoint.host().equalsIgnoreCase(hostname);
                if (!sameHost) {
                    List<byte[]> own = resolver.resolve(endpoint.host());
                    sameHost = addresses.stream().anyMatch(address -> own.stream().anyMatch(o -> Arrays.equals(o, address)
                            || IpAddresses.isLoopback(o) && IpAddresses.isLoopback(address)));
                }
                if (sameHost && endpoint.everyHost()) {
                    throw new UnsafeUrlException(label + ": " + hostname + ":" + port + " is refused — in a Kubernetes "
                            + "cluster, port " + port + " is " + endpoint.what() + "'s, which no setting may send requests to.");
                }
                if (sameHost) {
                    throw new UnsafeUrlException(label + ": " + hostname + ":" + port + " is " + endpoint.what()
                            + ", which no setting may send requests to.");
                }
            }
        }

        public Optional<String> reservedReason(String host, int port, String label) {
            String hostname = host == null ? "" : host.trim().replaceAll("^\\[|]$", "");
            if (hostname.isEmpty()) {
                return Optional.empty();
            }
            try {
                refuseReserved(hostname, port, resolver.resolve(hostname), label);
                return Optional.empty();
            } catch (UnsafeUrlException refused) {
                return Optional.of(refused.getMessage());
            }
        }

        private static int portOf(URI parsed, String scheme) {
            if (parsed.getPort() > 0) {
                return parsed.getPort();
            }
            return "https".equals(scheme) ? 443 : 80;
        }

        public Optional<String> unsafeReason(String url, OutboundPolicy policy, String label) {
            try {
                validate(url, policy, label);
                return Optional.empty();
            } catch (UnsafeUrlException refused) {
                return Optional.of(refused.getMessage());
            }
        }

        private static String hostOf(URI parsed) {
            String host = parsed.getHost();
            if (host == null) {
                // `URI` returns null for a host it considers malformed, which includes some literal
                // IPv6 forms. Falling back to the authority keeps those parseable rather than
                // letting them through as "no host".
                String authority = parsed.getAuthority();
                host = authority == null ? "" : authority;
            }
            // Brackets around a literal IPv6 are syntax, not part of the address.
            return host.replaceAll("^\\[|]$", "");
        }

        private static List<byte[]> resolveHostname(String hostname) {
            Optional<byte[]> literal = IpAddresses.parseLiteral(hostname);
            if (literal.isPresent()) {
                return List.of(literal.get());
            }

            try {
                List<byte[]> addresses = new ArrayList<>();
                for (InetAddress address : InetAddress.getAllByName(hostname)) {
                    addresses.add(address.getAddress());
                }
                return addresses;
            } catch (UnknownHostException unresolvable) {
                // Refusing on a resolution failure would make the settings screen unusable at the
                // slightest DNS hiccup, and the request itself would fail anyway. The one policy
                // for which that is not good enough is handled by the caller.
                return List.of();
            }
        }

        private static String textOf(byte[] address) {
            try {
                return InetAddress.getByAddress(address).getHostAddress();
            } catch (UnknownHostException impossible) {
                // `getByAddress` only rejects a wrong length, and these come from a parser.
                return java.util.HexFormat.of().formatHex(address);
            }
        }
    }
    static final class ReservedEndpoints {

        private ReservedEndpoints() {}

        private static final String DOCKER = "the Docker daemon";
        private static final String DATABASE = "the database";
        private static final String KUBERNETES = "the Kubernetes API";

        public static final int KUBERNETES_API_SERVER_PORT = 6443;

        public static final int KUBELET_PORT = 10250;

        public static List<OutboundUrlGuard.ReservedEndpoint> ofKubernetesService(String host, String port) {
            if (host == null || host.isBlank()) {
                return List.of();
            }
            String source = "KUBERNETES_SERVICE_HOST " + host.trim();
            HostPort endpoint = hostPort(host.trim().contains(":") && !host.trim().startsWith("[")
                    ? "[" + host.trim() + "]" : host.trim(), 443, source);
            int servicePort = port == null || port.isBlank() ? endpoint.port() : port(source, port);
            return List.of(new OutboundUrlGuard.ReservedEndpoint(endpoint.host(), servicePort, KUBERNETES),
                    OutboundUrlGuard.ReservedEndpoint.onEveryHost(KUBERNETES_API_SERVER_PORT, "the Kubernetes API server"),
                    OutboundUrlGuard.ReservedEndpoint.onEveryHost(KUBELET_PORT, "the kubelet"));
        }

        public static List<OutboundUrlGuard.ReservedEndpoint> ofDockerHost(String dockerHost) {
            if (dockerHost == null || dockerHost.isBlank()) {
                return List.of();
            }
            String value = dockerHost.trim();
            int separator = value.indexOf("://");
            String scheme = separator < 0 ? "" : value.substring(0, separator).toLowerCase(Locale.ROOT);
            switch (scheme) {
                case "unix", "npipe" -> {
                    return List.of();
                }
                case "tcp", "http", "https" -> {
                    String authority = authority(value.substring(separator + 3));
                    HostPort endpoint = hostPort(withoutUserInfo(authority), -1, "DOCKER_HOST " + value);
                    if (endpoint.port() > 0) {
                        return List.of(new OutboundUrlGuard.ReservedEndpoint(endpoint.host(), endpoint.port(), DOCKER));
                    }
                    return List.of(new OutboundUrlGuard.ReservedEndpoint(endpoint.host(), 2375, DOCKER),
                            new OutboundUrlGuard.ReservedEndpoint(endpoint.host(), 2376, DOCKER));
                }
                default -> throw new IllegalArgumentException("DOCKER_HOST \"" + value + "\" is not a form Vectispire can "
                        + "read the daemon's address from (unix://, npipe://, tcp://, http:// or https://), so it cannot "
                        + "keep settings from sending requests to the daemon. Correct it, or unset it to use the socket.");
            }
        }

        public static List<OutboundUrlGuard.ReservedEndpoint> ofDatasource(String jdbcUrl) {
            if (jdbcUrl == null || jdbcUrl.isBlank()) {
                return List.of();
            }
            String value = jdbcUrl.trim();
            String lower = value.toLowerCase(Locale.ROOT);
            if (!lower.startsWith("jdbc:")) {
                throw unreadable(value, "it does not start with jdbc:");
            }
            String rest = value.substring("jdbc:".length());
            String vendor = rest.contains(":") ? rest.substring(0, rest.indexOf(':')).toLowerCase(Locale.ROOT) : "";
            return switch (vendor) {
                case "sqlite" -> List.of();
                case "h2" -> {
                    // Embedded, in memory or in a file, unless it names a server.
                    String h2 = rest.substring(3).toLowerCase(Locale.ROOT);
                    if (h2.startsWith("tcp:") || h2.startsWith("ssl:")) {
                        yield hostList(value, afterSlashes(value, rest.substring(3 + 4)), 9092, List.of());
                    }
                    yield List.of();
                }
                case "postgresql" -> {
                    String after = rest.substring("postgresql:".length());
                    // `jdbc:postgresql:database` is the driver's short form for localhost.
                    yield after.startsWith("//")
                            ? hostList(value, afterSlashes(value, after), 5432, List.of())
                            : List.of(new OutboundUrlGuard.ReservedEndpoint("localhost", 5432, DATABASE));
                }
                case "mysql", "mariadb", "mysqlx" -> {
                    int slashes = rest.indexOf("//");
                    if (slashes < 0) {
                        throw unreadable(value, "it names no host");
                    }
                    // `mysql:replication:`, `mysql:loadbalance:`, `mariadb:sequential:`… change how the
                    // hosts are used, not where they are.
                    boolean x = vendor.equals("mysqlx");
                    int port = x ? 33060 : 3306;
                    List<Integer> alsoReserved = vendor.equals("mysql") && !x ? List.of(33060) : List.of();
                    yield hostList(value, afterSlashes(value, rest.substring(slashes)), port, alsoReserved);
                }
                case "mysql+srv", "mysqlx+srv" -> throw unreadable(value,
                        "its hosts are looked up in DNS SRV records and are not in the URL; name the hosts instead");
                default -> throw unreadable(value, "it is not a PostgreSQL, MySQL or MariaDB URL");
            };
        }

        private static String afterSlashes(String url, String fromSlashes) {
            if (!fromSlashes.startsWith("//")) {
                throw unreadable(url, "it names no host");
            }
            String authority = fromSlashes.substring(2);
            int depth = 0;
            for (int index = 0; index < authority.length(); index++) {
                char c = authority.charAt(index);
                if (c == '(') {
                    depth++;
                } else if (c == ')') {
                    depth--;
                } else if (depth == 0 && (c == '/' || c == '?')) {
                    return authority.substring(0, index);
                }
            }
            return authority;
        }

        private static List<OutboundUrlGuard.ReservedEndpoint> hostList(String url, String authority, int defaultPort, List<Integer> alsoReserved) {
            List<OutboundUrlGuard.ReservedEndpoint> endpoints = new ArrayList<>();
            for (String spec : topLevel(withoutUserInfo(authority))) {
                HostPort endpoint = hostSpec(url, spec.trim(), defaultPort);
                endpoints.add(new OutboundUrlGuard.ReservedEndpoint(endpoint.host(), endpoint.port(), DATABASE));
                for (int port : alsoReserved) {
                    endpoints.add(new OutboundUrlGuard.ReservedEndpoint(endpoint.host(), port, DATABASE));
                }
            }
            return List.copyOf(endpoints);
        }

        private static HostPort hostSpec(String url, String spec, int defaultPort) {
            if (spec.isEmpty()) {
                return new HostPort("localhost", defaultPort);
            }
            String lower = spec.toLowerCase(Locale.ROOT);
            if (lower.startsWith("address=") || spec.startsWith("(")) {
                String host = null;
                String port = null;
                for (String pair : spec.substring(lower.startsWith("address=") ? "address=".length() : 0)
                        .replace(")(", ",").replace("(", "").replace(")", "").split(",")) {
                    int equals = pair.indexOf('=');
                    if (equals < 0) {
                        throw unreadable(url, "\"" + spec + "\" is not a host");
                    }
                    String key = pair.substring(0, equals).trim().toLowerCase(Locale.ROOT);
                    if (key.equals("host")) {
                        host = pair.substring(equals + 1).trim();
                    } else if (key.equals("port")) {
                        port = pair.substring(equals + 1).trim();
                    }
                }
                String name = host == null || host.isEmpty() ? "localhost" : host.replaceAll("^\\[|]$", "");
                return new HostPort(name, port == null ? defaultPort : port(url, port));
            }
            return hostPort(spec, defaultPort, url);
        }

        private static HostPort hostPort(String spec, int defaultPort, String source) {
            String host;
            String port = null;
            if (spec.startsWith("[")) {
                int close = spec.indexOf(']');
                if (close < 0) {
                    throw unreadable(source, "\"" + spec + "\" is not a host");
                }
                host = spec.substring(1, close);
                String tail = spec.substring(close + 1);
                if (tail.startsWith(":")) {
                    port = tail.substring(1);
                } else if (!tail.isEmpty()) {
                    throw unreadable(source, "\"" + spec + "\" is not a host");
                }
            } else {
                int colon = spec.indexOf(':');
                host = colon < 0 ? spec : spec.substring(0, colon);
                port = colon < 0 ? null : spec.substring(colon + 1);
            }
            if (host.isEmpty() || host.chars().anyMatch(c -> c <= ' ' || c == '/' || c == '@' || c == '(' || c == ')')) {
                throw unreadable(source, "\"" + spec + "\" is not a host");
            }
            return new HostPort(host, port == null || port.isEmpty() ? defaultPort : port(source, port));
        }

        private static int port(String source, String port) {
            try {
                int value = Integer.parseInt(port.trim());
                if (value >= 1 && value <= 65_535) {
                    return value;
                }
            } catch (NumberFormatException notANumber) {
                // Refused below, with the value that was not a port.
            }
            throw unreadable(source, "\"" + port + "\" is not a port");
        }

        private static List<String> topLevel(String authority) {
            List<String> parts = new ArrayList<>();
            int depth = 0;
            int start = 0;
            for (int index = 0; index < authority.length(); index++) {
                char c = authority.charAt(index);
                if (c == '(') {
                    depth++;
                } else if (c == ')') {
                    depth--;
                } else if (c == ',' && depth == 0) {
                    parts.add(authority.substring(start, index));
                    start = index + 1;
                }
            }
            parts.add(authority.substring(start));
            return parts;
        }

        private static String authority(String afterScheme) {
            int slash = afterScheme.indexOf('/');
            return slash < 0 ? afterScheme : afterScheme.substring(0, slash);
        }

        private static String withoutUserInfo(String authority) {
            int depth = 0;
            int at = -1;
            for (int index = 0; index < authority.length(); index++) {
                char c = authority.charAt(index);
                if (c == '(') {
                    depth++;
                } else if (c == ')') {
                    depth--;
                } else if (c == '@' && depth == 0) {
                    at = index;
                }
            }
            return at < 0 ? authority : authority.substring(at + 1);
        }

        private static IllegalArgumentException unreadable(String source, String why) {
            // The value itself is not repeated for a datasource URL: it may carry a password.
            String named = source.regionMatches(true, 0, "jdbc:", 0, 5) ? "The datasource URL" : source;
            return new IllegalArgumentException(named + " cannot be read for the hosts it connects to — " + why
                    + ". Vectispire refuses to start rather than let settings send requests to its own infrastructure.");
        }

        private record HostPort(String host, int port) {}
    }
}
