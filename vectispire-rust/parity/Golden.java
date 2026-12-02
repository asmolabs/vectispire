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
        repositoryUrls();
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
    static void repositoryUrls() {
        for (String u : URLS) {
            System.out.println("URL_VALIDATE " + q(u) + " " + q(RepositoryUrl.validate(u).orElse(null)));
            System.out.println("URL_HOST " + q(u) + " " + q(RepositoryUrl.host(u).orElse(null)));
            var port = RepositoryUrl.port(u);
            System.out.println("URL_PORT " + q(u) + " " + (port.isPresent() ? Integer.toString(port.getAsInt()) : "-"));
            System.out.println("URL_IDENTITY " + q(u) + " " + q(RepositoryUrl.identity(u).orElse(null)));
            System.out.println("URL_HTTPS " + q(u) + " " + RepositoryUrl.isHttps(u));
            System.out.println("URL_CREDENTIAL " + q(u) + " " + RepositoryUrl.carriesCredential(u));
        }
        for (String h : new String[]{"GitLab.Example.ORG.", "  host  ", "Korg.example", "a_b", "1.2.3.4", "169.254.169.254",
                "2852039166", "", "a".repeat(254), "a".repeat(253), "host:443", "-a.com", "a-.com", "xn--x.com", "a..b", "[::1]",
                "fe80::1", "https://h", "hé", "İx.com", "trailing..."}) {
            String out;
            try { out = q(RepositoryUrl.normalizeHost(h)); } catch (IllegalArgumentException e) { out = "ERR " + q(e.getMessage()); }
            System.out.println("NORMALIZE_HOST " + q(h) + " " + out);
        }
        for (String[] p : new String[][]{{"https://GitHub.com./x", "github.com"}, {"git@github.com:a/b", "GITHUB.COM."},
                {"https://github.com/x", "gitlab.com"}, {"https://[::1]/x", "[::1]"}, {"https://allowed.example#@x/y", "allowed.example"}})
            System.out.println("HAS_HOST " + q(p[0]) + " " + q(p[1]) + " " + RepositoryUrl.hasHost(p[0], p[1]));
        String[] lists = {"", "  ", "GitLab.Corp.Example, *.forge.example", "gitlab.corp.example", "10.0.0.5", "github.com.,GITHUB.com",
                "*.example.org", "https://gitlab.corp.example", "*.", "*", "169.254.169.254", "a..b", "[::1]", "a,,b", "x,*.169.254.169.254"};
        String[] probes = {"https://gitlab.corp.example/team/a.git", "git@gitlab.corp.example:team/a.git",
                "ssh://git@gitlab.corp.example:2222/team/a.git", "https://eu.forge.example/a.git", "https://forge.example/a.git",
                "https://gitlab.corp.example.evil.net/a.git", "https://evilforge.example/a.git", "https://github.com/a/b.git",
                "https://GitHub.com./a/b.git", "https://10.0.0.5/x", "https://gitlab.corp.example#@evil.example/a.git",
                "https://gitlab.corp.example?@evil.example/a.git", "https://a.b.example.org/x", "https://[::1]/x", "not a url", ""};
        for (String l : lists) {
            GitHostAllowlist list;
            try { list = GitHostAllowlist.parse(l); } catch (IllegalArgumentException e) {
                System.out.println("ALLOWLIST_PARSE " + q(l) + " ERR " + q(e.getMessage())); continue; }
            System.out.println("ALLOWLIST_PARSE " + q(l) + " " + q(String.join(", ", list.entries())) + " restricts=" + list.restricts());
            for (String u : probes) {
                System.out.println("ALLOWLIST_PERMITS " + q(l) + " " + q(u) + " " + list.permits(u));
                if (!list.permits(u)) System.out.println("ALLOWLIST_REFUSAL " + q(l) + " " + q(u) + " " + q(list.refusal(u)));
            }
        }
        GitHostAllowlist.Reserved database = (host, port) -> host.equals("db.internal") && port == 3306
                ? Optional.of("db.internal:3306 is the database") : Optional.empty();
        for (String l : new String[]{"", "db.internal"})
            for (String u : new String[]{"http://db.internal:3306/x.git", "https://db.internal/x.git", "git@db.internal:a/b"}) {
                GitHostAllowlist list = GitHostAllowlist.parse(l).refusing(database);
                System.out.println("ALLOWLIST_RESERVED " + q(l) + " " + q(u) + " " + list.permits(u) + " " + q(list.refusal(u)));
            }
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
}
