// Golden vectors for the SIEM export: the CEF line, its RFC 5424 syslog message and octet-counted frame, the
// minimum-severity filter, the endpoint's reading per protocol, and the queued event as Jackson stores it in
// t_outbox_message. JDK only — no classpath.
//
// The logic below is copied from vectispire-common's CefEvent, SecurityEventType, SiemSeverityFilter,
// SyslogMessage and SiemEndpoint, and from vectispire-core's SiemEvents.QueuedEvent, as written, with two
// substitutions a JDK-only program needs: InvalidInputException is an IllegalArgumentException carrying the same
// sentence, and Jackson's writer is the small one at the bottom (Notifications.java's: record components in
// declaration order, nulls written, `\b \t \n \f \r` short, other controls as an upper-case six-character escape).
//
// What it proves: the strings themselves — the escapes, the control characters, the header, the priority, the
// UTC timestamp, the byte count, java.net.URI's and InetAddress.ofLiteral's readings — are the JVM's.
//
// Prints Rust consts. Regenerate: java vectispire-rust/parity/Siem.java
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public class Siem {

    enum Outcome { SUCCESS("success"), FAILURE("failure"), DETECTED("detected");
        final String wire; Outcome(String w) { wire = w; } }

    enum Severity { CRITICAL, HIGH, MEDIUM, LOW, NEGLIGIBLE, UNKNOWN }

    // ---- SecurityEventType, its table as written ----
    enum Type {
        CRITICAL_KEV_DETECTED("VECTI-SEC-002", "Actively exploited vulnerability (KEV) detected", 10, Outcome.DETECTED),
        SECURITY_GATE_FAILED("VECTI-SEC-003", "Security gate refused a build", 7, Outcome.FAILURE),
        TRIAGE_SETTLED("VECTI-SEC-005", "Finding settled by triage", 5, Outcome.SUCCESS),
        MFA_BACKUP_CODE_USED("VECTI-SEC-006", "MFA backup code consumed", 6, Outcome.SUCCESS),
        SIGN_IN_THROTTLED("VECTI-SEC-007", "Sign-in failure ceiling reached", 7, Outcome.FAILURE),
        MFA_FAILURE_CEILING("VECTI-SEC-008", "MFA failure ceiling reached", 7, Outcome.FAILURE),
        BEARER_TOKEN_THROTTLED("VECTI-SEC-009", "Bearer token failure ceiling reached", 7, Outcome.FAILURE),
        ACCOUNT_CHANGED("VECTI-SEC-010", "Account privileges or credentials changed", 6, Outcome.SUCCESS),
        ACCESS_GRANT_CHANGED("VECTI-SEC-011", "Team access grant changed", 6, Outcome.SUCCESS),
        API_KEY_ISSUED("VECTI-SEC-012", "API key issued", 5, Outcome.SUCCESS),
        API_KEY_REVOKED("VECTI-SEC-013", "API key revoked", 4, Outcome.SUCCESS),
        AGENT_CHANGED("VECTI-SEC-014", "Agent declared or its credentials changed", 6, Outcome.SUCCESS),
        AGENT_RESULT_REFUSED("VECTI-SEC-015", "Agent result refused: attestation did not verify", 8, Outcome.FAILURE),
        TRIAGE_APPROVED("VECTI-SEC-016", "Four-eyes triage request approved", 5, Outcome.SUCCESS),
        TRIAGE_REFUSED("VECTI-SEC-017", "Four-eyes triage request refused", 4, Outcome.FAILURE),
        AUDIT_CHAIN_BROKEN("VECTI-SEC-018", "Audit log integrity verification failed", 10, Outcome.FAILURE),
        SECURITY_SETTING_CHANGED("VECTI-SEC-019", "Security-relevant setting changed", 6, Outcome.SUCCESS),
        AGENT_SEALING_KEY_REFUSED("VECTI-SEC-020", "Agent sealing key refused: signature or generation did not verify", 8,
                Outcome.FAILURE),
        PLUGIN_CHANGED("VECTI-SEC-021", "Analysis plugin registered, changed or activated", 6, Outcome.SUCCESS),
        SARIF_SOURCE_CHANGED("VECTI-SEC-022", "SARIF import source declared or changed", 6, Outcome.SUCCESS),
        SARIF_IMPORT_REFUSED("VECTI-SEC-023", "SARIF import refused: undeclared source, scope or tool", 5, Outcome.FAILURE),
        CHECKLIST_TEMPLATE_CHANGED("VECTI-SEC-024", "Checklist template version published or retired", 6, Outcome.SUCCESS),
        CHECKLIST_SIGNED_OFF("VECTI-SEC-025", "Checklist signed off", 5, Outcome.SUCCESS),
        CHECKLIST_SIGN_OFF_REFUSED("VECTI-SEC-026", "Checklist sign-off refused or returned", 5, Outcome.FAILURE),
        REPORT_IMPORT_REFUSED("VECTI-SEC-027", "Report import refused: undeclared source, kind or scope", 5, Outcome.FAILURE),
        SIEM_EXPORT_STOPPED("VECTI-SEC-028", "SIEM export switched off or redirected", 7, Outcome.SUCCESS),
        SECRET_LEAK_DETECTED("VECTI-SEC-029", "Secret leaked in source code", 8, Outcome.DETECTED),
        SLA_BREACHED("VECTI-SEC-030", "Remediation deadline passed", 6, Outcome.DETECTED, true),
        REPORT_PLUGIN_CHANGED("VECTI-SEC-031", "Report plugin registered, changed, approved, activated or withdrawn", 6,
                Outcome.SUCCESS),
        PROJECT_EXPORTED("VECTI-SEC-032", "Project export left the platform", 4, Outcome.SUCCESS),
        REPORT_PLUGIN_REFUSED("VECTI-SEC-033", "Report plugin refused, or its output refused", 6, Outcome.FAILURE),
        FORGE_CONNECTION_CHANGED("VECTI-SEC-034", "Forge connection created, its token or trust replaced, or deleted", 6,
                Outcome.SUCCESS),
        FORGE_IMPORT_APPLIED("VECTI-SEC-035", "Repositories imported from a forge", 5, Outcome.SUCCESS),
        FORGE_CONNECTION_REFUSED("VECTI-SEC-036", "Forge connection refused: blocked destination, write scope, or a "
                + "credential presented to another host", 5, Outcome.FAILURE),
        TRACKER_CONTRADICTS_TRIAGE("VECTI-SEC-037", "A tracker contradicts a settled triage decision", 4,
                Outcome.DETECTED),
        INTEGRATION_TOKEN_EXPIRING("VECTI-SEC-038", "Integration token expires soon", 4, Outcome.DETECTED),
        INTEGRATION_TOKEN_STOPPED("VECTI-SEC-039", "Integration token stopped working: expired or refused", 7,
                Outcome.FAILURE),
        INTEGRATION_TOKEN_RESTORED("VECTI-SEC-040", "Integration token working again", 2, Outcome.SUCCESS),
        PING_TEST("VECTI-SEC-999", "SIEM connector health check", 1, Outcome.SUCCESS);

        final String signatureId; final String description; final int cefSeverity; final Outcome outcome;
        final boolean followsIssueSeverity;
        Type(String id, String d, int s, Outcome o) { this(id, d, s, o, false); }
        Type(String id, String d, int s, Outcome o, boolean f) {
            signatureId = id; description = d; cefSeverity = s; outcome = o; followsIssueSeverity = f; }

        static int cefSeverityOf(Severity issueSeverity) {
            return switch (issueSeverity) {
                case CRITICAL -> 8;
                case HIGH -> 7;
                case MEDIUM -> 5;
                case LOW, NEGLIGIBLE, UNKNOWN -> 3;
            };
        }
    }

    // ---- CefEvent ----
    record Event(Type eventType, Instant timestamp, String message, Map<String, String> extensions, int cefSeverity) {
        String toCefString(String deviceVersion) {
            String header = "CEF:0|Vectispire|ASPM|"
                    + escapeHeader(deviceVersion) + "|"
                    + escapeHeader(eventType.signatureId) + "|"
                    + escapeHeader(eventType.description) + "|"
                    + cefSeverity + "|";
            Map<String, String> ext = new LinkedHashMap<>();
            ext.put("rt", String.valueOf(timestamp.toEpochMilli()));
            ext.put("outcome", eventType.outcome.wire);
            ext.putAll(extensions);
            if (message != null && !message.isBlank()) {
                ext.put("msg", message);
            }
            return header + ext.entrySet().stream()
                    .map(entry -> entry.getKey() + "=" + escapeExtensionValue(entry.getValue()))
                    .collect(Collectors.joining(" "));
        }
    }

    static String escapeHeader(String value) {
        if (value == null) return "";
        return neutralizeControls(value.replace("\\", "\\\\").replace("|", "\\|"));
    }

    static String escapeExtensionValue(String value) {
        if (value == null) return "";
        String escaped = value.replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\r").replace("\n", "\\n");
        return neutralizeControls(escaped);
    }

    static String neutralizeControls(String value) {
        StringBuilder out = new StringBuilder(value.length());
        value.codePoints().forEach(c -> {
            boolean control = c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0) || c == 0x2028 || c == 0x2029;
            out.appendCodePoint(control ? ' ' : c);
        });
        return out.toString();
    }

    static class Builder {
        final Type eventType; final Instant timestamp; String message;
        final Map<String, String> extensions = new LinkedHashMap<>(); int cefSeverity;
        Builder(Type t, Instant ts) { eventType = t; timestamp = ts; cefSeverity = t.cefSeverity; }
        Builder issueSeverity(Severity s) {
            if (!eventType.followsIssueSeverity) throw new IllegalStateException();
            cefSeverity = Type.cefSeverityOf(s); return this; }
        Builder message(String m) { message = m; return this; }
        Builder user(String v) { return put("suser", v); }
        Builder sourceIp(String v) { return put("src", v); }
        Builder action(String v) { return put("act", v); }
        Builder externalId(String v) { return put("externalId", v); }
        Builder target(String v) { return labelled(1, "Target", v); }
        Builder userAgent(String v) { return labelled(2, "UserAgent", v); }
        Builder identifier(String v) { return labelled(3, "Identifier", v); }
        Builder component(String v) { return labelled(4, "Component", v); }
        Event build() { return new Event(eventType, timestamp, message, new LinkedHashMap<>(extensions), cefSeverity); }
        Builder labelled(int slot, String label, String value) {
            if (value != null && !value.isBlank()) {
                extensions.put("cs" + slot + "Label", label);
                extensions.put("cs" + slot, value);
            }
            return this;
        }
        Builder put(String key, String value) {
            if (value != null && !value.isBlank()) extensions.put(key, value);
            return this;
        }
    }

    // ---- SiemSeverityFilter ----
    static boolean admits(Event event, String storedMinimum) {
        if (event.eventType() == Type.PING_TEST) return true;
        return minimumOf(storedMinimum).map(floor -> event.cefSeverity() >= floor).orElse(true);
    }

    static Optional<Integer> minimumOf(String storedMinimum) {
        if (storedMinimum == null || storedMinimum.isBlank()) return Optional.empty();
        String normalized = storedMinimum.trim().toUpperCase(Locale.ROOT);
        return Arrays.stream(Severity.values()).filter(s -> s.name().equals(normalized)).findFirst()
                .flatMap(s -> switch (s) {
                    case CRITICAL -> Optional.of(9);
                    case HIGH -> Optional.of(7);
                    case MEDIUM -> Optional.of(4);
                    case LOW, NEGLIGIBLE, UNKNOWN -> Optional.<Integer>empty();
                });
    }

    // ---- SyslogMessage ----
    static final DateTimeFormatter TIMESTAMP =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    static String format(Event event, String hostname, String cef) {
        return "<" + priority(event.cefSeverity()) + ">1 " + TIMESTAMP.format(event.timestamp()) + " "
                + headerToken(hostname, 255) + " vectispire - " + headerToken(event.eventType().signatureId, 32)
                + " - " + cef;
    }

    static byte[] octetCounted(String message) {
        byte[] body = message.getBytes(StandardCharsets.UTF_8);
        byte[] prefix = (body.length + " ").getBytes(StandardCharsets.US_ASCII);
        byte[] frame = new byte[prefix.length + body.length];
        System.arraycopy(prefix, 0, frame, 0, prefix.length);
        System.arraycopy(body, 0, frame, prefix.length, body.length);
        return frame;
    }

    static int priority(int cefSeverity) { return 10 * 8 + syslogSeverity(cefSeverity); }

    static int syslogSeverity(int cefSeverity) {
        if (cefSeverity >= 9) return 2;
        if (cefSeverity >= 7) return 3;
        if (cefSeverity >= 4) return 4;
        return 5;
    }

    static String headerToken(String value, int maxLength) {
        if (value == null) return "-";
        StringBuilder printable = new StringBuilder();
        value.chars().filter(c -> c >= 33 && c <= 126).limit(maxLength).forEach(c -> printable.append((char) c));
        return printable.isEmpty() ? "-" : printable.toString();
    }

    // ---- SiemEndpoint ----
    static final Pattern HOSTNAME = Pattern.compile(
            "(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\\.?");
    static final Pattern NUMERIC_HOST = Pattern.compile("[0-9.]+");

    static String parse(String protocol, String endpoint) {
        String value = endpoint == null ? "" : endpoint.trim();
        if (value.isEmpty()) throw new IllegalArgumentException("The endpoint is required.");
        return protocol.equals("WEBHOOK") ? webhook(value) : syslog(protocol, value);
    }

    static String webhook(String value) {
        URI uri;
        try {
            uri = new URI(value);
        } catch (Exception unreadable) {
            throw new IllegalArgumentException("The webhook endpoint is not a readable URL.");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("https") && !scheme.equals("http")) {
            throw new IllegalArgumentException(
                    "A webhook endpoint is an http(s) URL, for example https://collector.example.com/cef.");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IllegalArgumentException("The webhook endpoint names no host.");
        }
        if (uri.getPort() == 0 || uri.getPort() > 65_535) {
            throw new IllegalArgumentException("The webhook endpoint's port must be a number between 1 and 65535.");
        }
        return "webhook " + value;
    }

    static String syslog(String protocol, String value) {
        String example = protocol.equals("SYSLOG_TLS") ? "collector.example.com:6514" : "collector.example.com:514";
        if (value.contains("://") || value.contains("/")) {
            throw new IllegalArgumentException("A syslog endpoint is host:port, for example " + example
                    + " — no scheme and no path: the protocol field already says how events travel.");
        }
        String host;
        String port;
        if (value.startsWith("[")) {
            int close = value.indexOf(']');
            if (close < 0 || close + 1 >= value.length() || value.charAt(close + 1) != ':') {
                throw new IllegalArgumentException("An IPv6 syslog endpoint is written [address]:port.");
            }
            host = value.substring(1, close);
            port = value.substring(close + 2);
            if (!isIpv6Literal(host)) throw new IllegalArgumentException("\"" + host + "\" is not an IPv6 address.");
        } else {
            int colon = value.lastIndexOf(':');
            if (colon < 0) throw new IllegalArgumentException("A syslog endpoint needs its port, for example " + example + ".");
            if (value.indexOf(':') != colon) throw new IllegalArgumentException("An IPv6 syslog endpoint is written [address]:port.");
            host = value.substring(0, colon);
            port = value.substring(colon + 1);
            if (host.isEmpty() || !HOSTNAME.matcher(host).matches()
                    || NUMERIC_HOST.matcher(host).matches() && !isIpv4Literal(host)) {
                throw new IllegalArgumentException("\"" + host + "\" is not a host name or an IPv4 address.");
            }
        }
        return "syslog " + protocol + " " + host + " " + portOf(port);
    }

    static boolean isIpv4Literal(String text) {
        String address = text.endsWith(".") ? text.substring(0, text.length() - 1) : text;
        try {
            Inet4Address.ofLiteral(address);
            return true;
        } catch (IllegalArgumentException notALiteral) {
            return false;
        }
    }

    static boolean isIpv6Literal(String text) {
        try {
            return InetAddress.ofLiteral(text) instanceof Inet6Address;
        } catch (IllegalArgumentException notALiteral) {
            return false;
        }
    }

    static int portOf(String text) {
        if (text.isEmpty() || text.length() > 5 || !text.chars().allMatch(c -> c >= '0' && c <= '9')) {
            throw new IllegalArgumentException("The port must be a number between 1 and 65535.");
        }
        int port = Integer.parseInt(text);
        if (port < 1 || port > 65_535) throw new IllegalArgumentException("The port must be a number between 1 and 65535.");
        return port;
    }

    // ---- SiemEvents.QueuedEvent, as OutboxService stores it ----
    static String queued(Event event, String messageId) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("eventType", event.eventType().name());
        m.put("timestamp", event.timestamp().toEpochMilli());
        m.put("message", event.message());
        m.put("extensions", event.extensions());
        m.put("cefSeverity", event.cefSeverity());
        m.put("message_id", messageId);
        return json(m);
    }

    /** {@code QueuedEvent.toEvent(messageId)}: the stored extensions, then the id. */
    static Event withId(Event event, String messageId) {
        Map<String, String> all = new LinkedHashMap<>(event.extensions());
        all.put("externalId", messageId);
        return new Event(event.eventType(), event.timestamp(), event.message(), all, event.cefSeverity());
    }

    // ---- Jackson's writer, as it writes these types ----
    static void write(StringBuilder out, Object value) {
        if (value == null) {
            out.append("null");
        } else if (value instanceof String s) {
            out.append('"');
            for (char c : s.toCharArray()) {
                switch (c) {
                    case '"' -> out.append("\\\"");
                    case '\\' -> out.append("\\\\");
                    case '\b' -> out.append("\\b");
                    case '\t' -> out.append("\\t");
                    case '\n' -> out.append("\\n");
                    case '\f' -> out.append("\\f");
                    case '\r' -> out.append("\\r");
                    default -> {
                        if (c < 0x20) out.append(String.format("\\u%04X", (int) c));
                        else out.append(c);
                    }
                }
            }
            out.append('"');
        } else if (value instanceof Number || value instanceof Boolean) {
            out.append(value);
        } else if (value instanceof Map<?, ?> m) {
            out.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!first) out.append(',');
                first = false;
                write(out, e.getKey());
                out.append(':');
                write(out, e.getValue());
            }
            out.append('}');
        } else {
            throw new IllegalArgumentException(value.getClass().toString());
        }
    }

    static String json(Object value) {
        StringBuilder out = new StringBuilder();
        write(out, value);
        return out.toString();
    }

    static String rust(String value) {
        StringBuilder s = new StringBuilder("\"");
        value.codePoints().forEach(cp -> {
            if (cp == '"') s.append("\\\"");
            else if (cp == '\\') s.append("\\\\");
            else if (cp == '\n') s.append("\\n");
            else if (cp >= 0x20 && cp < 0x7f) s.append((char) cp);
            else s.append(String.format("\\u{%x}", cp));
        });
        return s.append('"').toString();
    }

    static String rustOrNone(String value) { return value == null ? "None" : "Some(" + rust(value) + ")"; }

    // ---- the cases, mirrored by name in crates/vectispire-domain-assessment/src/siem/java_parity.rs ----
    record Case(String name, Event event, String version, String hostname) {}

    static final Instant TS = Instant.parse("2026-09-26T10:00:00Z");
    static final String INJECTED =
            "mallory\nCEF:0|Vectispire|ASPM|1|VECTI-SEC-018|forged|10|suser=admin\r\nsrc=1.2.3.4 act=x";

    static List<Case> cases() {
        return List.of(
                new Case("api_key", new Builder(Type.API_KEY_ISSUED, TS).message("API key issued: ci-pipeline")
                        .user("alice").sourceIp("203.0.113.7").action("API_KEY_CREATED").target("42").build(),
                        "2.3.0", "vectispire-1"),
                new Case("injection", new Builder(Type.SIGN_IN_THROTTLED, TS).user(INJECTED).build(), "1", "my host\n"),
                new Case("controls", new Builder(Type.SIGN_IN_THROTTLED, Instant.parse("2026-09-26T10:00:00.123Z"))
                        .user("a\u0000b\u001b[31mc d\u0085e\u007f").message("line\u2028sep\u2029x|=\\ \ttab")
                        .userAgent("curl/8\u0001").build(), "1.0|evil\\x\ny", null),
                new Case("ping", new Builder(Type.PING_TEST, Instant.parse("2026-09-26T10:00:00.999Z"))
                        .message("Vectispire SIEM health check").build(), null, " "),
                new Case("sla_critical", new Builder(Type.SLA_BREACHED, TS).issueSeverity(Severity.CRITICAL)
                        .message("CRITICAL issue 7 (CVE-2026-1) passed its 7-day remediation deadline, open since "
                                + "2026-09-19T10:00:00Z").target("repository 12").identifier("CVE-2026-1")
                        .component("openssl").build(), "1", "h"),
                new Case("sla_low", new Builder(Type.SLA_BREACHED, TS).issueSeverity(Severity.LOW).build(), "1", "h"),
                new Case("sla_default", new Builder(Type.SLA_BREACHED, TS).build(), "1", "h"),
                new Case("unicode", new Builder(Type.SECRET_LEAK_DETECTED, Instant.parse("2026-01-02T03:04:05.006Z"))
                        .message("Secret matching rule aws-key found in src/é/文件.py (issue 9) 😀")
                        .target("repository 3").identifier("aws-key").build(), "1.0.0", "é-host"),
                new Case("blank_message", new Builder(Type.AUDIT_CHAIN_BROKEN, Instant.EPOCH).message(" \t ")
                        .action("AUDIT_VERIFIED").target("abc").user("   ").build(), "", "x".repeat(300)),
                new Case("gate", new Builder(Type.SECURITY_GATE_FAILED, Instant.parse("2038-01-19T03:14:08.5Z"))
                        .message("3 violation(s) against the built_in policy").user("ci-bot").sourceIp("10.0.0.7")
                        .action("GATE_EVALUATED").target("repository 4").build(), "1.0.0", "vectispire"),
                new Case("kev", new Builder(Type.CRITICAL_KEV_DETECTED, TS).identifier("CVE-2026-0001").build(),
                        "1", "h"),
                new Case("stopped", new Builder(Type.SIEM_EXPORT_STOPPED, TS).message(
                        "The SIEM export was switched off: no further events will be sent until it is switched back on.")
                        .user("admin").sourceIp("10.0.0.7").action("SETTING_UPDATED").target("1")
                        .userAgent("Mozilla/5.0 (X11)").build(), "1", "h"));
    }

    static final String[] MINIMUMS = {null, "", "   ", "CRITICAL", "high", " Medium ", "LOW", "SEVERE", "UNKNOWN",
            "NEGLIGIBLE", "crıtical"};

    static final String[][] ENDPOINTS = {
            {"WEBHOOK", " https://siem.example.com/cef "}, {"WEBHOOK", "collector.example.com:514"},
            {"WEBHOOK", "ftp://x/"}, {"WEBHOOK", "https://siem.example.com:65535/cef"},
            {"WEBHOOK", "https://siem.example.com:99999/cef"}, {"WEBHOOK", "https://siem.example.com:0/cef"},
            {"WEBHOOK", "https://siem.example.com:/cef"}, {"WEBHOOK", "https://[::1]:8443/x"},
            {"WEBHOOK", "HTTPS://user@Host.Example/"}, {"WEBHOOK", "https://git_lab.example/x"},
            {"WEBHOOK", "https:///path"}, {"WEBHOOK", "https://exa mple.com/"}, {"WEBHOOK", "https://h:99999999999/"},
            {"WEBHOOK", "http://127.0.0.1:59999/events"}, {"WEBHOOK", "  "}, {"WEBHOOK", "https:x"},
            {"SYSLOG_TLS", "collector.example.com:6514"}, {"SYSLOG_UDP", "10.0.0.5:514"},
            {"SYSLOG_TCP", "[2001:db8::1]:514"}, {"SYSLOG_TCP", "2001:db8::1:514"}, {"SYSLOG_TCP", "[not-v6]:514"},
            {"SYSLOG_TLS", "syslog+tls://collector.example.com:6514"}, {"SYSLOG_TLS", "tcp://collector:514"},
            {"SYSLOG_TLS", "collector.example.com"}, {"SYSLOG_UDP", "collector.example.com"},
            {"SYSLOG_TLS", "collector.example.com:"}, {"SYSLOG_TLS", "collector.example.com:0"},
            {"SYSLOG_TLS", "collector.example.com:65536"}, {"SYSLOG_TLS", "collector.example.com:５１４"},
            {"SYSLOG_TLS", "collector.example.com:514/path"}, {"SYSLOG_TLS", ":514"}, {"SYSLOG_TLS", "bad_host!:514"},
            {"SYSLOG_TLS", "host name:514"}, {"SYSLOG_UDP", "10.1:514"}, {"SYSLOG_UDP", "010.0.0.1:514"},
            {"SYSLOG_UDP", "16909060:514"}, {"SYSLOG_UDP", "1.2.3.4.:514"}, {"SYSLOG_UDP", "255.255.255.255:514"},
            {"SYSLOG_UDP", "999.999.999.999:514"}, {"SYSLOG_UDP", "256.0.0.1:514"}, {"SYSLOG_UDP", "1.2.3.4.5:514"},
            {"SYSLOG_UDP", "1.2.3.4..:514"}, {"SYSLOG_UDP", "4294967296:514"},
            {"SYSLOG_TCP", "collector.example.com:00514"}, {"SYSLOG_TCP", "[::1]"}, {"SYSLOG_TCP", "[::1]:"},
            {"SYSLOG_TCP", "[::1"}, {"SYSLOG_TCP", "[::ffff:1.2.3.4]:514"}, {"SYSLOG_TCP", "[1.2.3.4]:514"},
            {"SYSLOG_TCP", "a..b:514"}, {"SYSLOG_TCP", "-a:514"}, {"SYSLOG_TCP", "a-:514"}, {"SYSLOG_TCP", "x.:514"},
            {"SYSLOG_TCP", ".:514"}, {"SYSLOG_TCP", "\u212Aelvin.example:514"}, {"SYSLOG_TCP", "ÿ.example:514"},
            {"SYSLOG_TCP", "0x7f.0.0.1:514"}, {"SYSLOG_TCP", "host:+514"}, {"SYSLOG_TCP", "host: 514"},
            {"SYSLOG_TCP", "host:065535"}, {"SYSLOG_TCP", "LOCALHOST:65535"},
            {"SYSLOG_TCP", "a".repeat(63) + ".example:514"}, {"SYSLOG_TCP", "a".repeat(64) + ".example:514"},
            {"SYSLOG_UDP", "  collector.example.com:514\t"},
            // Not here: an IPv6 literal with a zone (`[fe80::1%eth0]:514`). The JDK reads it only when the machine
            // has an interface by that name; Rust reads it whatever the zone (ARCHITECTURE.md, "Differences with Java").
    };

    public static void main(String[] args) {
        List<Case> cases = cases();
        System.out.println("/// `(case, device version, hostname, CEF line, syslog message, octet-counted frame)`.");
        System.out.println("pub const RENDERED: &[(&str, Option<&str>, Option<&str>, &str, &str, &str)] = &[");
        for (Case c : cases) {
            String cef = c.event().toCefString(c.version());
            String message = format(c.event(), c.hostname(), cef);
            String frame = new String(octetCounted(message), StandardCharsets.UTF_8);
            System.out.println("    (" + rust(c.name()) + ", " + rustOrNone(c.version()) + ", " + rustOrNone(c.hostname())
                    + ", " + rust(cef) + ", " + rust(message) + ", " + rust(frame) + "),");
        }
        System.out.println("];");

        System.out.println("/// `(case, the row t_outbox_message holds for message id m-1, the CEF line once read back)`.");
        System.out.println("pub const QUEUED: &[(&str, &str, &str)] = &[");
        for (Case c : cases) {
            System.out.println("    (" + rust(c.name()) + ", " + rust(queued(c.event(), "m-1")) + ", "
                    + rust(withId(c.event(), "m-1").toCefString("1.0.0")) + "),");
        }
        System.out.println("];");

        System.out.println("/// `(case, minimum, admitted)`, every case under every stored minimum.");
        System.out.println("pub const ADMITTED: &[(&str, Option<&str>, bool)] = &[");
        for (Case c : cases) {
            for (String minimum : MINIMUMS) {
                System.out.println("    (" + rust(c.name()) + ", " + rustOrNone(minimum) + ", " + admits(c.event(), minimum)
                        + "),");
            }
        }
        System.out.println("];");

        System.out.println("/// `(type, minimum, admitted)`: every type at its own severity.");
        System.out.println("pub const ADMITTED_BY_TYPE: &[(&str, &str, bool)] = &[");
        for (Type type : Type.values()) {
            for (String minimum : new String[] {"CRITICAL", "HIGH", "MEDIUM", "LOW"}) {
                Event event = new Builder(type, TS).build();
                System.out.println("    (" + rust(type.name()) + ", " + rust(minimum) + ", " + admits(event, minimum) + "),");
            }
        }
        System.out.println("];");

        System.out.println("/// `(protocol, endpoint, reading)`: `webhook <url>`, `syslog <protocol> <host> <port>`, or the refusal.");
        System.out.println("pub const ENDPOINTS: &[(&str, &str, &str)] = &[");
        for (String[] e : ENDPOINTS) {
            String reading;
            try {
                reading = parse(e[0], e[1]);
            } catch (IllegalArgumentException refused) {
                reading = "refused: " + refused.getMessage();
            }
            System.out.println("    (" + rust(e[0]) + ", " + rust(e[1]) + ", " + rust(reading) + "),");
        }
        System.out.println("];");
    }
}
