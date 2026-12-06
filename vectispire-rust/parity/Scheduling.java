// Golden values for the scheduler: when Spring Framework's own CronExpression next fires an expression (the walk
// vectispire-core's CronExpressions.parse hands the scheduler, at UTC), and vectispire-common's Schedules — the
// default interval's slot (offset, latestSlot) and isDue — copied below as written there.
//
// **Not JDK only**: Spring's walk is the thing measured. Run with the version Spring Boot 4.1.2 manages
// (spring-framework.version 7.0.10, as parity/Cron.java):
//
//   java -cp spring-context-7.0.10.jar:spring-core-7.0.10.jar vectispire-rust/parity/Scheduling.java
//
// Each line is a Rust tuple to paste into vectispire-domain/tests/java_parity_targets.rs.
import java.time.*;
import java.util.*;
import org.springframework.scheduling.support.CronExpression;

public class Scheduling {

    // CronExpressions.normalize and parse, as written in vectispire-core: empty for no expression, "never"
    // (an empty answer to every question) for one Spring refuses.
    static String normalize(String expression) {
        String trimmed = expression.trim();
        return trimmed.split("\\s+").length == 5 ? "0 " + trimmed : trimmed;
    }

    interface CronSchedule { Optional<Instant> nextAfter(Instant from); }
    static final CronSchedule NEVER = from -> Optional.empty();

    static Optional<CronSchedule> parse(String expression) {
        if (expression == null || expression.isBlank()) return Optional.empty();
        try {
            CronExpression parsed = CronExpression.parse(normalize(expression));
            return Optional.of(from -> Optional.ofNullable(parsed.next(from.atZone(ZoneOffset.UTC))).map(ZonedDateTime::toInstant));
        } catch (IllegalArgumentException notCron) {
            return Optional.of(NEVER);
        }
    }

    // Schedules, as written in vectispire-common.
    static long mix(long value) {
        long z = value + 0x9e3779b97f4a7c15L;
        z = (z ^ (z >>> 30)) * 0xbf58476d1ce4e5b9L;
        z = (z ^ (z >>> 27)) * 0x94d049bb133111ebL;
        return z ^ (z >>> 31);
    }
    static long offset(boolean repository, long id, Duration interval) {
        long seed = repository ? id * 2 : id * 2 + 1;
        return Math.floorMod(mix(seed), Math.max(1, interval.toSeconds()));
    }
    static Instant latestSlot(boolean repository, long id, Duration interval, Instant now) {
        long period = Math.max(1, interval.toSeconds());
        long seconds = now.getEpochSecond();
        return Instant.ofEpochSecond(seconds - Math.floorMod(seconds - offset(repository, id, interval), period));
    }
    static boolean positive(Duration d) { return d != null && !d.isZero() && !d.isNegative(); }
    static boolean isDue(boolean repository, long id, boolean manualOnly, String cronText, Integer intervalMinutes,
                         Instant last, Duration defaultInterval, Instant now) {
        Optional<CronSchedule> cron = parse(cronText);
        Duration interval = intervalMinutes == null ? Duration.ZERO : Duration.ofMinutes(intervalMinutes);
        if (manualOnly) return false;
        if (cron.isPresent()) {
            if (last == null) return cron.get().nextAfter(now).isPresent();
            return cron.get().nextAfter(last).map(next -> !next.isAfter(now)).orElse(false);
        }
        if (positive(interval)) {
            if (last == null) return true;
            return !now.isBefore(last.plus(interval));
        }
        if (!positive(defaultInterval)) return false;
        if (last == null) return true;
        return last.isBefore(latestSlot(repository, id, defaultInterval, now));
    }

    static String q(String s) {
        if (s == null) return "None";
        StringBuilder b = new StringBuilder("\"");
        s.codePoints().forEach(cp -> {
            if (cp == '"' || cp == '\\') b.append('\\').appendCodePoint(cp);
            else if (cp >= 0x20 && cp < 0x7f) b.appendCodePoint(cp);
            else b.append(String.format("\\u{%x}", cp));
        });
        return b.append('"').toString();
    }
    static String some(String s) { return s == null ? "None" : "Some(" + q(s) + ")"; }

    static final String[] EXPRESSIONS = {
        "0 2 * * *", "*/5 * * * *", "0 0 3 * * *", "0 */6 * * *", "* * * * * *", "15/20 * * * * *", "0 30 9-17/2 * * MON-FRI",
        "@daily", "@weekly", "@monthly", "@yearly", "@hourly", "@midnight",
        "0 0 0 29 2 *", "0 0 0 30 2 *", "0 0 0 31 * *", "0 0 0 31 4 *", "59 59 23 31 12 *", "0 0 0 1 JAN,JUL *",
        "0 0 0 1,15 * MON-FRI", "0 0 0 * * 6,0", "0 0 0 1-7 * 1", "0 0 0 29 2 MON", "0 0 * * 7", "0 0 * * 0",
        "0 0 12 ? * SUN", "0 0 * * 7/2", "0 0 * * 0/2", "0 0 * * 7-1", "0 0 * DEC-JAN *",
        "0 0 12 L * *", "0 0 12 LW * *", "0 0 12 L-3 * *", "0 0 0 L-30 * *", "0 0 0 L-31 2 *", "0 0 12 15W * *",
        "0 0 12 1W * *", "0 0 12 31W * *", "0 0 12 30W 2 *", "0 0 0 L,1 * *", "0 0 0 15W,L * *",
        "0 0 12 * * 5L", "0 0 12 * * 0L", "0 0 12 * * MON#2", "0 0 12 * * 1#5", "0 0 12 * * 0#1", "0 0 0 * * 5#5",
        "0 0 0 * * 1#6", "0 0 0 * * 1#99", "0 0 0 * * 1L,5#3", "0 0 0 L * 5L", "0 0 0 15W * 1#2",
        "0 0 0 * * 1#1000000",
        "nightly", "   ",
    };

    static final String[] FROM = {
        "2026-09-01T10:00:00Z", "2026-02-28T23:59:59.999999Z", "2024-02-29T12:00:00Z", "2026-12-31T23:59:59Z",
        "2026-09-06T00:00:00Z", "2026-01-31T02:00:00Z", "1970-01-01T00:00:00Z", "2026-03-29T01:30:00.000001Z",
        "2099-12-31T12:00:00Z",
    };

    public static void main(String[] args) {
        System.out.println("// NEXT");
        for (String expression : EXPRESSIONS) {
            for (String from : FROM) {
                Optional<CronSchedule> cron = parse(expression);
                String next = cron.flatMap(c -> c.nextAfter(Instant.parse(from))).map(Instant::toString).orElse(null);
                System.out.println("    (" + q(expression) + ", " + q(from) + ", " + some(next) + "),");
            }
        }
        System.out.println("// OFFSET");
        long[] ids = {0, 1, 2, 3, 7, 42, 1000, -1, 4611686018427387903L, Long.MAX_VALUE, Long.MIN_VALUE};
        Duration[] intervals = {Duration.ofDays(7), Duration.ofDays(1), Duration.ofHours(1), Duration.ofSeconds(1), Duration.ofDays(30)};
        for (long id : ids) for (boolean repository : new boolean[] {true, false}) for (Duration interval : intervals)
            System.out.println("    (" + repository + ", " + id + ", " + interval.toSeconds() + ", " + offset(repository, id, interval) + "),");
        System.out.println("// SLOT");
        for (long id : new long[] {1, 7, 42}) for (boolean repository : new boolean[] {true, false})
            for (String now : new String[] {"2026-09-01T10:00:00Z", "2026-09-01T10:00:00.999999Z", "1970-01-01T00:00:00Z"})
                System.out.println("    (" + repository + ", " + id + ", " + q(now) + ", "
                        + q(latestSlot(repository, id, Duration.ofDays(7), Instant.parse(now)).toString()) + "),");
        System.out.println("// DUE");
        String[][] schedules = {
            {"true", "0 2 * * *", "60"}, {"false", "0 2 * * *", null}, {"false", "0 2 * * *", "60"},
            {"false", "nightly", "60"}, {"false", "   ", "60"}, {"false", null, "60"}, {"false", null, "0"},
            {"false", null, null}, {"false", null, "-5"}, {"false", "0 0 0 30 2 *", null}, {"false", "0 2 * * *  ", null},
        };
        // 02:00:00 exactly: an occurrence falling on the tick is due (`!next.isAfter(now)`).
        String[] nows = {"2026-09-01T10:00:00Z", "2026-09-02T02:00:00.5Z", "2026-09-02T02:00:00Z"};
        long[] lastsMinutes = {-1, 30, 61, 60 * 24 * 8, 60 * 9};
        for (long id : new long[] {1, 42}) for (boolean repository : new boolean[] {true, false})
            for (String[] schedule : schedules) for (long lastMinutes : lastsMinutes) for (long days : new long[] {7, 0})
                for (String now : nows) {
                    Instant at = Instant.parse(now);
                    Instant last = lastMinutes < 0 ? null : at.minus(Duration.ofMinutes(lastMinutes));
                    boolean due = isDue(repository, id, Boolean.parseBoolean(schedule[0]), schedule[1],
                            schedule[2] == null ? null : Integer.valueOf(schedule[2]), last, Duration.ofDays(days), at);
                    System.out.println("    (" + repository + ", " + id + ", " + schedule[0] + ", " + some(schedule[1]) + ", "
                            + (schedule[2] == null ? "None" : "Some(" + schedule[2] + ")") + ", "
                            + some(last == null ? null : last.toString()) + ", " + days + ", " + q(now) + ", " + due + "),");
                }
        // Under the default, a last round on the slot itself, a second before it and a second after: due only
        // when the last round is strictly before the slot.
        for (long id : new long[] {1, 42}) for (boolean repository : new boolean[] {true, false})
            for (String now : nows) for (long shift : new long[] {-1, 0, 1}) {
                Instant at = Instant.parse(now);
                Instant last = latestSlot(repository, id, Duration.ofDays(7), at).plusSeconds(shift);
                boolean due = isDue(repository, id, false, null, null, last, Duration.ofDays(7), at);
                System.out.println("    (" + repository + ", " + id + ", false, None, None, " + some(last.toString())
                        + ", 7, " + q(now) + ", " + due + "),");
            }
    }
}
