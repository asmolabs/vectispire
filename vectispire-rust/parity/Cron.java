// Golden values for the cron expressions a target's form accepts: vectispire-core's CronExpressions.isValid and
// RepositoryAdministrationService.validatedCron (copied below), over Spring Framework's own CronExpression — the
// parser the scheduler reads the stored expression with, so the answer is measured on it, never re-written.
//
// **Not JDK only**: Spring's parser is the thing measured. Run with the version Spring Boot 4.1.2 manages
// (spring-framework.version 7.0.10, checked against Maven Central's SHA-1s):
//
//   java -cp spring-context-7.0.10.jar:spring-core-7.0.10.jar vectispire-rust/parity/Cron.java
//
// Each line is a Rust tuple to paste into vectispire-domain/tests/java_parity_targets.rs: the input, and what
// the form does with it — Kept(stored), Cleared (the field emptied), or Refused (a 400).
import java.util.*;
import org.springframework.scheduling.support.CronExpression;

public class Cron {

    // CronExpressions.normalize, as written in vectispire-core.
    static String normalize(String expression) {
        String trimmed = expression.trim();
        return trimmed.split("\\s+").length == 5 ? "0 " + trimmed : trimmed;
    }

    // CronExpressions.isValid.
    static boolean isValid(String expression) {
        return expression != null && !expression.isBlank() && CronExpression.isValidExpression(normalize(expression));
    }

    // RepositoryAdministrationService.validatedCron: null for "clear", the trimmed value, or a refusal.
    static String validated(String expression) {
        String trimmed = expression == null ? "" : expression.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        if (!isValid(trimmed)) {
            return "\u0000REFUSED";
        }
        return trimmed;
    }

    static String q(String s) {
        StringBuilder b = new StringBuilder("\"");
        s.codePoints().forEach(cp -> {
            if (cp == '"' || cp == '\\') b.append('\\').appendCodePoint(cp);
            else if (cp >= 0x20 && cp < 0x7f) b.appendCodePoint(cp);
            else b.append(String.format("\\u{%x}", cp));
        });
        return b.append('"').toString();
    }

    static final String[] EXPRESSIONS = {
        // The forms the screen teaches, and the six-field form somebody may have stored.
        "0 2 * * *", "0 */6 * * *", "0 0 3 * * *", "*/5 * * * *", "  0 2 * * *  ", "0  2 * * *", "0\t2 * * *",
        "0 2\t*\t*\t*", "0\t2\t*\t*\t*", "0 2 * * *\n", "\n0 2 * * *", "0 2 * * * *", "0 0 2 * * * *", "0 2 * *",
        "0", "*", "* * * * *", "* * * * * *", "", " ", "\t", " ", " ", "0 2 * * * ", " 0 2 * * *",
        "0 2 * * *", "0 2 * * *\u001c", "0 2 * * *\u000b", "0\u000b2 * * *", "\u000c0 2 * * *",
        // Macros.
        "@daily", "@DAILY", " @daily ", "@hourly", "@weekly", "@monthly", "@yearly", "@annually", "@midnight",
        "@reboot", "@every", "@daily *", "@ daily",
        // Ranges, steps and lists.
        "0-59 * * * *", "0-60 * * * *", "5-3 * * * *", "3-3 * * * *", "*/0 * * * *", "*/1 * * * *", "*/60 * * * *",
        "*/-1 * * * *", "*/+5 * * * *", "+5 * * * *", "-5 * * * *", "5- * * * *", "-5-10 * * * *", "1--5 * * * *",
        "1,2,3 * * * *", "1,,2 * * * *", "1, * * * *", ",1 * * * *", "1-5/2 * * * *", "5/10 * * * *", "*/5/2 * * * *",
        "*-5 * * * *", "1-5-7 * * * *", "0 0-23 * * *", "0 24 * * *", "0 0 0 * *", "0 0 1-31 * *", "0 0 32 * *",
        "0 0 * 0 *", "0 0 * 1-12 *", "0 0 * 13 *", "00 02 * * *", "007 * * * *", "2147483648 * * * *",
        "*/2147483647 * * * *", "*/2147483648 * * * *", "0 0 ? * *", "0 0 * * ?", "0 0 ? * ?", "? 0 * * *",
        "0 0 * ? *", "0 0 ?,1 * *",
        // Names.
        "0 0 * JAN *", "0 0 * jan *", "0 0 * Jan-Mar *", "0 0 * JANUARY *", "0 0 * JAN,FEB *", "0 0 * * MON",
        "0 0 * * mon-fri", "0 0 * * SUN", "0 0 * * sun", "0 0 * * MONDAY", "0 0 * * MON-SUN", "0 0 * * SUN-MON",
        "0 0 * * 0", "0 0 * * 7", "0 0 * * 8", "0 0 * * 0-6", "0 0 * * 7-1", "0 0 * * 1-0", "0 0 * * 0-0",
        "0 0 * * 7-7", "0 0 * * 6-7", "0 0 * * */2", "0 0 * * 7/2", "0 0 * * 0/2", "0 0 * * ſun",
        "0 0 * ſep *", "0 0 * ıan *", "0 0 * * ﬀ", "0 0 * * mon,tue", "0 0 * DEC-JAN *",
        // Quartz forms: L, W, #.
        "0 0 L * *", "0 0 LW * *", "0 0 L-3 * *", "0 0 L-0 * *", "0 0 L3 * *", "0 0 L+3 * *", "0 0 L-3W * *",
        "0 0 LL * *", "0 0 1L * *", "0 0 15W * *", "0 0 W * *", "0 0 15WW * *", "0 0 0W * *", "0 0 32W * *",
        "0 0 +5W * *", "0 0 1,L * *", "0 0 L,15W * *", "0 0 l * *", "0 0 15w * *", "0 0 L-31 * *",
        "0 0 L-32 * *", "0 0 * * 5L", "0 0 * * 5l", "0 0 * * L", "0 0 * * FRIL", "0 0 * * 5LL", "0 0 * * 8L",
        "0 0 * * 0L", "0 0 * * 7L", "0 0 * * +5L", "0 0 * * -1L", "0 0 * * 1#2", "0 0 * * 1#0", "0 0 * * 1#-1",
        "0 0 * * 1#99", "0 0 * * #2", "0 0 * * 1#", "0 0 * * 1#2#3", "0 0 * * MON#1", "0 0 * * 1#2L",
        "0 0 * * 1,5L", "0 0 * * 5L,1#2", "0 0 * * 8#1", "0 0 * * 1#2147483648", "0 0 L * 5L",
        // Digits Character.digit reads and Rust's to_digit does not.
        "٠ 2 * * *", "0 ٢ * * *", "０ 2 * * *", "0 2 * * ١",
        // Words.
        "nightly", "every day", "0 2 * * * ;", "0 2 * * * # comment",
    };

    public static void main(String[] args) {
        for (String expression : EXPRESSIONS) {
            String outcome = validated(expression);
            String written = outcome == null ? "Cleared"
                    : outcome.equals("\u0000REFUSED") ? "Refused" : "Kept(" + q(outcome) + ")";
            System.out.println("    (" + q(expression) + ", " + written + "),");
        }
    }
}
