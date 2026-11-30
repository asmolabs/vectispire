package com.asmolabs.vectispire.common.domain.forges;

import com.asmolabs.vectispire.common.domain.errors.InvalidInputException;
import com.asmolabs.vectispire.common.domain.text.BoundedText;
import java.time.Duration;
import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * The rescan schedule an import gives every target it creates (decision 0037 §5): the installation's default, or one
 * interval of their own.
 *
 * <p><b>Intervals, not cron expressions.</b> An interval counts from each target's own last round, so a thousand
 * targets imported in one gesture keep the slots the import gives them; one expression for all of them would start a
 * thousand clones of one forge in the same minute, every day — the burst the staggered first scans exist to avoid.
 *
 * <p><b>Monthly is thirty days</b>, not a calendar month: an interval is a number of minutes on the target's row, and
 * that is what the repository form stores too.
 */
public enum ImportSchedule {
    /** No interval of the target's own: the installation's default applies, at the target's slot within it. */
    DEFAULT("default", null),
    DAILY("daily", 1_440),
    WEEKLY("weekly", 10_080),
    MONTHLY("monthly", 43_200);

    private final String wireName;
    private final Integer intervalMinutes;

    ImportSchedule(String wireName, Integer intervalMinutes) {
        this.wireName = wireName;
        this.intervalMinutes = intervalMinutes;
    }

    public String wireName() {
        return wireName;
    }

    /** The interval written on each new target; null for {@link #DEFAULT}, which writes none. */
    public Integer intervalMinutes() {
        return intervalMinutes;
    }

    /** The interval as a duration; empty for {@link #DEFAULT}. */
    public Optional<Duration> interval() {
        return Optional.ofNullable(intervalMinutes).map(Duration::ofMinutes);
    }

    /**
     * The schedule a request names: absent or blank is {@link #DEFAULT}, case and surrounding spaces aside.
     *
     * @throws InvalidInputException anything else, in words, naming the four choices
     */
    public static ImportSchedule parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT;
        }
        String word = raw.trim().toLowerCase(Locale.ROOT);
        return Arrays.stream(values()).filter(schedule -> schedule.wireName.equals(word)).findFirst()
                .orElseThrow(() -> new InvalidInputException("The schedule of the imported targets is one of "
                        + Arrays.stream(values()).map(ImportSchedule::wireName).collect(Collectors.joining(", "))
                        + "; \"" + BoundedText.clip(word, 40) + "\" is none of them."));
    }
}
