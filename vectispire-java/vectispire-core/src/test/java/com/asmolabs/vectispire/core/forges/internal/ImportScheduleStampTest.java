package com.asmolabs.vectispire.core.forges.internal;

import static org.assertj.core.api.Assertions.assertThat;

import com.asmolabs.vectispire.common.domain.forges.ImportSchedule;
import com.asmolabs.vectispire.common.domain.scheduling.Schedules;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** What an imported target's schedule counts from (decision 0037 §5): never one instant for a whole interval's crowd. */
@DisplayName("the round an imported target's schedule counts from")
class ImportScheduleStampTest {

    private static final Instant AT = Instant.parse("2026-11-20T10:00:00Z");

    @Test
    @DisplayName("the default: the import's instant, the default rule spreading the targets by itself")
    void theDefault() {
        assertThat(ImportPlanner.scheduledFrom(ImportSchedule.DEFAULT, AT, null, 3, 10)).isEqualTo(AT);
        assertThat(ImportPlanner.scheduledFrom(ImportSchedule.DEFAULT, AT, AT.plusSeconds(180), 3, 10)).isEqualTo(AT);
    }

    @Test
    @DisplayName("an interval with a first scan: counted from that scan")
    void fromTheFirstScan() {
        assertThat(ImportPlanner.scheduledFrom(ImportSchedule.DAILY, AT, AT.plusSeconds(180), 3, 10))
                .isEqualTo(AT.plusSeconds(180));
    }

    @Test
    @DisplayName("an interval without one: the first rounds spread over the coming interval, none now, the last at its end")
    void spreadOverTheInterval() {
        Duration day = Duration.ofDays(1);
        int n = 1_000;
        Set<Instant> rounds = new HashSet<>();
        for (int k = 0; k < n; k++) {
            Instant from = ImportPlanner.scheduledFrom(ImportSchedule.DAILY, AT, null, k, n);
            Instant firstRound = from.plus(day);
            assertThat(Schedules.intervalDue(day, from, AT)).as("not due at the import: no first scan was asked").isFalse();
            assertThat(firstRound).isAfter(AT).isBeforeOrEqualTo(AT.plus(day));
            rounds.add(firstRound);
        }
        assertThat(rounds).as("each target its own round").hasSize(n);
        assertThat(ImportPlanner.scheduledFrom(ImportSchedule.MONTHLY, AT, null, 0, 1)).as("alone: one interval on")
                .isEqualTo(AT);
    }
}
