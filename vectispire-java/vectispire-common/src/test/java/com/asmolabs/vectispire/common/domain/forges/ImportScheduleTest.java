package com.asmolabs.vectispire.common.domain.forges;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.asmolabs.vectispire.common.domain.errors.InvalidInputException;
import java.time.Duration;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("an import's schedule")
class ImportScheduleTest {

    @Test
    @DisplayName("daily, weekly and monthly are 1,440, 10,080 and 43,200 minutes; the default is no interval")
    void intervals() {
        assertThat(ImportSchedule.parse("daily").intervalMinutes()).isEqualTo(1_440);
        assertThat(ImportSchedule.parse("weekly").intervalMinutes()).isEqualTo(10_080);
        assertThat(ImportSchedule.parse("monthly").intervalMinutes()).as("thirty days").isEqualTo(43_200);
        assertThat(ImportSchedule.MONTHLY.interval()).contains(Duration.ofDays(30));
        assertThat(ImportSchedule.parse("default").intervalMinutes()).isNull();
        assertThat(ImportSchedule.DEFAULT.interval()).isEmpty();
    }

    @Test
    @DisplayName("absent or blank is the default; case and surrounding spaces aside")
    void absentIsTheDefault() {
        assertThat(ImportSchedule.parse(null)).isEqualTo(ImportSchedule.DEFAULT);
        assertThat(ImportSchedule.parse("  ")).isEqualTo(ImportSchedule.DEFAULT);
        assertThat(ImportSchedule.parse(" Weekly ")).isEqualTo(ImportSchedule.WEEKLY);
    }

    @Test
    @DisplayName("anything else is refused in words, naming the choices, a long value clipped")
    void refused() {
        assertThatThrownBy(() -> ImportSchedule.parse("hourly")).isInstanceOf(InvalidInputException.class)
                .hasMessage("The schedule of the imported targets is one of default, daily, weekly, monthly; "
                        + "\"hourly\" is none of them.");
        assertThatThrownBy(() -> ImportSchedule.parse("1440")).isInstanceOf(InvalidInputException.class);
        assertThatThrownBy(() -> ImportSchedule.parse("x".repeat(500))).isInstanceOf(InvalidInputException.class)
                .hasMessageContaining("\"" + "x".repeat(40) + "\" is none");
    }
}
