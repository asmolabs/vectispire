package com.asmolabs.vectispire.common.scanning;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.asmolabs.vectispire.common.domain.crypto.Digests;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Random;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** A scanner's output as a record keeps it: whole and digested, or absent with the reason — never cut short. */
@DisplayName("an output kept as evidence")
class EvidenceRawTest {

    @Test
    @DisplayName("is kept compressed, and decompresses to the bytes its digest and size describe")
    void keptWhole() throws IOException {
        String report = "{\"descriptor\":{\"version\":\"0.87.0\"},\"matches\":[]}";

        EvidenceRaw.Kept kept = EvidenceRaw.keep(EvidenceTool.GRYPE, report);

        assertThat(kept.absentReason()).isEmpty();
        assertThat(kept.sha256()).contains(Digests.sha256Hex(report));
        assertThat(kept.bytes()).contains((long) report.getBytes(StandardCharsets.UTF_8).length);
        ByteArrayOutputStream back = new ByteArrayOutputStream();
        EvidenceRaw.Inflated inflated = EvidenceRaw.inflate(kept.gzip().orElseThrow(), Long.MAX_VALUE, back);
        assertThat(back.toString(StandardCharsets.UTF_8)).as("the matcher's report is kept as printed").isEqualTo(report);
        assertThat(inflated.sha256()).isEqualTo(kept.sha256().orElseThrow());
    }

    @Test
    @DisplayName("over the cap, is not stored at all — its digest and size are, and the reason")
    void overTheCapIsNotCut() {
        // Random text does not compress: the gzip outweighs a cap of a few kilobytes, as 16 MiB would be outweighed.
        String report = "{\"matches\":[\"" + noise(64 * 1024) + "\"]}";

        EvidenceRaw.Kept kept = EvidenceRaw.keep(EvidenceTool.GRYPE, report, 16 * 1024);

        assertThat(kept.gzip()).as("never the first part of it").isEmpty();
        assertThat(kept.sha256()).contains(Digests.sha256Hex(report));
        assertThat(kept.bytes()).contains((long) report.length());
        assertThat(kept.absentReason()).hasValueSatisfying(reason -> assertThat(reason)
                .contains("16384").contains("never cut short"));

        assertThat(EvidenceRaw.keep(EvidenceTool.GRYPE, report, 1024 * 1024).gzip())
                .as("the same output under a cap it fits in is kept")
                .isPresent();
        assertThat(EvidenceRaw.CAP_BYTES).isEqualTo(16L * 1024 * 1024);
    }

    @Test
    @DisplayName("the cataloguer's is the scan's SBOM, never stored twice; a silent tool has none")
    void absentOutputsSayWhy() {
        assertThat(EvidenceRaw.keep(EvidenceTool.SYFT, "{\"artifacts\":[]}").gzip()).isEmpty();
        assertThat(EvidenceRaw.keep(EvidenceTool.SYFT, "{\"artifacts\":[]}").absentReason()).hasValueSatisfying(
                reason -> assertThat(reason).contains("SBOM"));
        assertThat(EvidenceRaw.keep(EvidenceTool.GRYPE, "  ").absentReason()).contains("The tool wrote no output.");
    }

    @Test
    @DisplayName("decompression stops past its ceiling: a small gzip may stand for gigabytes")
    void inflationIsBounded() throws IOException {
        byte[] bomb = EvidenceRaw.gzip(new byte[1024 * 1024]);
        assertThat(bomb.length).isLessThan(16 * 1024);

        assertThatThrownBy(() -> EvidenceRaw.inflate(bomb, 1000, OutputStream.nullOutputStream()))
                .isInstanceOf(IOException.class);
        assertThat(EvidenceRaw.inflate(bomb, 1024 * 1024, OutputStream.nullOutputStream()).bytes()).isEqualTo(1024 * 1024);
        assertThatThrownBy(() -> EvidenceRaw.inflate("not gzip".getBytes(StandardCharsets.UTF_8), 1000,
                OutputStream.nullOutputStream())).isInstanceOf(IOException.class);
    }

    private static String noise(int length) {
        Random random = new Random(49);
        StringBuilder text = new StringBuilder(length);
        String alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        for (int i = 0; i < length; i++) {
            text.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        return text.toString();
    }
}
