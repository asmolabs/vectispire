package com.asmolabs.vectispire.common.domain.checklists;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.asmolabs.vectispire.common.domain.checklists.AsvsWorkbooks.Requirement;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The ASVS 5.0.0 workbooks (decision 0051 §1): what the importer proposes for them, what it reads
 * once the layout is confirmed, and that the downloads are exactly what the pinned CSV produces.
 */
class AsvsWorkbooksTest {

    /** Where the documentation site serves them from, relative to this module. */
    private static final Path PUBLISHED = Path.of("../../docs-site/assets/asvs");

    private static final int[] SIZES = {70, 253, 345};

    private static byte[] csv() {
        try (InputStream in = AsvsWorkbooksTest.class.getResourceAsStream("/asvs/" + AsvsWorkbooks.CSV_NAME)) {
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static Workbook read(int level) {
        return Workbook.read(AsvsWorkbooks.workbooks(csv()).get(AsvsWorkbooks.fileName(level)), 10L * 1024 * 1024);
    }

    @Test
    @DisplayName("the CSV is OWASP's 5.0.0: 345 requirements in 17 chapters, 70 at L1 and 253 up to L2")
    void theCsvIsTheReleasedOne() {
        List<Requirement> requirements = AsvsWorkbooks.requirements(csv());

        assertThat(requirements).hasSize(345);
        assertThat(requirements.stream().map(Requirement::chapterId).distinct()).hasSize(17);
        assertThat(requirements.stream().filter(requirement -> requirement.level() <= 1)).hasSize(70);
        assertThat(requirements.stream().filter(requirement -> requirement.level() <= 2)).hasSize(253);
        assertThat(requirements.stream().map(Requirement::id).distinct()).hasSize(345);
        assertThat(requirements.getFirst().id()).isEqualTo("V1.1.1");
        // A quoted field holding commas comes back whole, not split into columns.
        assertThat(requirements.getFirst().description()).startsWith("Verify that input is decoded or unescaped into a "
                + "canonical form only once, it is only decoded");
    }

    @Test
    @DisplayName("any other CSV is refused, not converted: a changed requirement would ship under 5.0.0's name")
    void anotherCsvIsRefused() {
        byte[] changed = csv();
        changed[changed.length - 2] = (byte) '3';

        assertThatThrownBy(() -> AsvsWorkbooks.workbooks(changed))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining(AsvsWorkbooks.CSV_SHA256);
    }

    @ParameterizedTest(name = "L{0}")
    @ValueSource(ints = {1, 2, 3})
    @DisplayName("the importer proposes chapter, section, requirement, answer and comment, and the three answer words")
    void theImporterProposesTheLayout(int level) {
        Workbook workbook = read(level);

        LayoutProposal proposal = LayoutProposal.of(workbook);

        assertThat(proposal.sheet()).isEqualTo(AsvsWorkbooks.sheetName(level));
        assertThat(proposal.columnHeaderRow()).contains(1);
        assertThat(proposal.firstItemRow()).contains(2);
        assertThat(proposal.lastItemRow()).contains(SIZES[level - 1] + 1);
        // The id column is stepped over and the level, right of the comment, is not guessed at: the
        // importer names both. Nothing is proposed as a contact, which is what a level left of the
        // answer would have been taken for.
        assertThat(proposal.columns()).isEqualTo(Map.of(
                ChecklistColumn.DOMAIN, "B",
                ChecklistColumn.OBJECTIVE, "C",
                ChecklistColumn.CONTROL, "D",
                ChecklistColumn.ANSWER, "E",
                ChecklistColumn.COMMENT, "F"));
        assertThat(proposal.answerValues()).containsExactly("Yes", "No", "Not applicable");
        assertThat(proposal.header()).isEmpty();
    }

    @ParameterizedTest(name = "L{0}")
    @ValueSource(ints = {1, 2, 3})
    @DisplayName("once the id and level columns are named, every requirement is an item keyed by its ASVS id")
    void theConfirmedLayoutReadsEveryRequirement(int level) {
        Workbook workbook = read(level);
        LayoutProposal proposal = LayoutProposal.of(workbook);
        Map<ChecklistColumn, String> columns = new java.util.EnumMap<>(proposal.columns());
        columns.put(ChecklistColumn.ID, "A");
        columns.put(ChecklistColumn.KPI, "G");
        ChecklistLayout layout = new ChecklistLayout(proposal.sheet(), columns, proposal.firstItemRow().orElseThrow(),
                proposal.lastItemRow().orElseThrow(), proposal.header(),
                new AnswerWords("Yes", "No", Optional.of("Not applicable")));

        TemplateVersion version = TemplateVersion.read(workbook, layout);

        List<Requirement> expected = AsvsWorkbooks.requirements(csv()).stream()
                .filter(requirement -> requirement.level() <= level)
                .toList();
        assertThat(version.items()).hasSize(SIZES[level - 1]);
        for (int i = 0; i < expected.size(); i++) {
            Requirement requirement = expected.get(i);
            ChecklistItem item = version.items().get(i);
            assertThat(item.key()).isEqualTo(ItemKey.fromId(requirement.id()));
            // Written once per group, filled down by the reader.
            assertThat(item.domain()).isEqualTo(requirement.chapterId() + " " + requirement.chapterName());
            assertThat(item.objective()).isEqualTo(requirement.sectionId() + " " + requirement.sectionName());
            assertThat(item.control()).isEqualTo(requirement.description());
            assertThat(item.kpi()).isEqualTo("ASVS level " + requirement.level());
            assertThat(item.contact()).isEmpty();
        }
    }

    @Test
    @DisplayName("an item's key is the same in all three workbooks, so an answer follows its line across levels")
    void keysAgreeAcrossLevels() {
        Map<Integer, List<ItemKey>> keys = java.util.stream.IntStream.rangeClosed(1, 3).boxed()
                .collect(Collectors.toMap(level -> level, level -> {
                    Workbook workbook = read(level);
                    Sheet sheet = workbook.sheet(AsvsWorkbooks.sheetName(level)).orElseThrow();
                    return java.util.stream.IntStream.rangeClosed(2, SIZES[level - 1] + 1)
                            .mapToObj(row -> ItemKey.fromId(sheet.text(new CellRef(1, row))))
                            .toList();
                }));

        assertThat(keys.get(3)).containsAll(keys.get(2));
        assertThat(keys.get(2)).containsAll(keys.get(1));
    }

    @Test
    @DisplayName("the first sheet names the source, the version, the licence and the CSV's digest")
    void theFirstSheetCarriesTheAttribution() {
        Workbook workbook = read(2);

        assertThat(workbook.sheets().getFirst().name()).isEqualTo("About");
        String about = workbook.sheets().getFirst().cells().values().stream()
                .map(value -> value instanceof CellValue.Text text ? text.text() : "")
                .collect(Collectors.joining("\n"));
        assertThat(about)
                .contains(AsvsWorkbooks.SOURCE)
                .contains("5.0.0")
                .contains("CC BY-SA 4.0")
                .contains(AsvsWorkbooks.LICENCE_URL)
                .contains(AsvsWorkbooks.CSV_SHA256);
    }

    @Test
    @DisplayName("two runs write the same bytes")
    void twoRunsWriteTheSameBytes() {
        Map<String, byte[]> first = AsvsWorkbooks.workbooks(csv());
        Map<String, byte[]> second = AsvsWorkbooks.workbooks(csv());

        assertThat(first.keySet()).containsExactly("asvs-5.0.0-L1.xlsx", "asvs-5.0.0-L2.xlsx", "asvs-5.0.0-L3.xlsx");
        first.forEach((name, bytes) -> assertThat(second.get(name)).as(name).isEqualTo(bytes));
    }

    /**
     * The reproducibility check CI runs, in {@code jvm}: the downloads are regenerated from the pinned
     * CSV and must come out byte for byte. A workbook edited by hand, or a generator changed without
     * regenerating, fails here rather than reaching the site.
     */
    @ParameterizedTest(name = "L{0}")
    @ValueSource(ints = {1, 2, 3})
    @DisplayName("the published workbook is exactly what the pinned CSV produces")
    void thePublishedWorkbookIsReproduced(int level) throws IOException {
        String name = AsvsWorkbooks.fileName(level);
        Path published = PUBLISHED.resolve(name);

        assertThat(published).as("run ./gradlew :vectispire-common:asvsWorkbooks").exists();
        assertThat(Files.readAllBytes(published))
                .as("%s differs from what the CSV produces: run ./gradlew :vectispire-common:asvsWorkbooks", name)
                .isEqualTo(AsvsWorkbooks.workbooks(csv()).get(name));
    }
}
