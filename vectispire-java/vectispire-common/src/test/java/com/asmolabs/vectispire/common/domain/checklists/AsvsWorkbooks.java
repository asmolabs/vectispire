package com.asmolabs.vectispire.common.domain.checklists;

import com.asmolabs.vectispire.common.domain.crypto.Digests;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Writes OWASP ASVS 5.0.0 as three checklist templates, one per level, from OWASP's own CSV
 * (decision 0051 §1). Run by {@code ./gradlew :vectispire-common:asvsWorkbooks}, which writes them
 * into {@code docs-site/assets/asvs/}; {@code AsvsWorkbooksTest} fails when what is there is not what
 * this writes.
 *
 * <h2>A generator, not a code path</h2>
 *
 * <p>It lives beside the tests and ships in no jar: the product gains no ASVS import, and the
 * workbooks reach it the way any organisation's template does — imported, the layout confirmed by a
 * person, published under four-eyes. JDK only, like the reader and the renderer (0032 §10).
 *
 * <h2>The same CSV, the same bytes</h2>
 *
 * <p>The CSV's SHA-256 is pinned, and anything else is refused rather than converted: a requirement
 * reworded upstream would otherwise reach the downloads with the old version's name on it. Every zip
 * entry is <b>stored</b>, not deflated — the deflated bytes are whatever the JVM's zlib makes of them,
 * and a JDK built against the system's zlib on one machine and the bundled one on another writes two
 * archives from one input, which is exactly what a reproducibility check must not depend on. Entries
 * carry one fixed DOS time and no extended timestamp, in a fixed order; nothing is read from the
 * clock, the locale or the host.
 *
 * <h2>Shaped for the importer's proposal</h2>
 *
 * <p>{@link LayoutProposal} reads structure, not words, so the sheet is laid out the way it reads:
 * the answer column is the one a list validation covers; the chapter and the section are written on
 * the first row of their group and left blank below, which is how it tells a grouped column; the
 * requirement id at the left edge, unique on every row and followed by a grouped column, is stepped
 * over as an identifier. <b>The level sits right of the comment</b>, not before the answer as the
 * decision's table lists it: left of the answer, the proposal reads the columns after the control as
 * contact, then KPI, and would have proposed "ASVS level 1" as every line's contact — a wrong
 * proposal a person might confirm. Right of the comment it is proposed as nothing, and the importer
 * names it, as it names the id column, which the proposal never offers (whether a column identifies
 * the lines is the organisation's to say).
 */
final class AsvsWorkbooks {

    /** OWASP's file as released with tag {@code v5.0.0_release}: 345 requirements, 17 chapters. */
    static final String CSV_NAME = "OWASP_Application_Security_Verification_Standard_5.0.0_en.csv";

    static final String CSV_SHA256 = "6124dba176dc563f66363a11ae0c47f9b86b8a4a84c66a793670bd196ed86cd5";

    static final String VERSION = "5.0.0";

    static final String SOURCE = "https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release";

    static final String LICENCE = "Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)";

    static final String LICENCE_URL = "https://creativecommons.org/licenses/by-sa/4.0/";

    static final List<String> HEADER = List.of("chapter_id", "chapter_name", "section_id", "section_name", "req_id",
            "req_description", "L");

    /** The words of the answer list; the importer maps them to yes, no and not applicable. */
    static final List<String> ANSWERS = List.of("Yes", "No", "Not applicable");

    static final int LEVELS = 3;

    /** OWASP's release date: a fixed instant, so that no entry carries the hour it was written at. */
    private static final LocalDateTime ENTRY_TIME = LocalDateTime.of(2025, 5, 30, 0, 0);

    private static final String MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    private static final String REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    private static final String PACKAGE_REL = "http://schemas.openxmlformats.org/package/2006/relationships";

    private AsvsWorkbooks() {}

    /** One line of the CSV. */
    record Requirement(String chapterId, String chapterName, String sectionId, String sectionName, String id,
            String description, int level) {

        String chapter() {
            return chapterId + " " + chapterName;
        }

        String section() {
            return sectionId + " " + sectionName;
        }
    }

    /** {@code args[0]}: the CSV; {@code args[1]}: the directory the three workbooks are written into. */
    public static void main(String[] args) throws IOException {
        if (args.length != 2) {
            throw new IllegalArgumentException("usage: AsvsWorkbooks <asvs.csv> <output directory>");
        }
        Path out = Files.createDirectories(Path.of(args[1]));
        Map<String, byte[]> workbooks = workbooks(Files.readAllBytes(Path.of(args[0])));
        for (Map.Entry<String, byte[]> workbook : workbooks.entrySet()) {
            Files.write(out.resolve(workbook.getKey()), workbook.getValue());
        }
    }

    /** The file name each level's workbook is published under. */
    static String fileName(int level) {
        return "asvs-" + VERSION + "-L" + level + ".xlsx";
    }

    /** The checklist sheet's name; 31 characters at most, as Excel allows. */
    static String sheetName(int level) {
        return "ASVS " + VERSION + " L" + level;
    }

    /** The three workbooks by file name, L1 first. */
    static Map<String, byte[]> workbooks(byte[] csv) {
        String digest = Digests.sha256Hex(csv);
        if (!CSV_SHA256.equals(digest)) {
            throw new IllegalArgumentException("The CSV's SHA-256 is " + digest + ", not the pinned " + CSV_SHA256
                    + " of OWASP's " + CSV_NAME + ": a new ASVS version is a reviewed change of the pin, never "
                    + "a silent regeneration.");
        }
        List<Requirement> requirements = requirements(csv);
        Map<String, byte[]> workbooks = new LinkedHashMap<>();
        for (int level = 1; level <= LEVELS; level++) {
            int max = level;
            workbooks.put(fileName(level), workbook(level,
                    requirements.stream().filter(requirement -> requirement.level() <= max).toList()));
        }
        return workbooks;
    }

    // ---- The CSV ----------------------------------------------------------------------------------

    /** RFC 4180: quoted fields may hold commas, doubled quotes and line breaks. */
    static List<Requirement> requirements(byte[] csv) {
        List<List<String>> records = records(new String(csv, StandardCharsets.UTF_8));
        if (records.isEmpty() || !records.getFirst().equals(HEADER)) {
            throw new IllegalArgumentException("The CSV's header is not " + HEADER + ".");
        }
        List<Requirement> requirements = new ArrayList<>();
        for (List<String> record : records.subList(1, records.size())) {
            if (record.size() != HEADER.size()) {
                throw new IllegalArgumentException("A CSV record has " + record.size() + " fields: " + record);
            }
            requirements.add(new Requirement(record.get(0), record.get(1), record.get(2), record.get(3), record.get(4),
                    record.get(5), Integer.parseInt(record.get(6))));
        }
        return requirements;
    }

    private static List<List<String>> records(String text) {
        List<List<String>> records = new ArrayList<>();
        List<String> record = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quoted) {
                if (c == '"' && i + 1 < text.length() && text.charAt(i + 1) == '"') {
                    field.append('"');
                    i++;
                } else if (c == '"') {
                    quoted = false;
                } else {
                    field.append(c);
                }
            } else if (c == '"') {
                quoted = true;
            } else if (c == ',') {
                record.add(field.toString());
                field.setLength(0);
            } else if (c == '\r' || c == '\n') {
                if (c == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n') {
                    i++;
                }
                // OWASP's file ends with an empty line after its last CRLF: a blank line is no record.
                if (!record.isEmpty() || !field.isEmpty()) {
                    record.add(field.toString());
                    field.setLength(0);
                    records.add(record);
                    record = new ArrayList<>();
                }
            } else {
                field.append(c);
            }
        }
        if (quoted) {
            throw new IllegalArgumentException("The CSV ends inside a quoted field.");
        }
        if (!field.isEmpty() || !record.isEmpty()) {
            record.add(field.toString());
            records.add(record);
        }
        return records;
    }

    // ---- The workbook -----------------------------------------------------------------------------

    private static byte[] workbook(int level, List<Requirement> requirements) {
        Map<String, String> parts = new LinkedHashMap<>();
        parts.put("[Content_Types].xml", """
                <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
                <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">\
                <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>\
                <Default Extension="xml" ContentType="application/xml"/>\
                <Override PartName="/xl/workbook.xml" \
                ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>\
                <Override PartName="/xl/worksheets/sheet1.xml" \
                ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>\
                <Override PartName="/xl/worksheets/sheet2.xml" \
                ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>\
                <Override PartName="/xl/styles.xml" \
                ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>\
                </Types>""");
        parts.put("_rels/.rels", """
                <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
                <Relationships xmlns="%s">\
                <Relationship Id="rId1" Type="%s/officeDocument" Target="xl/workbook.xml"/>\
                </Relationships>""".formatted(PACKAGE_REL, REL));
        // The checklist is the active tab: the attribution comes first, as the licence asks, but the
        // person opening the file came for the requirements.
        parts.put("xl/workbook.xml", """
                <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
                <workbook xmlns="%s" xmlns:r="%s">\
                <bookViews><workbookView activeTab="1"/></bookViews><sheets>\
                <sheet name="About" sheetId="1" r:id="rId1"/>\
                <sheet name="%s" sheetId="2" r:id="rId2"/>\
                </sheets></workbook>""".formatted(MAIN, REL, sheetName(level)));
        parts.put("xl/_rels/workbook.xml.rels", """
                <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
                <Relationships xmlns="%1$s">\
                <Relationship Id="rId1" Type="%2$s/worksheet" Target="worksheets/sheet1.xml"/>\
                <Relationship Id="rId2" Type="%2$s/worksheet" Target="worksheets/sheet2.xml"/>\
                <Relationship Id="rId3" Type="%2$s/styles" Target="styles.xml"/>\
                </Relationships>""".formatted(PACKAGE_REL, REL));
        // Style 1: a bold header, wrapped. Style 2: wrapped text, aligned to the top of its row.
        parts.put("xl/styles.xml", """
                <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
                <styleSheet xmlns="%s">\
                <fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>\
                <font><b/><sz val="11"/><name val="Calibri"/></font></fonts>\
                <fills count="2"><fill><patternFill patternType="none"/></fill>\
                <fill><patternFill patternType="gray125"/></fill></fills>\
                <borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>\
                <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>\
                <cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>\
                <xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1">\
                <alignment vertical="top" wrapText="1"/></xf>\
                <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1">\
                <alignment vertical="top" wrapText="1"/></xf></cellXfs>\
                <cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>\
                </styleSheet>""".formatted(MAIN));
        parts.put("xl/worksheets/sheet1.xml", about(level, requirements.size()));
        parts.put("xl/worksheets/sheet2.xml", checklist(requirements));
        return zip(parts);
    }

    /**
     * The attribution CC BY-SA 4.0 asks for — creator, licence, source, what was changed — and the
     * digest of the CSV it was made from. The importer reads only the checklist sheet.
     */
    private static String about(int level, int count) {
        List<List<String>> rows = List.of(
                List.of("OWASP Application Security Verification Standard " + VERSION + ", level " + level),
                List.of(),
                List.of("Source", "OWASP Application Security Verification Standard " + VERSION + ", © the OWASP "
                        + "Foundation and the ASVS contributors"),
                List.of("Released by OWASP", SOURCE),
                List.of("Version", VERSION),
                List.of("Licence", LICENCE + ", " + LICENCE_URL),
                List.of("Made from", CSV_NAME),
                List.of("Its SHA-256", CSV_SHA256),
                List.of("Requirements", count + " — every requirement whose level is " + level + " or lower"),
                List.of("Changes", "Requirements of a higher level left out; chapter and section written once per "
                        + "group; an answer list (" + String.join(", ", ANSWERS) + ") and a comment column added. "
                        + "The requirement text is OWASP's, unchanged."),
                List.of("This workbook", "An adaptation of ASVS, distributed under the same licence (CC BY-SA 4.0). "
                        + "It is not an OWASP publication and OWASP does not endorse it. Answering it states which "
                        + "requirements were checked, by whom and how; it is not a claim of conformance."),
                List.of("Generated by", "Vectispire's AsvsWorkbooks, decision 0051 — "
                        + "https://github.com/asmolabs/vectispire"));
        StringBuilder data = new StringBuilder();
        for (int i = 0; i < rows.size(); i++) {
            data.append(row(i + 1, rows.get(i), i == 0 ? 1 : 2));
        }
        return worksheet("<cols><col min=\"1\" max=\"1\" width=\"20\" customWidth=\"1\"/>"
                + "<col min=\"2\" max=\"2\" width=\"110\" customWidth=\"1\"/></cols>", data.toString(), "");
    }

    /** Columns A to G: id, chapter, section, requirement, answer, comment, level. */
    private static String checklist(List<Requirement> requirements) {
        StringBuilder data = new StringBuilder();
        data.append(row(1, List.of("Requirement", "Chapter", "Section", "Requirement text", "Answer", "Comment",
                "Level"), 1));
        String chapter = "";
        String section = "";
        int rowNumber = 2;
        for (Requirement requirement : requirements) {
            // Written on the first row of its group only: the fill-down shape the importer reads as
            // grouped, and fills down again when it reads the items.
            boolean newChapter = !requirement.chapter().equals(chapter);
            boolean newSection = newChapter || !requirement.section().equals(section);
            chapter = requirement.chapter();
            section = requirement.section();
            data.append(row(rowNumber++, List.of(requirement.id(), newChapter ? chapter : "", newSection ? section : "",
                    requirement.description(), "", "", "ASVS level " + requirement.level()), 2));
        }
        int last = requirements.size() + 1;
        String validation = "<dataValidations count=\"1\"><dataValidation type=\"list\" allowBlank=\"1\" "
                + "showErrorMessage=\"1\" sqref=\"E2:E" + last + "\"><formula1>\"" + String.join(",", ANSWERS)
                + "\"</formula1></dataValidation></dataValidations>";
        String views = "<sheetViews><sheetView workbookViewId=\"0\"><pane ySplit=\"1\" topLeftCell=\"A2\" "
                + "activePane=\"bottomLeft\" state=\"frozen\"/></sheetView></sheetViews>";
        String cols = "<cols>" + col(1, 11) + col(2, 22) + col(3, 28) + col(4, 80) + col(5, 15) + col(6, 40)
                + col(7, 13) + "</cols>";
        return worksheet(views + cols, data.toString(), validation);
    }

    private static String col(int index, int width) {
        return "<col min=\"" + index + "\" max=\"" + index + "\" width=\"" + width + "\" customWidth=\"1\"/>";
    }

    /** Blank values are left out: an empty inline string is a cell, and the proposal reads cells. */
    private static String row(int number, List<String> values, int style) {
        StringBuilder row = new StringBuilder("<row r=\"").append(number).append("\">");
        for (int column = 0; column < values.size(); column++) {
            String value = values.get(column);
            if (value.isEmpty()) {
                continue;
            }
            row.append("<c r=\"").append(CellRef.letters(column + 1)).append(number).append("\" s=\"").append(style)
                    .append("\" t=\"inlineStr\"><is><t xml:space=\"preserve\">").append(escape(value))
                    .append("</t></is></c>");
        }
        return row.append("</row>").toString();
    }

    private static String worksheet(String before, String rows, String after) {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<worksheet xmlns=\"" + MAIN
                + "\" xmlns:r=\"" + REL + "\">" + before + "<sheetData>" + rows + "</sheetData>" + after + "</worksheet>";
    }

    private static String escape(String text) {
        StringBuilder escaped = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '&' -> escaped.append("&amp;");
                case '<' -> escaped.append("&lt;");
                case '>' -> escaped.append("&gt;");
                case '"' -> escaped.append("&quot;");
                default -> {
                    if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
                        throw new IllegalArgumentException("A control character no XML part can hold: U+"
                                + Integer.toHexString(c));
                    }
                    escaped.append(c);
                }
            }
        }
        return escaped.toString();
    }

    /** Stored entries, in the order given, at one fixed time. */
    private static byte[] zip(Map<String, String> parts) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes, StandardCharsets.UTF_8)) {
            for (Map.Entry<String, String> part : parts.entrySet()) {
                byte[] content = part.getValue().getBytes(StandardCharsets.UTF_8);
                ZipEntry entry = new ZipEntry(part.getKey());
                entry.setMethod(ZipEntry.STORED);
                entry.setSize(content.length);
                entry.setCompressedSize(content.length);
                CRC32 crc = new CRC32();
                crc.update(content);
                entry.setCrc(crc.getValue());
                // A local time inside the DOS range is written as a DOS time alone; setTime(long)
                // would go through the default time zone, which differs between a laptop and a runner.
                entry.setTimeLocal(ENTRY_TIME);
                zip.putNextEntry(entry);
                zip.write(content);
                zip.closeEntry();
            }
        } catch (IOException impossible) {
            throw new UncheckedIOException(impossible);
        }
        return bytes.toByteArray();
    }
}
