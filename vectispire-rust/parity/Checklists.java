// Golden vectors for the checklists (decision 0032): ChecklistText.normalize, ItemKey, ChecklistItem.contentDigest,
// ChecklistRule.parse/canonical/digest and their refusals, MavenVersion's order, and Workbook.read + LayoutProposal.of
// + TemplateVersion.read over a workbook written here — each the data a migration carries or a stored row is
// compared with.
//
// **Not JDK only**: the classes measured are vectispire-common's own, compiled from the sources of this commit, on
// the libraries the build pins (Jackson for the rules' canonical form, BouncyCastle for Digests). Compile, then run:
//
//   R=vectispire-java/vectispire-common/src/main/java; M=~/.m2/repository
//   CP=$M/com/fasterxml/jackson/core/jackson-databind/2.21.5/jackson-databind-2.21.5.jar:\
//   $M/com/fasterxml/jackson/core/jackson-core/2.21.5/jackson-core-2.21.5.jar:\
//   $M/com/fasterxml/jackson/core/jackson-annotations/2.21/jackson-annotations-2.21.jar:\
//   $M/org/bouncycastle/bcprov-jdk18on/1.80/bcprov-jdk18on-1.80.jar:$M/org/bouncycastle/bcutil-jdk18on/1.80/bcutil-jdk18on-1.80.jar:\
//   $M/org/bouncycastle/bcpkix-jdk18on/1.80/bcpkix-jdk18on-1.80.jar
//   javac -nowarn -proc:none -d /tmp/common -cp $CP -sourcepath $R $R/com/asmolabs/vectispire/common/domain/checklists/*.java
//   java -cp /tmp/common:$CP vectispire-rust/parity/Checklists.java
//
// (Jackson 2.21.5 where the build pins 2.22.4: the only cache on the machine that measured it. The canonical form is
// ObjectNode keys, strings, ints and a BigDecimal written by toString — nothing either version changed.)
//
// Output: Rust constants and tuples to paste into vectispire-domain/tests/java_parity_checklists.rs.
import com.asmolabs.vectispire.common.domain.checklists.*;
import com.asmolabs.vectispire.common.domain.dependencies.MavenVersion;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public class Checklists {

    static String q(String s) {
        if (s == null) {
            return "None";
        }
        StringBuilder out = new StringBuilder("\"");
        s.codePoints().forEach(c -> {
            if (c == '"' || c == '\\') {
                out.append('\\').appendCodePoint(c);
            } else if (c < 0x20 || c > 0x7e) {
                out.append(String.format("\\u{%x}", c));
            } else {
                out.appendCodePoint(c);
            }
        });
        return out.append('"').toString();
    }

    static String some(String s) {
        return s == null ? "None" : "Some(" + q(s) + ")";
    }

    public static void main(String[] args) throws Exception {
        String[] texts = {
            "", "  Two \n words​!  ", "ﬁle １２", "A b\u0007c", "x\u0085y", "a᠎b",
            "﻿bom", "été", "Ⅻ chapter", "soft­hyphen", "⁦iso⁩late", "tab\tand\u001Cfs",
            "　ideographic　space　", "가 jamo", "MiXeD Case", "ǅ digraph", "µ micro",
            "line\r\nbreak", " figure narrow", "😀 emoji", "İstanbul", "Σσς",
        };
        System.out.println("// ChecklistText.normalize, ItemKey.fromControl over the same inputs");
        System.out.println("pub const TEXTS: &[(&str, &str, Option<&str>)] = &[");
        for (String text : texts) {
            String key;
            try {
                key = ItemKey.fromControl(text).value();
            } catch (RuntimeException refused) {
                key = null;
            }
            System.out.println("    (" + q(text) + ", " + q(ChecklistText.normalize(text)) + ", " + some(key) + "),");
        }
        System.out.println("];");

        System.out.println("pub const IDS: &[(&str, &str)] = &[");
        for (String id : new String[] {"SEC-01", " sec 01 ", "ＳＥＣ-1"}) {
            System.out.println("    (" + q(id) + ", " + q(ItemKey.fromId(id).value()) + "),");
        }
        System.out.println("];");

        // contentDigest: (domain, objective, control, contact, kpi, evidence kind, validity, bound rule) → digest
        System.out.println("pub const DIGESTS: &[(&str, &str, &str, &str, &str, &str, Option<i64>, Option<&str>, &str)] = &[");
        Object[][] items = {
            {"Identity", "1. Accounts are personal", "Every account belongs to one named person.", "Security officer", "", "none", null, null},
            {"", "", "Shared accounts are disabled.", "", "No shared account", "link_or_file", 12, null},
            {" Identité ", "obj​", "Control  text", "anyone", "KPI", "file", null, "{\"kind\":\"x\"}"},
            {"Supply chain", "3. Dependencies are known", "Every build publishes an SBOM.", "Development lead", "SBOM on every release", "file", 1, "{\"kind\":\"dependency_analysis\",\"maxAgeDays\":7,\"requireSchedule\":true}"},
        };
        for (Object[] item : items) {
            EvidenceRequirement evidence = new EvidenceRequirement(EvidenceRequirement.Kind.parse((String) item[5]),
                    Optional.ofNullable((Integer) item[6]));
            ChecklistItem line = new ChecklistItem(ItemKey.fromControl((String) item[2]), 1, (String) item[0], (String) item[1],
                    (String) item[2], (String) item[3], (String) item[4], 7, evidence, Optional.ofNullable((String) item[7]));
            System.out.println("    (" + q((String) item[0]) + ", " + q((String) item[1]) + ", " + q((String) item[2]) + ", "
                    + q((String) item[3]) + ", " + q((String) item[4]) + ", " + q((String) item[5]) + ", "
                    + (item[6] == null ? "None" : "Some(" + item[6] + ")") + ", " + some((String) item[7]) + ", "
                    + q(line.contentDigest()) + "),");
        }
        System.out.println("];");

        String[] rules = {
            "{\"kind\":\"dependency_analysis\",\"maxAgeDays\":7,\"requireSchedule\":true}",
            "{\"kind\":\"DEPENDENCY_ANALYSIS\",\"maxAgeDays\":30,\"requireSchedule\":false,\"thresholds\":{\"high\":{\"maxOpen\":2},\"critical\":{\"maxOpen\":0,\"minResolvedRatio\":0.50}}}",
            "{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"import:quality-server/SonarQube\",\"builtin:sast\",\"plugin:semgrep-pro\"],\"thresholds\":{\"medium\":{\"minResolvedRatio\":0.6},\"critical\":{\"maxOpen\":0},\"high\":{\"maxOpen\":2}}}",
            "{\"kind\":\"coverage_threshold\",\"maxAgeDays\":14,\"metric\":\"line\",\"minimumRatio\":0.8000,\"aggregation\":\"per_repository\"}",
            "{\"kind\":\"coverage_threshold\",\"maxAgeDays\":14,\"metric\":\"branch\",\"minimumRatio\":1,\"aggregation\":\"project_weighted\",\"scope\":{\"include\":[\"org/example/**\",\"**/service/**\"],\"exclude\":[\"**/generated/**\"]}}",
            "{\"kind\":\"coverage_threshold\",\"maxAgeDays\":14,\"metric\":\"line\",\"minimumRatio\":1.0E-4,\"aggregation\":\"per_repository\"}",
            "{\"kind\":\"test_suite_passed\",\"maxAgeDays\":3,\"suitePattern\":\" *Test \",\"minimumTests\":1}",
            "{\"kind\":\"test_suite_passed\",\"maxAgeDays\":3,\"suitePatterns\":[\"*IT\",\"*Test\",\"*IT\"],\"minimumTests\":10}",
            "{\"kind\":\"test_suite_passed\",\"maxAgeDays\":3,\"suitePatterns\":[\"*IT\"],\"minimumTests\":10}",
            "{\"kind\":\"component_versions\",\"maxAgeDays\":30,\"components\":[{\"purlPrefix\":\"pkg:npm/left\",\"versions\":[\"1.2.0\",\"1.10.0\"]},{\"purlPrefix\":\"pkg:maven/com.example/ledger\",\"versions\":[\"[1.17,2.0)\",\"3.0\"]}]}",
            "{\"kind\":\"component_present\",\"maxAgeDays\":30,\"components\":[{\"purlPrefix\":\"pkg:npm/z\"},{\"purlPrefix\":\"pkg:maven/com.example\"}]}",
            "{\"kind\":\"change_review\",\"maxAgeDays\":1,\"minimumApprovals\":2,\"windowDays\":30,\"minimumRatio\":0.95,\"branch\":\"release/2026\"}",
            "{\"kind\":\"change_review\",\"maxAgeDays\":1,\"minimumApprovals\":1,\"windowDays\":30,\"minimumRatio\":1}",
            "{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"builtin:secret\"],\"thresholds\":{\"critical\":{\"maxOpen\":0},\"high\":{\"maxOpen\":0},\"medium\":{\"maxOpen\":0},\"low\":{\"maxOpen\":0}},\"note\":null}",
            // refusals
            "{\"maxAgeDays\":7}",
            "{\"kind\":\"dependency_analysis\"}",
            "{\"kind\":\"dependency_analysis\",\"maxAgeDays\":0,\"requireSchedule\":true}",
            "{\"kind\":\"dependency_analysis\",\"maxAgeDays\":7}",
            "{\"kind\":\"dependency_analysis\",\"maxAgeDays\":7,\"requireSchedule\":true,\"scopes\":[]}",
            "{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"builtin:sast\"]}",
            "{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"builtin:ai_review\"],\"thresholds\":{\"high\":{\"maxOpen\":1}}}",
            "{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"plugin:Bad_Id\"],\"thresholds\":{\"high\":{\"maxOpen\":1}}}",
            "{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"builtin:sast\",\"builtin:sast\"],\"thresholds\":{\"high\":{\"maxOpen\":1}}}",
            "{\"kind\":\"findings_threshold\",\"maxAgeDays\":0,\"scopes\":[\"nope\"],\"thresholds\":{}}",
            "{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"builtin:sast\"],\"thresholds\":{\"severe\":{\"maxOpen\":1}}}",
            "{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"builtin:sast\"],\"thresholds\":{\"high\":{}}}",
            "{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"builtin:sast\"],\"thresholds\":{\"high\":{\"minResolvedRatio\":1.5}}}",
            "{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"builtin:sast\"],\"thresholds\":{\"high\":{\"minResolvedRatio\":0.12345}}}",
            "{\"kind\":\"coverage_threshold\",\"maxAgeDays\":7,\"metric\":\"line\",\"minimumRatio\":0,\"aggregation\":\"per_repository\"}",
            "{\"kind\":\"coverage_threshold\",\"maxAgeDays\":7,\"metric\":\"lines\",\"minimumRatio\":0.5,\"aggregation\":\"per_repository\"}",
            "{\"kind\":\"coverage_threshold\",\"maxAgeDays\":7,\"metric\":\"line\",\"minimumRatio\":0.5,\"aggregation\":\"per_repository\",\"scope\":{\"include\":[\"org.example\"]}}",
            "{\"kind\":\"coverage_threshold\",\"maxAgeDays\":7,\"metric\":\"line\",\"minimumRatio\":0.5,\"aggregation\":\"per_repository\",\"scope\":{}}",
            "{\"kind\":\"test_suite_passed\",\"maxAgeDays\":3,\"suitePattern\":\"*Test\",\"suitePatterns\":[\"*IT\"],\"minimumTests\":1}",
            "{\"kind\":\"test_suite_passed\",\"maxAgeDays\":3,\"suitePattern\":\"*Test\",\"minimumTests\":0}",
            "{\"kind\":\"component_versions\",\"maxAgeDays\":30,\"components\":[{\"purlPrefix\":\"pkg:npm/left\",\"versions\":[\"[1.0,2.0)\"]}]}",
            "{\"kind\":\"component_versions\",\"maxAgeDays\":30,\"components\":[{\"purlPrefix\":\"pkg:maven/com.example/\",\"versions\":[\"1.0\"]}]}",
            "{\"kind\":\"component_versions\",\"maxAgeDays\":30,\"components\":[{\"purlPrefix\":\"pkg:maven/a/b\",\"versions\":[\"[2.0,1.0]\"]}]}",
            "{\"kind\":\"component_present\",\"maxAgeDays\":30,\"components\":[{\"purlPrefix\":\"pkg:npm/z\",\"versions\":[\"1\"]}]}",
            "{\"kind\":\"change_review\",\"maxAgeDays\":1,\"minimumApprovals\":0,\"windowDays\":30,\"minimumRatio\":1}",
            "{\"kind\":\"change_review\",\"maxAgeDays\":1,\"minimumApprovals\":1,\"windowDays\":30,\"minimumRatio\":1,\"branch\":\"a..b\"}",
            "{\"kind\":\"weekly_review\",\"maxAgeDays\":7}",
        };
        System.out.println("// ChecklistRule.parse(json): Ok((canonical, digest)) or Err(sentence)");
        System.out.println("pub const RULES: &[(&str, Result<(&str, &str), &str>)] = &[");
        for (String rule : rules) {
            String outcome;
            try {
                ChecklistRule parsed = ChecklistRule.parse(com.fasterxml.jackson.databind.json.JsonMapper.builder()
                        .enable(com.fasterxml.jackson.databind.DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS).build()
                        .readTree(rule));
                outcome = "Ok((" + q(parsed.canonical()) + ", " + q(parsed.digest()) + "))";
            } catch (RuntimeException refused) {
                outcome = "Err(" + q(refused.getMessage()) + ")";
            }
            System.out.println("    (" + q(rule) + ", " + outcome + "),");
        }
        System.out.println("];");

        String[][] versions = {
            {"1.0", "1"}, {"1.0-alpha-1", "1.0"}, {"1.0-SNAPSHOT", "1.0-rc1"}, {"1.0-ga", "1.0"}, {"1.0-sp", "1.0"},
            {"2.10", "2.9"}, {"1.0a1", "1.0-alpha-1"}, {"1.0.0.0", "1"}, {"1-1", "1.1"}, {"1.0-beta", "1.0-alpha"},
            {"1.0-cr1", "1.0-rc1"}, {"1.0-foo", "1.0-bar"}, {"1.0-foo", "1.0"}, {"0007", "7"}, {"1.0.RELEASE", "1.0"},
            {"2.0.0-M1", "2.0.0-alpha"}, {"1-x-2", "1-x-10"}, {"", "0"}, {"1.2.3-20240101.123456-1", "1.2.3"},
        };
        System.out.println("// MavenVersion.compareTo, its sign");
        System.out.println("pub const MAVEN_ORDER: &[(&str, &str, i32)] = &[");
        for (String[] pair : versions) {
            System.out.println("    (" + q(pair[0]) + ", " + q(pair[1]) + ", "
                    + Integer.signum(MavenVersion.of(pair[0]).compareTo(MavenVersion.of(pair[1]))) + "),");
        }
        System.out.println("];");

        byte[] workbook = workbook();
        System.out.println("pub const WORKBOOK_BASE64: &str = " + q(Base64.getEncoder().encodeToString(workbook)) + ";");
        Workbook read = Workbook.read(workbook, 10L * 1024 * 1024);
        System.out.println("pub const WORKBOOK_SHA256: &str = " + q(read.sha256()) + ";");
        LayoutProposal proposal = LayoutProposal.of(read);
        System.out.println("// LayoutProposal.of: sheet, header row, first, last, columns, header (field, label, value), answer values");
        System.out.println("pub const PROPOSAL: (&str, Option<u32>, Option<u32>, Option<u32>, &[(&str, &str)], &[(&str, &str, &str)], &[&str]) = ("
                + q(proposal.sheet()) + ", " + opt(proposal.columnHeaderRow()) + ", " + opt(proposal.firstItemRow()) + ", "
                + opt(proposal.lastItemRow()) + ", &[" + String.join(", ", proposal.columns().entrySet().stream()
                        .map(e -> "(" + q(e.getKey().wireName()) + ", " + q(e.getValue()) + ")").toList())
                + "], &[" + String.join(", ", proposal.header().entrySet().stream().map(e -> "(" + q(e.getKey().wireName())
                        + ", " + q(e.getValue().label().toString()) + ", " + q(e.getValue().value().toString()) + ")").toList())
                + "], &[" + String.join(", ", proposal.answerValues().stream().map(Checklists::q).toList()) + "]);");
        TemplateVersion version = TemplateVersion.read(read, proposal.confirm(AnswerWords.of("Done", "Not done")));
        System.out.println("// TemplateVersion.read: key, position, row, domain, objective, control, contact, kpi, content digest");
        System.out.println("pub const ITEMS: &[(&str, u32, u32, &str, &str, &str, &str, &str, &str)] = &[");
        for (ChecklistItem item : version.items()) {
            System.out.println("    (" + q(item.key().value()) + ", " + item.position() + ", " + item.row() + ", " + q(item.domain())
                    + ", " + q(item.objective()) + ", " + q(item.control()) + ", " + q(item.contact()) + ", " + q(item.kpi())
                    + ", " + q(item.contentDigest()) + "),");
        }
        System.out.println("];");

        byte[] sharedBook = workbook(true);
        System.out.println("pub const SHARED_WORKBOOK_BASE64: &str = " + q(Base64.getEncoder().encodeToString(sharedBook)) + ";");
        Workbook sharedRead = Workbook.read(sharedBook, 10L * 1024 * 1024);
        LayoutProposal sharedProposal = LayoutProposal.of(sharedRead);
        ChecklistLayout sharedLayout = sharedProposal.confirm(AnswerWords.of("Done", "Not done"));
        try {
            ChecklistRenderer.trial(sharedBook, sharedLayout, TemplateVersion.read(sharedRead, sharedLayout).items());
            System.out.println("pub const SHARED_REFUSAL: Option<(&str, &[(&str, &str, &str)])> = None;");
        } catch (WrittenFormulaException refused) {
            System.out.println("// ChecklistRenderer.trial: the sentence and the cells");
            System.out.println("pub const SHARED_REFUSAL: Option<(&str, &[(&str, &str, &str)])> = Some((" + q(refused.getMessage())
                    + ", &[" + String.join(", ", refused.cells().stream().map(c -> "(" + q(c.cell()) + ", " + q(c.kind()) + ", "
                            + q(c.range()) + ")").toList()) + "]));");
        }
        ChecklistRenderer.trial(workbook, proposal.confirm(AnswerWords.of("Done", "Not done")), version.items());
        System.out.println("// ChecklistRenderer.trial accepts the first workbook.");
    }

    static String opt(Optional<Integer> value) {
        return value.map(v -> "Some(" + v + ")").orElse("None");
    }

    static final String MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    static final String REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

    /** An invented template, shaped like decision 0032's description: title, header cells, a filled-down block, an x14 list. */
    static byte[] workbook() throws Exception {
        return workbook(false);
    }

    static byte[] workbook(boolean shared) throws Exception {
        LinkedHashMap<String, String> parts = new LinkedHashMap<>();
        parts.put("[Content_Types].xml", "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
                + "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
                + "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
                + "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>"
                + "</Types>");
        parts.put("_rels/.rels", "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
                + "<Relationship Id=\"rId1\" Type=\"" + REL + "/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>");
        parts.put("xl/workbook.xml", "<?xml version=\"1.0\"?><workbook xmlns=\"" + MAIN + "\" xmlns:r=\"" + REL + "\"><sheets>"
                + "<sheet name=\"Instructions\" sheetId=\"1\" r:id=\"rId1\"/><sheet name=\"Checklist\" sheetId=\"2\" r:id=\"rId2\"/>"
                + "<sheet name=\"Values\" sheetId=\"3\" r:id=\"rId3\"/></sheets><definedNames>"
                + "<definedName name=\"AnswerWords\">Values!$A$1:$A$2</definedName></definedNames></workbook>");
        parts.put("xl/_rels/workbook.xml.rels", "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
                + "<Relationship Id=\"rId1\" Type=\"" + REL + "/worksheet\" Target=\"worksheets/sheet1.xml\"/>"
                + "<Relationship Id=\"rId2\" Type=\"" + REL + "/worksheet\" Target=\"worksheets/sheet2.xml\"/>"
                + "<Relationship Id=\"rId3\" Type=\"" + REL + "/worksheet\" Target=\"/xl/worksheets/sheet3.xml\"/>"
                + "<Relationship Id=\"rId4\" Type=\"" + REL + "/sharedStrings\" Target=\"sharedStrings.xml\"/></Relationships>");
        String[] strings = {"Read every line and answer it.", "Release checklist", "Date", "Product", "Author", "Domain", "Objective",
            "Control", "Contact", "KPI", "Answer", "Comment (required when the answer is negative)", "Identity",
            "1. Accounts are personal", "Every account belongs to one named person.", "Security officer",
            "Shared accounts are disabled.", "No shared account in the directory", "2. Sessions expire", "Development lead",
            "Supply chain", "3. Dependencies are known", "Every build publishes an SBOM.", "SBOM on every release", "Done", "Not done"};
        StringBuilder sst = new StringBuilder("<?xml version=\"1.0\"?><sst xmlns=\"" + MAIN + "\">");
        for (String s : strings) {
            sst.append("<si><t xml:space=\"preserve\">").append(s.replace("&", "&amp;")).append("</t></si>");
        }
        // A rich-text string with a phonetic run, index 26.
        sst.append("<si><r><t>Idle sessions </t></r><r><t>close after 15 minutes.</t></r><rPh sb=\"0\" eb=\"1\"><t>ignored</t></rPh></si>");
        sst.append("</sst>");
        parts.put("xl/sharedStrings.xml", sst.toString());
        parts.put("xl/worksheets/sheet1.xml", "<?xml version=\"1.0\"?><worksheet xmlns=\"" + MAIN + "\"><sheetData><row r=\"1\">"
                + "<c r=\"A1\" t=\"s\"><v>0</v></c></row></sheetData></worksheet>");
        parts.put("xl/worksheets/sheet2.xml", "<?xml version=\"1.0\"?><worksheet xmlns=\"" + MAIN + "\" xmlns:x14=\"http://schemas.microsoft.com/office/spreadsheetml/2009/9/main\" xmlns:xm=\"http://schemas.microsoft.com/office/excel/2006/main\"><sheetData>"
                + "<row r=\"1\"><c r=\"A1\" t=\"s\"><v>1</v></c></row>"
                + "<row r=\"2\"><c r=\"A2\" t=\"s\"><v>2</v></c><c r=\"B2\"><f>TODAY()</f><v>46000</v></c></row>"
                + "<row r=\"3\"><c r=\"A3\" t=\"s\"><v>3</v></c><c r=\"B3\" t=\"inlineStr\"><is><t>Ledger &amp; co</t></is></c></row>"
                + "<row r=\"4\"><c r=\"A4\" t=\"s\"><v>4</v></c></row>"
                + "<row r=\"6\"><c r=\"A6\" t=\"s\"><v>5</v></c><c r=\"B6\" t=\"s\"><v>6</v></c><c r=\"C6\" t=\"s\"><v>7</v></c><c r=\"D6\" t=\"s\"><v>8</v></c><c r=\"E6\" t=\"s\"><v>9</v></c><c r=\"F6\" t=\"s\"><v>10</v></c><c r=\"G6\" t=\"s\"><v>11</v></c></row>"
                + "<row r=\"7\"><c r=\"A7\" t=\"s\"><v>12</v></c><c r=\"B7\" t=\"s\"><v>13</v></c><c r=\"C7\" t=\"s\"><v>14</v></c><c r=\"D7\" t=\"s\"><v>15</v></c>"
                + (shared ? "<c r=\"F7\"><f t=\"shared\" ref=\"F7:F8\" si=\"0\">A7</f><v>0</v></c>" : "") + "</row>"
                + "<row r=\"8\"><c r=\"C8\" t=\"s\"><v>16</v></c><c r=\"D8\" t=\"s\"><v>15</v></c><c r=\"E8\" t=\"s\"><v>17</v></c>"
                + (shared ? "<c r=\"F8\"><f t=\"shared\" si=\"0\"/><v>0</v></c>" : "") + "</row>"
                + "<row r=\"9\"><c r=\"B9\" t=\"s\"><v>18</v></c><c r=\"C9\" t=\"s\"><v>26</v></c><c r=\"D9\" t=\"s\"><v>19</v></c></row>"
                + "<row r=\"10\"><c r=\"A10\" t=\"s\"><v>20</v></c><c r=\"B10\" t=\"s\"><v>21</v></c><c r=\"C10\" t=\"s\"><v>22</v></c><c r=\"D10\" t=\"s\"><v>19</v></c><c r=\"E10\" t=\"s\"><v>23</v></c></row>"
                + "<row r=\"11\"><c r=\"C11\" t=\"str\"><v>Licences are   reviewed​.</v></c><c r=\"D11\" t=\"s\"><v>19</v></c></row>"
                + "</sheetData><mergeCells count=\"1\"><mergeCell ref=\"A1:G1\"/></mergeCells>"
                + "<extLst><ext uri=\"{CCE6A557-97BC-4b89-ADB6-D9C93CAAB3DF}\"><x14:dataValidations count=\"1\">"
                + "<x14:dataValidation type=\"list\" allowBlank=\"1\"><x14:formula1><xm:f>AnswerWords</xm:f></x14:formula1>"
                + "<xm:sqref>F7:F11</xm:sqref></x14:dataValidation></x14:dataValidations></ext></extLst></worksheet>");
        parts.put("xl/worksheets/sheet3.xml", "<?xml version=\"1.0\"?><worksheet xmlns=\"" + MAIN + "\"><sheetData>"
                + "<row r=\"1\"><c r=\"A1\" t=\"s\"><v>24</v></c></row><row r=\"2\"><c r=\"A2\" t=\"s\"><v>25</v></c></row>"
                + "</sheetData></worksheet>");
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
            for (Map.Entry<String, String> part : parts.entrySet()) {
                ZipEntry entry = new ZipEntry(part.getKey());
                entry.setTimeLocal(java.time.LocalDateTime.of(1980, 2, 1, 0, 0));
                zip.putNextEntry(entry);
                zip.write(part.getValue().getBytes(StandardCharsets.UTF_8));
                zip.closeEntry();
            }
        }
        return bytes.toByteArray();
    }
}
