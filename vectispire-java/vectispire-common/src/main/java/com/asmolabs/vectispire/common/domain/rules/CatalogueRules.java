package com.asmolabs.vectispire.common.domain.rules;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The rules one catalogue file holds, read and kept <b>one rule at a time</b>.
 *
 * <p>A file of the upstream catalogue may declare several rules, and their metadata differs: a
 * {@code vuln} beside an {@code audit}, a {@code HIGH} beside a {@code LOW}. Filtering by file would
 * either keep the audit rule for its neighbour's sake or drop the neighbour for the audit rule's, so
 * the file is cut at its rules and written back with only those that pass.
 *
 * <p><b>Read by its layout, not by a YAML parser.</b> This module carries Jackson and nothing else on
 * purpose (see its build file), and a parser would also have to <em>write</em> the file back — which
 * reformats it, and a rule's text is what an operator reads when a finding is disputed. Cutting at the
 * rule list's own items leaves every kept byte as the upstream wrote it, and a file whose rules all
 * pass comes back as the very same string. The cost is that the layout has to be the usual one; when
 * it is not, the file is <b>kept whole</b> rather than guessed at — unknown is not low.
 *
 * <p><b>The rule's id is never touched</b>: it enters an issue's fingerprint, and a filter that renamed
 * a rule would resolve and recreate every issue it had found.
 */
public final class CatalogueRules {

    private static final Pattern RULES_KEY = Pattern.compile("^rules:\\s*(#.*)?$");

    /** An item of a block sequence: the dash, then a space or the end of the line. */
    private static final Pattern ITEM = Pattern.compile("^( *)-( +|$)");

    private static final Pattern KEY = Pattern.compile("^( *)([A-Za-z_][A-Za-z0-9_-]*):(.*)$");

    private static final Pattern RULE_ID = Pattern.compile("^ *-? *id: *[\"']?([^\"'#\\s]+)");

    private CatalogueRules() {}

    /**
     * What one rule's metadata says about how far to trust it.
     *
     * @param confidence {@code metadata.confidence} in upper case, or empty when the rule does not say
     * @param subcategories {@code metadata.subcategory} in lower case — a list in the upstream's schema,
     *     a single value in some of its files — empty when the rule does not say
     */
    public record Rule(String id, Optional<String> confidence, Set<String> subcategories, String text) {

        /** {@code audit}: the rule points at a construct to review, not at a flaw it has confirmed. */
        public boolean isAudit() {
            return subcategories.contains("audit");
        }

        /** {@code confidence: LOW}. A rule that does not say is not low: unknown is not low. */
        public boolean isLowConfidence() {
            return confidence.filter("LOW"::equals).isPresent();
        }
    }

    /**
     * The rules a file declares, each with its own text, or empty when the file is not laid out as
     * a top-level {@code rules:} block sequence this can cut without guessing.
     */
    public static Optional<List<Rule>> rulesOf(String content) {
        return split(content).map(Split::rules);
    }

    /**
     * The file with only the rules {@code keep} accepts.
     *
     * @return the content unchanged when every rule passes — byte for byte, so the stored set's hash
     *     does not move for a file the filter did not touch — and also when the file cannot be cut
     *     (kept whole: unknown is not low); empty when no rule passes, so the file is dropped rather
     *     than stored as a rule file without rules
     */
    public static Optional<String> keep(String content, Predicate<Rule> keep) {
        Optional<Split> split = split(content);
        if (split.isEmpty()) {
            return Optional.of(content);
        }
        List<Rule> rules = split.get().rules();
        List<Rule> kept = rules.stream().filter(keep).toList();
        if (kept.size() == rules.size()) {
            return Optional.of(content);
        }
        if (kept.isEmpty()) {
            return Optional.empty();
        }
        StringBuilder rewritten = new StringBuilder(split.get().head());
        kept.forEach(rule -> rewritten.append(rule.text()));
        rewritten.append(split.get().tail());
        return Optional.of(rewritten.toString());
    }

    private record Split(String head, List<Rule> rules, String tail) {}

    private static Optional<Split> split(String content) {
        List<String> lines = linesOf(content);
        int rulesKey = -1;
        for (int index = 0; index < lines.size(); index++) {
            if (RULES_KEY.matcher(strip(lines.get(index))).matches()) {
                rulesKey = index;
                break;
            }
        }
        if (rulesKey < 0) {
            return Optional.empty();
        }

        // The first item fixes the sequence's indentation; every item after it sits at exactly that.
        int first = rulesKey + 1;
        while (first < lines.size() && isBlankOrComment(lines.get(first))) {
            first++;
        }
        if (first == lines.size()) {
            return Optional.empty();
        }
        Matcher firstItem = ITEM.matcher(strip(lines.get(first)));
        if (!firstItem.find()) {
            return Optional.empty();
        }
        int indent = firstItem.group(1).length();

        List<int[]> items = new ArrayList<>();
        int start = first;
        int end = lines.size();
        for (int index = first + 1; index < lines.size(); index++) {
            String line = strip(lines.get(index));
            if (isBlankOrComment(line)) {
                continue;
            }
            int column = indentOf(line);
            if (column > indent) {
                continue;
            }
            Matcher item = ITEM.matcher(line);
            if (column == indent && item.find() && item.group(1).length() == indent) {
                items.add(new int[] {start, index});
                start = index;
                continue;
            }
            if (column == 0) {
                // Another top-level key: the sequence ended. Whatever follows is kept as it is.
                end = index;
                break;
            }
            // Less indented than the items and not at the margin: not a layout this reads safely.
            return Optional.empty();
        }
        items.add(new int[] {start, end});

        List<Rule> rules = new ArrayList<>(items.size());
        for (int[] range : items) {
            List<String> text = lines.subList(range[0], range[1]);
            Optional<Rule> rule = ruleOf(text, indent);
            if (rule.isEmpty()) {
                return Optional.empty();
            }
            rules.add(rule.get());
        }
        return Optional.of(new Split(
                String.join("", lines.subList(0, first)),
                rules,
                String.join("", lines.subList(end, lines.size()))));
    }

    /** One item of the sequence. It must name an id, or it is not a rule this can account for. */
    private static Optional<Rule> ruleOf(List<String> text, int indent) {
        String id = null;
        for (String line : text) {
            Matcher matcher = RULE_ID.matcher(strip(line));
            if (matcher.find() && (indentOf(strip(line)) == indent || indentOf(strip(line)) == keyIndentOf(text, indent))) {
                id = matcher.group(1);
                break;
            }
        }
        if (id == null) {
            return Optional.empty();
        }

        int keys = keyIndentOf(text, indent);
        Optional<String> confidence = Optional.empty();
        Set<String> subcategories = new LinkedHashSet<>();
        for (int index = 0; index < text.size(); index++) {
            if (!isKeyAt(text.get(index), keys, "metadata") || !valueOf(text.get(index)).isEmpty()) {
                continue;
            }
            int children = -1;
            for (int child = index + 1; child < text.size(); child++) {
                String line = strip(text.get(child));
                if (isBlankOrComment(line)) {
                    continue;
                }
                int column = indentOf(line);
                if (column <= keys) {
                    break;
                }
                if (children < 0) {
                    children = column;
                }
                if (column != children) {
                    continue;
                }
                if (isKeyAt(line, children, "confidence")) {
                    String value = unquote(valueOf(line));
                    if (!value.isEmpty()) {
                        confidence = Optional.of(value.toUpperCase(Locale.ROOT));
                    }
                } else if (isKeyAt(line, children, "subcategory")) {
                    subcategories.addAll(subcategoriesOf(text, child, children));
                }
            }
            break;
        }
        return Optional.of(new Rule(id, confidence, Set.copyOf(subcategories), String.join("", text)));
    }

    /** Inline ({@code [vuln, audit]}, {@code audit}) or as a block sequence under the key. */
    private static List<String> subcategoriesOf(List<String> text, int at, int column) {
        List<String> values = new ArrayList<>();
        String inline = valueOf(strip(text.get(at)));
        if (!inline.isEmpty()) {
            String list = inline.startsWith("[") && inline.endsWith("]")
                    ? inline.substring(1, inline.length() - 1)
                    : inline;
            for (String value : list.split(",")) {
                String cleaned = unquote(value.trim());
                if (!cleaned.isEmpty()) {
                    values.add(cleaned.toLowerCase(Locale.ROOT));
                }
            }
            return values;
        }
        for (int index = at + 1; index < text.size(); index++) {
            String line = strip(text.get(index));
            if (isBlankOrComment(line)) {
                continue;
            }
            int lineColumn = indentOf(line);
            Matcher item = ITEM.matcher(line);
            // YAML lets a sequence under a key sit at the key's own column, which is how the upstream writes it.
            if (lineColumn < column || !item.find() || (lineColumn == column && item.group(1).length() != column)) {
                break;
            }
            String cleaned = unquote(withoutComment(line.substring(item.end())).trim());
            if (!cleaned.isEmpty()) {
                values.add(cleaned.toLowerCase(Locale.ROOT));
            }
        }
        return values;
    }

    /** Where an item's keys sit: just past its dash, as {@code - id: …} puts them. */
    private static int keyIndentOf(List<String> text, int indent) {
        Matcher item = ITEM.matcher(strip(text.get(0)));
        if (item.find() && item.end() < strip(text.get(0)).length()) {
            return item.end();
        }
        for (int index = 1; index < text.size(); index++) {
            String line = strip(text.get(index));
            if (!isBlankOrComment(line)) {
                return indentOf(line);
            }
        }
        return indent + 2;
    }

    private static boolean isKeyAt(String line, int column, String name) {
        String stripped = strip(line);
        if (indentOf(stripped) == column) {
            Matcher key = KEY.matcher(stripped);
            return key.matches() && key.group(2).equals(name);
        }
        // The item's first key shares its line with the dash.
        Matcher item = ITEM.matcher(stripped);
        if (item.find() && item.end() == column) {
            Matcher key = KEY.matcher(" ".repeat(column) + stripped.substring(item.end()));
            return key.matches() && key.group(2).equals(name);
        }
        return false;
    }

    private static String valueOf(String line) {
        String stripped = strip(line);
        int colon = stripped.indexOf(':');
        return colon < 0 ? "" : withoutComment(stripped.substring(colon + 1)).trim();
    }

    private static String withoutComment(String value) {
        int hash = value.indexOf(" #");
        return hash < 0 ? value : value.substring(0, hash);
    }

    private static String unquote(String value) {
        if (value.length() >= 2
                && ((value.startsWith("\"") && value.endsWith("\"")) || (value.startsWith("'") && value.endsWith("'")))) {
            return value.substring(1, value.length() - 1);
        }
        return value;
    }

    /** Lines with their terminators, so that joining them gives back exactly the original text. */
    private static List<String> linesOf(String content) {
        List<String> lines = new ArrayList<>();
        int start = 0;
        for (int index = 0; index < content.length(); index++) {
            if (content.charAt(index) == '\n') {
                lines.add(content.substring(start, index + 1));
                start = index + 1;
            }
        }
        if (start < content.length()) {
            lines.add(content.substring(start));
        }
        return lines;
    }

    private static String strip(String line) {
        return line.replaceAll("[\\r\\n]+$", "");
    }

    private static boolean isBlankOrComment(String line) {
        String trimmed = strip(line).trim();
        return trimmed.isEmpty() || trimmed.startsWith("#");
    }

    private static int indentOf(String line) {
        int column = 0;
        while (column < line.length() && line.charAt(column) == ' ') {
            column++;
        }
        return column;
    }
}
