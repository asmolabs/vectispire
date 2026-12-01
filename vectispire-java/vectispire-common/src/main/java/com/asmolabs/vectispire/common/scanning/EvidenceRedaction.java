package com.asmolabs.vectispire.common.scanning;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * What is taken out of a scanner's report before it leaves the executor as evidence (decision 0049 §2).
 *
 * <p><b>A security boundary, and tested as one</b> ({@code EvidenceRedactionTest}): what passes here is stored
 * in the database, sent over the agent protocol and handed to whoever downloads the bundle. It runs on the
 * executor, before the output is hashed and compressed, so nothing removed here exists anywhere else.
 *
 * <p><b>A report this cannot read is not kept at all</b> ({@link Optional#empty()}): a redaction that skipped
 * what it did not understand would pass it through whole.
 */
public final class EvidenceRedaction {

    private EvidenceRedaction() {}

    /**
     * A redacted document, and the names of what was taken out of it.
     *
     * @param removed field paths, {@code *} standing for any key of a map, sorted — what the record's details
     *     list, so that an auditor knows the document is not what the tool printed and what is missing
     */
    public record Redacted(JsonNode document, SortedSet<String> removed) {}

    /**
     * The only fields of a Gitleaks finding that leave the executor, with the shape each must have.
     *
     * <p><b>An allowlist, not a removal of {@code Secret} and {@code Match}.</b> Gitleaks has already added a field
     * that carries the value — {@code Line} — and the next one must be dropped by default rather than shipped
     * until somebody notices. A field of the wrong shape is dropped too: a {@code Tags} that became an object
     * could carry anything.
     *
     * <p>No hash of the secret is kept: a hash of a short or structured credential is a search away from the
     * credential, and {@code Fingerprint} already identifies the finding ({@code file:rule:line} without git).
     */
    static final Map<String, Predicate<JsonNode>> GITLEAKS_KEPT = Map.ofEntries(
            Map.entry("RuleID", JsonNode::isTextual),
            Map.entry("Description", JsonNode::isTextual),
            Map.entry("File", JsonNode::isTextual),
            Map.entry("SymlinkFile", JsonNode::isTextual),
            Map.entry("StartLine", JsonNode::isIntegralNumber),
            Map.entry("EndLine", JsonNode::isIntegralNumber),
            Map.entry("StartColumn", JsonNode::isIntegralNumber),
            Map.entry("EndColumn", JsonNode::isIntegralNumber),
            Map.entry("Entropy", JsonNode::isNumber),
            Map.entry("Tags", EvidenceRedaction::isArrayOfText),
            Map.entry("Fingerprint", JsonNode::isTextual));

    /**
     * What a removed field is listed as. A name Gitleaks would write is an identifier; anything else is listed
     * without its text, since a key is text too and this list leaves the executor.
     */
    private static final Pattern LISTABLE_NAME = Pattern.compile("[A-Za-z][A-Za-z0-9_]{0,63}");
    private static final String UNLISTABLE = "(a field whose name is not an identifier)";

    /**
     * Gitleaks' report, every finding reduced to {@link #GITLEAKS_KEPT}; empty for a document that is not the
     * array of objects Gitleaks writes.
     */
    public static Optional<Redacted> gitleaks(JsonNode report) {
        if (report == null || !report.isArray()) {
            return Optional.empty();
        }
        SortedSet<String> removed = new TreeSet<>();
        ArrayNode kept = JsonNodeFactory.instance.arrayNode();
        for (JsonNode finding : report) {
            if (!finding.isObject()) {
                return Optional.empty();
            }
            ObjectNode reduced = kept.addObject();
            for (Map.Entry<String, JsonNode> field : finding.properties()) {
                Predicate<JsonNode> shape = GITLEAKS_KEPT.get(field.getKey());
                if (shape != null && shape.test(field.getValue())) {
                    reduced.set(field.getKey(), field.getValue());
                } else {
                    removed.add(LISTABLE_NAME.matcher(field.getKey()).matches() ? field.getKey() : UNLISTABLE);
                }
            }
        }
        return Optional.of(new Redacted(kept, removed));
    }

    /**
     * Fields of a Semgrep result's {@code extra} that are source text, or rewritten source.
     *
     * <p>{@code lines} is the matched lines; {@code dataflow_trace} quotes the taint's source, sink and every
     * variable between; {@code fix}, {@code fixed_lines} and {@code rendered_fix} are the matched code rewritten.
     * Semgrep's rules include secret detectors, so without this the evidence would carry the very secrets the
     * Gitleaks redaction removes.
     *
     * <p><b>And the hashes of what was matched</b>: {@code fingerprint}, {@code match_based_id} and {@code
     * syntactic_id} are digests computed over the matched code with the rule and the path, all three known to the
     * reader — a search away from a short secret, the reason the Gitleaks redaction keeps no hash either. Vectispire
     * reads none of them: a static-analysis issue is identified by its rule, file and line.
     *
     * <p><b>{@code message} is kept</b>, though a rule may interpolate a metavariable into it: it is the finding's
     * description, stored on the issue and shown to everyone who sees the target — wider than this bundle's
     * readers — so removing it here would hide nothing.
     */
    static final List<String> SEMGREP_EXTRA_REMOVED = List.of("lines", "dataflow_trace", "fix", "fixed_lines",
            "rendered_fix", "fingerprint", "match_based_id", "syntactic_id");

    /** Fields of a metavariable binding that hold the code it bound, or a digest of it ({@code unique_id.md5sum}). */
    static final Set<String> SEMGREP_METAVARIABLE_REMOVED = Set.of("abstract_content", "svalue_abstract_content",
            "md5sum");

    /**
     * Fields of a Semgrep error that quote the analysed file: a syntax error names the token it did not expect,
     * which is whatever the file held there.
     */
    static final List<String> SEMGREP_ERROR_REMOVED = List.of("message", "long_msg", "short_msg");

    /**
     * Semgrep's report with the source text above removed; empty for a document that is not the object Semgrep
     * writes, or whose results or errors are not lists of objects.
     */
    public static Optional<Redacted> semgrep(JsonNode report) {
        if (report == null || !report.isObject()) {
            return Optional.empty();
        }
        ObjectNode copy = report.deepCopy();
        SortedSet<String> removed = new TreeSet<>();
        JsonNode results = copy.path("results");
        if (!results.isMissingNode() && !eachObject(results)) {
            return Optional.empty();
        }
        for (JsonNode result : results) {
            JsonNode extra = result.path("extra");
            if (!extra.isObject()) {
                continue;
            }
            for (String field : SEMGREP_EXTRA_REMOVED) {
                if (((ObjectNode) extra).remove(field) != null) {
                    removed.add("results.extra." + field);
                }
            }
            JsonNode metavariables = extra.path("metavars");
            if (metavariables.isObject()) {
                for (JsonNode binding : metavariables) {
                    removeEverywhere(binding, SEMGREP_METAVARIABLE_REMOVED, "results.extra.metavars.*", removed);
                }
            } else if (!metavariables.isMissingNode()) {
                ((ObjectNode) extra).remove("metavars");
                removed.add("results.extra.metavars");
            }
        }
        JsonNode errors = copy.path("errors");
        if (!errors.isMissingNode() && !eachObject(errors)) {
            return Optional.empty();
        }
        for (JsonNode error : errors) {
            for (String field : SEMGREP_ERROR_REMOVED) {
                if (((ObjectNode) error).remove(field) != null) {
                    removed.add("errors." + field);
                }
            }
        }
        return Optional.of(new Redacted(copy, removed));
    }

    /**
     * Checkov's report without its code blocks — the lines of the checked file, which its secrets framework fills
     * with what it found. The scanner runs it with {@code --compact}, which prints none; removed here as well so
     * that an image override, or a version that ignores the flag, does not change what leaves.
     *
     * <p>Empty for a document that is neither an object nor an array.
     */
    public static Optional<Redacted> checkov(JsonNode report) {
        if (report == null || !(report.isObject() || report.isArray())) {
            return Optional.empty();
        }
        JsonNode copy = report.deepCopy();
        SortedSet<String> removed = new TreeSet<>();
        removeEverywhere(copy, Set.of("code_block"), "**", removed);
        return Optional.of(new Redacted(copy, removed));
    }

    private static boolean eachObject(JsonNode list) {
        if (!list.isArray()) {
            return false;
        }
        for (JsonNode element : list) {
            if (!element.isObject()) {
                return false;
            }
        }
        return true;
    }

    private static boolean isArrayOfText(JsonNode node) {
        if (!node.isArray()) {
            return false;
        }
        for (JsonNode element : node) {
            if (!element.isTextual()) {
                return false;
            }
        }
        return true;
    }

    /** Removes every field of those names at any depth beneath {@code node}, listing each under {@code prefix}. */
    private static void removeEverywhere(JsonNode node, Set<String> names, String prefix, SortedSet<String> removed) {
        if (node.isObject()) {
            ObjectNode object = (ObjectNode) node;
            for (String name : names) {
                if (object.remove(name) != null) {
                    removed.add(prefix + "." + name);
                }
            }
            for (JsonNode child : object) {
                removeEverywhere(child, names, prefix, removed);
            }
        } else if (node.isArray()) {
            for (JsonNode child : node) {
                removeEverywhere(child, names, prefix, removed);
            }
        }
    }
}
