package com.asmolabs.vectispire.common.scanning;

import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;

/**
 * The scanners whose runs a scan keeps evidence of (decision 0049 §1), and how each one's output is kept.
 *
 * <p><b>Found by the run's label, not by its image.</b> Every scanner labels its runs with the tool's name
 * first ({@code "grype (SBOM analysis)"}), and the label is the scanner's own constant; an image can be
 * overridden to anything, two tools to the same mirror path included, and the evidence would then name the
 * wrong tool. {@code EvidenceRecorderTest} holds every scanner's label to this table.
 *
 * <p>The plugins, the signature check and the matcher's database download run through the same executor and
 * carry no such label, so they leave no record: the decision covers the five built-in scanners.
 */
public enum EvidenceTool {

    /** Its output is the scan's SBOM, kept on the scan already (decision 0016) and never stored twice. */
    SYFT("syft", "syft.json", false),
    GRYPE("grype", "grype.json", true),
    /** Kept redacted, by an allowlist, before anything leaves the executor — see {@link EvidenceRedaction}. */
    GITLEAKS("gitleaks", "gitleaks.redacted.json", true),
    /** Kept with its source text removed — see {@link EvidenceRedaction}. */
    SEMGREP("semgrep", "semgrep.json", true),
    CHECKOV("checkov", "checkov.json", true);

    private final String wireName;
    private final String fileName;
    private final boolean keepsRaw;

    EvidenceTool(String wireName, String fileName, boolean keepsRaw) {
        this.wireName = wireName;
        this.fileName = fileName;
        this.keepsRaw = keepsRaw;
    }

    public String wireName() {
        return wireName;
    }

    /** The file its output is under in an evidence bundle's {@code raw/} directory. */
    public String fileName() {
        return fileName;
    }

    /** Whether its output is kept with its record — every tool's but the cataloguer's, which is the SBOM. */
    public boolean keepsRaw() {
        return keepsRaw;
    }

    /**
     * The tool a wire name names, or empty — a newer executor naming a tool this control plane does not know
     * is not read as one it does.
     */
    public static Optional<EvidenceTool> of(String wireName) {
        return Arrays.stream(values()).filter(tool -> tool.wireName.equals(wireName)).findFirst();
    }

    /** The tool a run's label names by its first word, or empty for a run that is no scanner's. */
    public static Optional<EvidenceTool> ofLabel(String label) {
        if (label == null) {
            return Optional.empty();
        }
        String first = label.strip().split("\\s+", 2)[0].toLowerCase(Locale.ROOT);
        return of(first);
    }
}
