package com.asmolabs.vectispire.core.scanning.persistence;

import com.asmolabs.vectispire.common.domain.targets.ScanTarget;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * One run of the scanners against one target.
 *
 * <p><b>{@code sbom} and {@code cves} are the raw payloads, and the only purgeable columns.</b>
 * Everything else — the summary, the counts, the findings, the issues — is the durable record,
 * which is why retention drops the blobs and keeps the rest.
 *
 * <p>{@code claimedBy}, {@code claimedAt} and {@code leaseExpiresAt} are the queue: the row is
 * the lock, so a worker that dies releases it by not renewing rather than by holding a lock in
 * a process that no longer exists. {@code notBefore} is the queue too: the wait a failed attempt
 * earns before the next claim.
 */
@Entity
@Table(name = "t_scan")
public class ScanEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id", nullable = false)
    private Long id;

    @Column(name = "branch", length = 255, nullable = false)
    private String branch;

    @Column(name = "sub_path", length = 255)
    private String subPath;

    @Column(name = "status", length = 255, nullable = false)
    private String status;

    @JdbcTypeCode(SqlTypes.LONGVARCHAR)
    @Column(name = "sbom")
    private String sbom;

    /**
     * Whether {@link #sbom} is set, computed by the database at each write of it (V98) — what a query
     * asks instead of {@code sbom is null}, which on MySQL reads the document back to answer.
     *
     * <p>Read-only here and read by queries alone: the engine writes it, and an entity's copy is not
     * refreshed when {@code sbom} changes in memory, so no getter offers a value that may be stale.
     */
    @Column(name = "has_sbom", insertable = false, updatable = false)
    private boolean hasSbom;

    @JdbcTypeCode(SqlTypes.LONGVARCHAR)
    @Column(name = "cves")
    private String cves;

    @JdbcTypeCode(SqlTypes.LONGVARCHAR)
    @Column(name = "summary")
    private String summary;

    /** Each plugin's outcome in this scan, as JSON — see {@code PluginOutcome}. Null when none ran. */
    @JdbcTypeCode(SqlTypes.LONGVARCHAR)
    @Column(name = "plugin_steps")
    private String pluginSteps;

    /**
     * The built-in types this scan examined, as wire names — see {@code ExaminedTypes}. Null for a scan
     * whose examination was never recorded (every scan from before V49, and one that never ran), which
     * is not "examined nothing": that is the empty string.
     */
    @Column(name = "examined_types", length = 255)
    private String examinedTypes;

    /**
     * The languages the scan's census found, as wire names — see {@code DetectedLanguages}. Null when
     * no whole census was recorded (every scan from before V57, an image, a walk that stopped short),
     * which is not "no language": that is the empty string.
     */
    @Column(name = "detected_languages", length = 512)
    private String detectedLanguages;

    /**
     * The languages the Semgrep rules of its task read, as wire names — see {@code DetectedLanguages}.
     * Written when the task is built; null when it was not (every scan from before V58, an image, a
     * task without the SAST step), which is not "reads nothing".
     */
    @Column(name = "sast_languages", length = 512)
    private String sastLanguages;

    @Column(name = "duration_ms")
    private Long durationMs;

    @Column(name = "findings_count", nullable = false)
    private int findingsCount;

    @Column(name = "new_issues_count", nullable = false)
    private int newIssuesCount;

    @Column(name = "resolved_issues_count", nullable = false)
    private int resolvedIssuesCount;

    @JdbcTypeCode(SqlTypes.LONGVARCHAR)
    @Column(name = "error")
    private String error;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "version", length = 255)
    private String version;

    @Column(name = "project_type", length = 255)
    private String projectType;

    @Column(name = "repo_id")
    private Long repoId;

    @Column(name = "container_id")
    private Long containerId;

    @Column(name = "required_agent_label", length = 255)
    private String requiredAgentLabel;

    @Column(name = "claimed_by", length = 64)
    private String claimedBy;

    @Column(name = "claimed_at")
    private Instant claimedAt;

    @Column(name = "lease_expires_at")
    private Instant leaseExpiresAt;

    @Column(name = "attempts", nullable = false)
    private int attempts;

    /**
     * When a waiting scan becomes claimable again after an attempt that could not run; null for one
     * claimable now. Set by a failure report, the built-in worker's failure and a lapsed lease alike,
     * cleared by the claim.
     */
    @Column(name = "not_before")
    private Instant notBefore;

    /** The commit the clone checked out, as the executor reported it (decision 0049); null when it did not. */
    @Column(name = "scanned_commit", length = 64)
    private String scannedCommit;

    /** The registry digest the pull resolved an image target to, as the executor reported it; null when it did not. */
    @Column(name = "scanned_image_digest", length = 128)
    private String scannedImageDigest;

    /**
     * Whether the executor reported evidence of the scan at all — false for an agent older than decision 0049, and
     * for every scan from before it: "not reported", which is not a scan whose scanners all ran unrecorded.
     */
    @Column(name = "evidence_reported", nullable = false)
    private boolean evidenceReported;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getBranch() {
        return branch;
    }

    public void setBranch(String branch) {
        this.branch = branch;
    }

    public String getSubPath() {
        return subPath;
    }

    public void setSubPath(String subPath) {
        this.subPath = subPath;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getSbom() {
        return sbom;
    }

    public void setSbom(String sbom) {
        this.sbom = sbom;
    }

    public String getCves() {
        return cves;
    }

    public void setCves(String cves) {
        this.cves = cves;
    }

    public String getSummary() {
        return summary;
    }

    public void setSummary(String summary) {
        this.summary = summary;
    }

    public String getPluginSteps() {
        return pluginSteps;
    }

    public void setPluginSteps(String pluginSteps) {
        this.pluginSteps = pluginSteps;
    }

    public String getExaminedTypes() {
        return examinedTypes;
    }

    public void setExaminedTypes(String examinedTypes) {
        this.examinedTypes = examinedTypes;
    }

    public String getDetectedLanguages() {
        return detectedLanguages;
    }

    public void setDetectedLanguages(String detectedLanguages) {
        this.detectedLanguages = detectedLanguages;
    }

    public String getSastLanguages() {
        return sastLanguages;
    }

    public void setSastLanguages(String sastLanguages) {
        this.sastLanguages = sastLanguages;
    }

    public Long getDurationMs() {
        return durationMs;
    }

    public void setDurationMs(Long durationMs) {
        this.durationMs = durationMs;
    }

    public int getFindingsCount() {
        return findingsCount;
    }

    public void setFindingsCount(int findingsCount) {
        this.findingsCount = findingsCount;
    }

    public int getNewIssuesCount() {
        return newIssuesCount;
    }

    public void setNewIssuesCount(int newIssuesCount) {
        this.newIssuesCount = newIssuesCount;
    }

    public int getResolvedIssuesCount() {
        return resolvedIssuesCount;
    }

    public void setResolvedIssuesCount(int resolvedIssuesCount) {
        this.resolvedIssuesCount = resolvedIssuesCount;
    }

    public String getError() {
        return error;
    }

    public void setError(String error) {
        this.error = error;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public String getVersion() {
        return version;
    }

    public void setVersion(String version) {
        this.version = version;
    }

    public String getProjectType() {
        return projectType;
    }

    public void setProjectType(String projectType) {
        this.projectType = projectType;
    }

    /**
     * The target this row belongs to, or {@code null} when it names neither — left so for {@code
     * Visibility.permits}, which shows an unclassifiable row to an unrestricted caller and hides it
     * from a restricted one.
     *
     * <p>Not a getter on purpose: it is no column, and {@code EntityViewsTest} reads the getters as
     * what a view must carry. It was {@code RowVisibility.targetOf}, in {@code access}, which could
     * not name this entity once the table had a module of its own (decision 0029).
     */
    public ScanTarget target() {
        if (repoId != null) {
            return new ScanTarget.Repository(repoId);
        }
        return containerId == null ? null : new ScanTarget.Container(containerId);
    }

    public Long getRepoId() {
        return repoId;
    }

    public void setRepoId(Long repoId) {
        this.repoId = repoId;
    }

    public Long getContainerId() {
        return containerId;
    }

    public void setContainerId(Long containerId) {
        this.containerId = containerId;
    }

    public String getRequiredAgentLabel() {
        return requiredAgentLabel;
    }

    public void setRequiredAgentLabel(String requiredAgentLabel) {
        this.requiredAgentLabel = requiredAgentLabel;
    }

    public String getClaimedBy() {
        return claimedBy;
    }

    public void setClaimedBy(String claimedBy) {
        this.claimedBy = claimedBy;
    }

    public Instant getClaimedAt() {
        return claimedAt;
    }

    public void setClaimedAt(Instant claimedAt) {
        this.claimedAt = claimedAt;
    }

    public Instant getLeaseExpiresAt() {
        return leaseExpiresAt;
    }

    public void setLeaseExpiresAt(Instant leaseExpiresAt) {
        this.leaseExpiresAt = leaseExpiresAt;
    }

    public int getAttempts() {
        return attempts;
    }

    public void setAttempts(int attempts) {
        this.attempts = attempts;
    }

    public String getScannedCommit() {
        return scannedCommit;
    }

    public void setScannedCommit(String scannedCommit) {
        this.scannedCommit = scannedCommit;
    }

    public String getScannedImageDigest() {
        return scannedImageDigest;
    }

    public void setScannedImageDigest(String scannedImageDigest) {
        this.scannedImageDigest = scannedImageDigest;
    }

    public boolean isEvidenceReported() {
        return evidenceReported;
    }

    public void setEvidenceReported(boolean evidenceReported) {
        this.evidenceReported = evidenceReported;
    }

    public Instant getNotBefore() {
        return notBefore;
    }

    public void setNotBefore(Instant notBefore) {
        this.notBefore = notBefore;
    }
}
