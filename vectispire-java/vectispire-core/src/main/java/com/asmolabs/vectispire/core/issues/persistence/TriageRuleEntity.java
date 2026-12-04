package com.asmolabs.vectispire.core.issues.persistence;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;

/**
 * A standing triage rule (V106, decision 0050): a decision written in advance for the issues a scan or an
 * import has not created yet.
 *
 * <p><b>Never deleted, and its terms never edited.</b> Only the lifecycle columns move — the state, who
 * approved and when, who ended it, when and why. A rule saying something else is another rule: a history
 * entry naming this one has to keep meaning what it said when it was written.
 */
@Entity
@Table(name = "t_triage_rule")
public class TriageRuleEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id", nullable = false)
    private Long id;

    /** {@code TriageRuleState}'s wire name. */
    @Column(name = "state", length = 20, nullable = false)
    private String state;

    @Column(name = "finding_type", length = 50, nullable = false)
    private String findingType;

    /** The scanner's rule id, matched exactly; null when the rule covers every identifier of its type. */
    @Column(name = "identifier", length = 255)
    private String identifier;

    @Column(name = "path_glob", length = 500, nullable = false)
    private String pathGlob;

    /** The tool key of a plugin's or an import's finding; null for every other type. */
    @Column(name = "tool", length = 200)
    private String tool;

    /** Exactly one of this and {@link #projectId} is set (the table's check). */
    @Column(name = "repository_id")
    private Long repositoryId;

    @Column(name = "project_id")
    private Long projectId;

    /** The settling status the rule writes: {@code not_affected} or {@code will_not_fix}. */
    @Column(name = "status", length = 30, nullable = false)
    private String status;

    @Column(name = "justification", length = 64)
    private String justification;

    @Column(name = "comment", nullable = false)
    private String comment;

    /** The rule's review date, which each issue it settles takes as its own. */
    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "proposed_by", length = 255, nullable = false)
    private String proposedBy;

    /**
     * The proposer's account, for the approver's independence (#126) — no key: an account deleted leaves the rule
     * standing as evidence. Null only on an account that was gone before the question was asked.
     */
    @Column(name = "proposed_by_id")
    private Long proposedById;

    @Column(name = "proposed_at", nullable = false)
    private Instant proposedAt;

    /** Who made it active — the proposer, when one person could. Null while it waits, and on a rule refused. */
    @Column(name = "approved_by", length = 255)
    private String approvedBy;

    @Column(name = "approved_at")
    private Instant approvedAt;

    /** Who refused, retired or revoked it; null on a lapse, which nobody decided, and while it stands. */
    @Column(name = "ended_by", length = 255)
    private String endedBy;

    @Column(name = "ended_at")
    private Instant endedAt;

    @Column(name = "ended_reason")
    private String endedReason;

    /** Refuses the second of two gestures on one rule — an approval racing a refusal — rather than letting it win. */
    @Version
    @Column(name = "revision", nullable = false)
    private long revision;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getState() {
        return state;
    }

    public void setState(String state) {
        this.state = state;
    }

    public String getFindingType() {
        return findingType;
    }

    public void setFindingType(String findingType) {
        this.findingType = findingType;
    }

    public String getIdentifier() {
        return identifier;
    }

    public void setIdentifier(String identifier) {
        this.identifier = identifier;
    }

    public String getPathGlob() {
        return pathGlob;
    }

    public void setPathGlob(String pathGlob) {
        this.pathGlob = pathGlob;
    }

    public String getTool() {
        return tool;
    }

    public void setTool(String tool) {
        this.tool = tool;
    }

    public Long getRepositoryId() {
        return repositoryId;
    }

    public void setRepositoryId(Long repositoryId) {
        this.repositoryId = repositoryId;
    }

    public Long getProjectId() {
        return projectId;
    }

    public void setProjectId(Long projectId) {
        this.projectId = projectId;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getJustification() {
        return justification;
    }

    public void setJustification(String justification) {
        this.justification = justification;
    }

    public String getComment() {
        return comment;
    }

    public void setComment(String comment) {
        this.comment = comment;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(Instant expiresAt) {
        this.expiresAt = expiresAt;
    }

    public String getProposedBy() {
        return proposedBy;
    }

    public void setProposedBy(String proposedBy) {
        this.proposedBy = proposedBy;
    }

    /** Not published: the approver's independence reads it; a reader of the rule is shown the proposer's name. */
    @JsonIgnore
    public Long getProposedById() {
        return proposedById;
    }

    public void setProposedById(Long proposedById) {
        this.proposedById = proposedById;
    }

    public Instant getProposedAt() {
        return proposedAt;
    }

    public void setProposedAt(Instant proposedAt) {
        this.proposedAt = proposedAt;
    }

    public String getApprovedBy() {
        return approvedBy;
    }

    public void setApprovedBy(String approvedBy) {
        this.approvedBy = approvedBy;
    }

    public Instant getApprovedAt() {
        return approvedAt;
    }

    public void setApprovedAt(Instant approvedAt) {
        this.approvedAt = approvedAt;
    }

    public String getEndedBy() {
        return endedBy;
    }

    public void setEndedBy(String endedBy) {
        this.endedBy = endedBy;
    }

    public Instant getEndedAt() {
        return endedAt;
    }

    public void setEndedAt(Instant endedAt) {
        this.endedAt = endedAt;
    }

    public String getEndedReason() {
        return endedReason;
    }

    public void setEndedReason(String endedReason) {
        this.endedReason = endedReason;
    }
}
