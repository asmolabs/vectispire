package com.asmolabs.vectispire.core.scanning.persistence;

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
 * One scanner run of one scan, as its executor recorded it (decision 0049, V105).
 *
 * <p><b>Exactly one of {@code raw} and {@code rawAbsentReason} is set</b>, and the retention purge selects the
 * rows still holding their output by the reason being null ({@code ScanRepository.findPayloadBearing}) — asking
 * whether a {@code longblob} is null reads it back on MySQL, as V98 measured for the SBOM.
 *
 * <p>Mapped with an explicit binary type, never {@code @Lob}, which PostgreSQL would store as an {@code oid} a
 * deleted row leaves behind — see {@code ChecklistTemplateVersionEntity}. The provenance route reads the rows
 * without it ({@link ScanEvidenceRepository#provenanceOf}).
 */
@Entity
@Table(name = "t_scan_evidence")
public class ScanEvidenceEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id", nullable = false)
    private Long id;

    @Column(name = "scan_id", nullable = false)
    private Long scanId;

    @Column(name = "tool", length = 32, nullable = false)
    private String tool;

    @Column(name = "image_ref", length = 512, nullable = false)
    private String imageRef;

    @Column(name = "image_digest", length = 128)
    private String imageDigest;

    @Column(name = "tool_version", length = 128)
    private String toolVersion;

    @Column(name = "started_at", nullable = false)
    private Instant startedAt;

    @Column(name = "ended_at", nullable = false)
    private Instant endedAt;

    @Column(name = "exit_code")
    private Integer exitCode;

    @JdbcTypeCode(SqlTypes.LONGVARCHAR)
    @Column(name = "details")
    private String details;

    @JdbcTypeCode(SqlTypes.LONGVARBINARY)
    @Column(name = "raw")
    private byte[] raw;

    @Column(name = "raw_sha256", length = 64)
    private String rawSha256;

    @Column(name = "raw_bytes")
    private Long rawBytes;

    @Column(name = "raw_absent_reason", length = 512)
    private String rawAbsentReason;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public Long getScanId() {
        return scanId;
    }

    public void setScanId(Long scanId) {
        this.scanId = scanId;
    }

    public String getTool() {
        return tool;
    }

    public void setTool(String tool) {
        this.tool = tool;
    }

    public String getImageRef() {
        return imageRef;
    }

    public void setImageRef(String imageRef) {
        this.imageRef = imageRef;
    }

    public String getImageDigest() {
        return imageDigest;
    }

    public void setImageDigest(String imageDigest) {
        this.imageDigest = imageDigest;
    }

    public String getToolVersion() {
        return toolVersion;
    }

    public void setToolVersion(String toolVersion) {
        this.toolVersion = toolVersion;
    }

    public Instant getStartedAt() {
        return startedAt;
    }

    public void setStartedAt(Instant startedAt) {
        this.startedAt = startedAt;
    }

    public Instant getEndedAt() {
        return endedAt;
    }

    public void setEndedAt(Instant endedAt) {
        this.endedAt = endedAt;
    }

    public Integer getExitCode() {
        return exitCode;
    }

    public void setExitCode(Integer exitCode) {
        this.exitCode = exitCode;
    }

    public String getDetails() {
        return details;
    }

    public void setDetails(String details) {
        this.details = details;
    }

    public byte[] getRaw() {
        return raw;
    }

    public void setRaw(byte[] raw) {
        this.raw = raw;
    }

    public String getRawSha256() {
        return rawSha256;
    }

    public void setRawSha256(String rawSha256) {
        this.rawSha256 = rawSha256;
    }

    public Long getRawBytes() {
        return rawBytes;
    }

    public void setRawBytes(Long rawBytes) {
        this.rawBytes = rawBytes;
    }

    public String getRawAbsentReason() {
        return rawAbsentReason;
    }

    public void setRawAbsentReason(String rawAbsentReason) {
        this.rawAbsentReason = rawAbsentReason;
    }
}
