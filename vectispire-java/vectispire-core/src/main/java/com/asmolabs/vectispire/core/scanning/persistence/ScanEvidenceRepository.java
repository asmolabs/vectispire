package com.asmolabs.vectispire.core.scanning.persistence;

import java.util.Collection;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

/** Each scan's scanner runs, as their executor recorded them (decision 0049). */
public interface ScanEvidenceRepository extends JpaRepository<ScanEvidenceEntity, Long> {

    /** A scan's records without their output, in the order the runs were recorded. */
    @Query("""
            select new com.asmolabs.vectispire.core.scanning.persistence.ScanEvidenceProvenanceRow(
                   e.id, e.tool, e.imageRef, e.imageDigest, e.toolVersion, e.startedAt, e.endedAt, e.exitCode,
                   e.details, e.rawSha256, e.rawBytes, e.rawAbsentReason)
              from ScanEvidenceEntity e
             where e.scanId = :scanId
             order by e.id""")
    List<ScanEvidenceProvenanceRow> provenanceOf(@Param("scanId") long scanId);

    /** A scan's records with their output — the bundle's, a few per scan, each at most 16 MiB compressed. */
    List<ScanEvidenceEntity> findByScanIdOrderByIdAsc(long scanId);

    /**
     * A batch of scans' records, deleted — the purge's, children before the scans (decision 0029). The key
     * cascades as well (V105); deleting here keeps the order the purge states rather than leaving it to the
     * schema. {@code flushAutomatically}: it follows derived deletes in the same transaction.
     */
    @Transactional
    @Modifying(flushAutomatically = true)
    @Query("delete from ScanEvidenceEntity e where e.scanId in :ids")
    void deleteByScanIdIn(@Param("ids") Collection<Long> ids);

    /**
     * The outputs of a batch of scans, dropped by the retention purge; the provenance stays — a few hundred
     * bytes per tool, which is what answers "which version ran that day" long after the payloads are gone. The
     * reason says when, and a row already without its output keeps the reason it had.
     */
    @Transactional
    @Modifying(clearAutomatically = true)
    @Query("""
            update ScanEvidenceEntity e set e.raw = null, e.rawAbsentReason = :reason
             where e.scanId in :ids and e.rawAbsentReason is null""")
    int dropRaw(@Param("ids") Collection<Long> ids, @Param("reason") String reason);
}
