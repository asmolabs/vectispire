package com.asmolabs.vectispire.core.scanning.persistence;

import java.time.Instant;

/**
 * A scanner run's record without its output, as {@link ScanEvidenceRepository#provenanceOf} selects it — what the
 * provenance route and the bundle's manifest read, without the megabytes the purge exists to drop. Top-level, not
 * nested: Hibernate cannot resolve a nested type from the dotted name of a JPQL {@code new}.
 */
public record ScanEvidenceProvenanceRow(
        Long id,
        String tool,
        String imageRef,
        String imageDigest,
        String toolVersion,
        Instant startedAt,
        Instant endedAt,
        Integer exitCode,
        String details,
        String rawSha256,
        Long rawBytes,
        String rawAbsentReason) {}
