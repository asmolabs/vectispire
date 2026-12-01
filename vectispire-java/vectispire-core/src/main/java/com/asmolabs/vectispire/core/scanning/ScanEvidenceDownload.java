package com.asmolabs.vectispire.core.scanning;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * A scan's evidence bundle, written and ready to be sent: a zip in a temporary file of its own, read once and
 * deleted when the reading is closed.
 *
 * <p><b>A file rather than bytes in memory</b>: the outputs it carries are bounded at 16 MiB compressed each, and
 * may run to hundreds of megabytes once decompressed into the zip, which a request should not hold in the heap.
 *
 * @param sha256 the SHA-256 of {@code evidence.json}, the signed manifest — what the audit entry names
 */
public record ScanEvidenceDownload(String fileName, String sha256, long size, Path file) {

    /** The zip's bytes, once; the file is deleted when the stream is closed, read to the end or not. */
    public InputStream open() throws IOException {
        return new FilterInputStream(Files.newInputStream(file)) {
            @Override
            public void close() throws IOException {
                try {
                    super.close();
                } finally {
                    Files.deleteIfExists(file);
                }
            }
        };
    }
}
