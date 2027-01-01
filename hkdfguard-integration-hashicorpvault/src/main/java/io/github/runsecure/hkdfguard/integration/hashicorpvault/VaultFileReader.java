package io.github.runsecure.hkdfguard.integration.hashicorpvault;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * Reads the files {@link VaultTlsOptions} names: CA certificates, the client certificate and its key,
 * and key stores. Whoever can change a CA file chooses which server gets every token, so a file should be
 * read only from where nobody but the administrators can write. That check needs Java 25, and this module
 * runs on 21, so it is given here rather than built in: {@code TrustedFile} in hkdfguard-securefile makes
 * it, as key files' readers do.
 * <pre>{@code
 * VaultTlsOptions.builder()
 *         .fileReader((path, maxBytes) -> TrustedFile.readAsync(path, KeyFileTrust.ADMINISTRATORS_ONLY, maxBytes).join())
 * }</pre>
 */
@FunctionalInterface
public interface VaultFileReader {
    /**
     * The whole content of the file at {@code path}, in an array the caller zeroes.
     *
     * @param path     as the options were given it
     * @param maxBytes the longest file to accept
     * @throws IOException the file isn't trusted, is longer than maxBytes, or couldn't be read. An
     *                     unchecked exception refuses it too
     */
    byte[] read(Path path, int maxBytes) throws IOException;

    /**
     * A reader that checks nothing about who can change a file: only for one whose place the deployment
     * already protects some other way, or where hkdfguard-securefile can't be used.
     */
    static VaultFileReader unchecked() {
        return VaultFileReader::readUnchecked;
    }

    private static byte[] readUnchecked(Path path, int maxBytes) throws IOException {
        // One array, sized first, and not a stream: a stream's own buffers can't be zeroed.
        try (var channel = Files.newByteChannel(path)) {
            var size = channel.size();
            if (size > maxBytes)
                throw new IOException("the file is longer than " + maxBytes + " bytes");
            var buffer = ByteBuffer.allocate((int) size);
            while (buffer.hasRemaining() && channel.read(buffer) >= 0) {
                // Until the size asked for has been read, or the file ends early.
            }
            var content = buffer.array();
            if (!buffer.hasRemaining())
                return content;
            var shorter = Arrays.copyOf(content, buffer.position());
            Arrays.fill(content, (byte) 0);
            return shorter;
        }
    }
}
