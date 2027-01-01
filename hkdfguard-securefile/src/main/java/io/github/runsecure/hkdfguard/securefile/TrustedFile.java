package io.github.runsecure.hkdfguard.securefile;

import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.diagnostics.LogText;
import io.github.runsecure.hkdfguard.platform.unix.UnixFileStatus;
import io.github.runsecure.hkdfguard.platform.unix.UnixFiles;
import io.github.runsecure.hkdfguard.platform.windows.WindowsAccessRules;
import io.github.runsecure.hkdfguard.platform.windows.WindowsSecurity;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;
import java.util.function.UnaryOperator;

/**
 * Reads a file only after its location passes the platform's checks (WindowsKeyFileChecks,
 * UnixKeyFileChecks) - symbolic-link, ownership and permission checks - and with no rules about its
 * contents: for
 * secret files, certificates and anything else that must come from where only the operating
 * system's administrators and {@link KeyFileTrust} principals could have put it. What the contents
 * must look like is the caller's to check.
 * <p>
 * The caller says how large the file may be. At most one byte past that is read, whatever the file
 * reports as its length, so a wrong path (a log, a device) can't make it read without end; the
 * buffer is allocated at that size up front, so keep it close to the largest file expected.
 * <p>
 * A trusted file is expected to be small and on a local drive, so it is read on the calling thread,
 * and the future returned is already complete. Windows, x86-64 and arm64 Linux, and Apple silicon
 * Macs are supported;
 * the application grants this module native access. Never used for a key file, which only the
 * native library reads (hkdfguard-dotnet docs/specs/native-integration-v1.md D13).
 */
public final class TrustedFile {
    // The longest array the JVM reliably allocates (the JDK's own SOFT_MAX_ARRAY_LENGTH); the read
    // buffer is one byte longer than the limit.
    static final int MAX_ARRAY_LENGTH = Integer.MAX_VALUE - 8;

    private TrustedFile() {
    }

    /**
     * Reads the file at {@code path}, refusing it unless only the operating system's administrators
     * and {@code trust} could have written or replaced it, or if it is longer than {@code maxBytes}.
     * For contents that are not themselves secret - a value encrypted elsewhere, a public
     * certificate; use the overload that takes a parser for anything that is.
     *
     * @param path     the file's path, absolute or relative to the working directory
     * @param trust    who besides administrators is trusted; {@link KeyFileTrust#ADMINISTRATORS_ONLY} for no one
     * @param maxBytes the longest file accepted
     * @return completes with the file's contents, which may be empty; fails with a
     *         {@link java.nio.file.NoSuchFileException} (the file, or a folder in its path, doesn't
     *         exist), a {@link java.nio.file.AccessDeniedException} (this account may not read it,
     *         or its location isn't trusted), a {@link FileTooLargeException} (it is longer than
     *         maxBytes), another {@link IOException} (it can't be read, or on Windows another process
     *         has it open for writing), an {@link IllegalArgumentException} ({@code trust} names a
     *         principal that can't be trusted), or an {@link UnsupportedOperationException} (not
     *         Windows, Linux or an Apple silicon Mac)
     * @throws NullPointerException     path or trust is null
     * @throws IllegalArgumentException path is empty, or maxBytes isn't positive or is too large
     *                                  for one array
     */
    public static CompletableFuture<byte[]> readAsync(Path path, KeyFileTrust trust, int maxBytes) {
        validateArguments(path, trust, maxBytes);

        try (var file = openTrusted(path, trust)) {
            return CompletableFuture.completedFuture(readContents(file, file.path(), maxBytes));
        } catch (IOException | RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    /**
     * Reads the file at {@code path} as {@link #readAsync(Path, KeyFileTrust, int)} does and hands
     * the contents to {@code parse} - for contents that are themselves secret, such as a PKCS#12
     * store or a PEM private key. The buffer behind the read-only view parse is given is zeroed once
     * parse returns or throws, so parse must not keep the view, and should zero any copy it makes.
     *
     * @param path     the file's path, absolute or relative to the working directory
     * @param trust    who besides administrators is trusted; {@link KeyFileTrust#ADMINISTRATORS_ONLY} for no one
     * @param maxBytes the longest file accepted
     * @param parse    turns the contents, which may be empty, into the result
     * @return completes with what parse returned; fails as the other overload's does, or with what
     *         parse threw
     * @throws NullPointerException     path, trust or parse is null
     * @throws IllegalArgumentException path is empty, or maxBytes isn't positive or is too large
     *                                  for one array
     */
    public static <T> CompletableFuture<T> readAsync(Path path, KeyFileTrust trust, int maxBytes, Function<ByteBuffer, ? extends T> parse) {
        validateArguments(path, trust, maxBytes);
        Objects.requireNonNull(parse, "parse");

        try (var file = openTrusted(path, trust)) {
            return CompletableFuture.completedFuture(readContents(file, file.path(), maxBytes, parse));
        } catch (IOException | RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    /**
     * Checks the file at {@code path} as {@link #readAsync(Path, KeyFileTrust, int)} would before
     * reading it, without reading it - for a file something else must open by its path, such as
     * one handed to another program. The file is opened for the check and closed again, so what
     * holds between this call and the later open is the checks' own guarantee: no one but the
     * operating system's administrators and {@code trust} can write the file or any folder above
     * it, so no one else can put another file there in between.
     *
     * @param path  the file's path, absolute or relative to the working directory
     * @param trust who besides administrators is trusted; {@link KeyFileTrust#ADMINISTRATORS_ONLY} for no one
     * @return the path to open: on Linux and macOS the file's own path, with every symbolic link
     *         followed; on Windows its full path
     * @throws java.nio.file.NoSuchFileException   the file, or a folder in its path, doesn't exist
     * @throws java.nio.file.AccessDeniedException this account may not read it, or its location isn't trusted
     * @throws IOException                         on Windows another process has it open for writing, or it can't be opened
     * @throws NullPointerException                path or trust is null
     * @throws IllegalArgumentException            path is empty, or trust names a principal that can't be trusted
     * @throws UnsupportedOperationException       not Windows, Linux or an Apple silicon Mac
     */
    public static Path requireTrustedLocation(Path path, KeyFileTrust trust) throws IOException {
        validateArguments(path, trust, 1);

        try (var file = openTrusted(path, trust)) {
            var location = file.location();
            // On Linux and macOS the checks name each file by its UTF-8 bytes; a Path is opened by
            // the bytes sun.jnu.encoding gives its name. Where those differ, a name that isn't ASCII
            // would be opened as other bytes - another file, or none - than the one checked.
            if (!isWindows() && !location.chars().allMatch(c -> c < 0x80) && !jnuEncodingIsUtf8())
                throw new IOException("'" + quoted(path.toString()) + "' has a name that isn't ASCII, and file names here are encoded as "
                        + quoted(System.getProperty("sun.jnu.encoding")) + ", not UTF-8, so the file checked can't be named for another open."
                        + " Run with a UTF-8 locale.");
            return Path.of(location);
        }
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
    }

    private static boolean jnuEncodingIsUtf8() {
        var encoding = System.getProperty("sun.jnu.encoding");
        try {
            return encoding != null && java.nio.charset.Charset.forName(encoding).equals(StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Opens {@code path} for reading once the platform's checks have passed. On Windows it is refused
     * if another process has it open for writing, and while it's open no one can open it for writing.
     * Linux and macOS have no such exclusion: there the checks establish that only administrators and
     * {@code trust} can write the file or any folder above it, and the file is opened once, never
     * through a symbolic link, and refused unless its descriptor names the very file - device, inode,
     * owner, group, permissions - the checks approved. A file put there between the checks and the
     * open - a trusted deployer renaming a new file into place - is checked and opened again, up to
     * {@link #UNIX_OPEN_ATTEMPTS} times in all. A trusted writer rewriting it in place can still be
     * read mid-write. Dispatches to one platform's wiring; each is exercised by the
     * real-file tests on its own platform.
     *
     * @throws java.nio.file.NoSuchFileException   the file, or a folder in its path, doesn't exist
     * @throws java.nio.file.AccessDeniedException this account may not read it, or its location isn't trusted
     * @throws IOException                         on Windows another process has it open for writing, or it can't be opened
     * @throws IllegalArgumentException            trust names a principal that can't be trusted
     * @throws UnsupportedOperationException       not Windows, Linux or an Apple silicon Mac
     */
    static OpenedFile openTrusted(Path path, KeyFileTrust trust) throws IOException {
        var os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.startsWith("windows"))
            return openWindows(path, trust);
        if (os.startsWith("linux") || os.startsWith("mac os x") || os.startsWith("macos") || os.startsWith("darwin"))
            return openUnix(path, trust);

        throw new UnsupportedOperationException("Trusted files are read on Windows, Linux and macOS only.");
    }

    /**
     * Reads at most one byte past {@code maxBytes} from {@code stream}, refusing a longer file, and
     * returns what was read. The read buffer is zeroed.
     *
     * @throws FileTooLargeException the contents are longer than maxBytes
     * @throws IOException           the stream could not be read
     */
    static byte[] readContents(InputStream stream, String path, int maxBytes) throws IOException {
        var buffer = new byte[maxBytes + 1];
        try {
            return Arrays.copyOf(buffer, readBounded(stream, buffer, path));
        } finally {
            ArrayUtility.zeroMemory(buffer);
        }
    }

    /**
     * Reads as {@link #readContents(InputStream, String, int)} does and returns what {@code parse}
     * makes of a read-only view of the contents; the buffer is zeroed whether parse returns or
     * throws, and parse isn't called for a file that is too long.
     *
     * @throws FileTooLargeException the contents are longer than maxBytes
     * @throws IOException           the stream could not be read
     */
    static <T> T readContents(InputStream stream, String path, int maxBytes, Function<ByteBuffer, ? extends T> parse) throws IOException {
        var buffer = new byte[maxBytes + 1];
        try {
            var total = readBounded(stream, buffer, path);
            return parse.apply(ByteBuffer.wrap(buffer, 0, total).slice().asReadOnlyBuffer());
        } finally {
            ArrayUtility.zeroMemory(buffer);
        }
    }

    private static void validateArguments(Path path, KeyFileTrust trust, int maxBytes) {
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(trust, "trust");
        if (path.toString().isEmpty())
            throw new IllegalArgumentException("path must not be empty.");
        if (maxBytes <= 0 || maxBytes >= MAX_ARRAY_LENGTH)
            throw new IllegalArgumentException("maxBytes must be from 1 to " + (MAX_ARRAY_LENGTH - 1) + "; it is " + maxBytes + ".");
    }

    // Fills buffer as far as the stream goes; buffer is one byte longer than the longest file
    // accepted, so filling it means the file is too long.
    private static int readBounded(InputStream stream, byte[] buffer, String path) throws IOException {
        Objects.requireNonNull(buffer, "buffer");
        var total = 0;
        int read;
        while (total < buffer.length && (read = stream.read(buffer, total, buffer.length - total)) > 0)
            total += read;

        if (total == buffer.length)
            throw new FileTooLargeException("'" + LogText.quote(path, LogText.MAX_QUOTED_PATH_LENGTH) + "' is larger than " + (buffer.length - 1) + " bytes, the most it may be.");
        return total;
    }

    // Wires the WindowsKeyFileChecks policy to real files; exercised by the Windows-only real-file tests.
    private static OpenedFile openWindows(Path path, KeyFileTrust trust) throws IOException {
        var trusted = WindowsKeyFileChecks.trustedPrincipals(trust, WindowsSecurity::canonicalSid);
        // A relative path is resolved against the working directory (user.dir), as every Java file
        // API resolves one, and then put in the form .NET's Path.GetFullPath gives it.
        var fullPath = WindowsNative.fullPath(path.toAbsolutePath().toString());
        WindowsKeyFileChecks.verifyPathForm(fullPath,
                fullPath.startsWith("\\\\") ? DriveType.NETWORK : WindowsNative.driveType(Path.of(fullPath).getRoot().toString()));

        // Read sharing only: refused if another process has it open for writing, and no one can
        // open it for writing while it's read.
        var file = WindowsNative.open(fullPath);
        try {
            WindowsKeyFileChecks.verifyFinalPath(fullPath, file.finalPath());

            // The file through its own handle; the folders by path, which the final-path check ties
            // to the folders it was opened through, and which no untrusted principal can then change.
            WindowsKeyFileChecks.verifyTrustedOnly(file.securityDescriptor(), fullPath, fullPath, WindowsAccessRules.GUARDED_RIGHTS, trusted,
                    WindowsSecurity::accountName);
            for (var folder = Path.of(fullPath).getParent(); folder != null; folder = folder.getParent()) {
                var name = folder.toString();
                var security = WindowsSecurity.securityDescriptorOf(name);
                if (folder.getParent() == null) {
                    WindowsKeyFileChecks.verifyTrustedOnly(security, fullPath, name, WindowsAccessRules.GUARDED_ROOT_RIGHTS, trusted,
                            WindowsSecurity::accountName);
                    break;
                }

                WindowsKeyFileChecks.verifyNotReparsePoint(WindowsSecurity.fileAttributes(name), fullPath, name);
                WindowsKeyFileChecks.verifyTrustedOnly(security, fullPath, name, WindowsAccessRules.GUARDED_RIGHTS, trusted, WindowsSecurity::accountName);
            }

            return new OpenedFile(fullPath, fullPath, file, new InputStream() {
                @Override
                public int read() throws IOException {
                    var one = new byte[1];
                    return read(one, 0, 1) <= 0 ? -1 : one[0] & 0xFF;
                }

                @Override
                public int read(byte[] buffer, int offset, int length) throws IOException {
                    var count = file.read(buffer, offset, length);
                    return count == 0 && length > 0 ? -1 : count;
                }
            });
        } catch (IOException | RuntimeException e) {
            file.close();
            throw e;
        }
    }

    // How many times the walk and open are made before a file that keeps changing in between is
    // refused: a trusted deployer renaming a new file over the old one, as the README recommends,
    // can land once between them; a file replaced on every attempt is refused.
    static final int UNIX_OPEN_ATTEMPTS = 3;

    // For tests only: run between each walk and its open, given the path the walk resolved, to
    // put another file there as a deployer's rename might. Null otherwise.
    static volatile java.util.function.Consumer<String> beforeUnixOpenForTesting;

    // Wires the UnixKeyFileChecks policy to real files; exercised by the Unix-only real-file tests.
    private static OpenedFile openUnix(Path path, KeyFileTrust trust) throws IOException {
        for (var attempt = 1; ; attempt++) {
            var opened = openUnixOnce(path, trust, attempt == UNIX_OPEN_ATTEMPTS);
            if (opened != null)
                return opened;
        }
    }

    // One walk and open; null, the file closed, if the file opened isn't the one the walk approved
    // and this isn't the last attempt.
    private static OpenedFile openUnixOnce(Path path, KeyFileTrust trust, boolean last) throws IOException {
        // The working directory is already a resolved path; resolveTrusted handles ".." itself.
        var text = path.toString();
        String absolute;
        if (text.startsWith("/")) {
            absolute = text;
        } else {
            var workingDirectory = System.getProperty("user.dir");
            absolute = workingDirectory.endsWith("/") ? workingDirectory + text : workingDirectory + "/" + text;
        }
        // What the walk saw at each path, so the file opened can be matched to the one it approved.
        var seen = new HashMap<String, UnixFileStatus>();
        // The platform layer can't quote (LogText): what it throws naming a path is quoted here.
        var resolved = UnixKeyFileChecks.resolveTrusted(absolute, trust, component -> {
            UnixFileStatus status;
            try {
                status = UnixFiles.statusOrNull(component);
            } catch (IOException e) {
                throw quotingPath(e, component);
            }
            if (status != null)
                seen.put(component, status);
            return status;
        }, link -> {
            try {
                return UnixFiles.readLink(link);
            } catch (IOException e) {
                throw quotingPath(e, link);
            }
        });
        var approved = seen.get(resolved);
        if (approved == null)
            throw new IOException("'" + quoted(text) + "' resolved to '" + quoted(resolved) + "', which the checks did not examine.");

        // Opened once, by the path the walk resolved - never through a link, encoded as the walk
        // encoded it - and then shown, by its descriptor, to be the very file the walk approved.
        var beforeOpen = beforeUnixOpenForTesting;
        if (beforeOpen != null)
            beforeOpen.accept(resolved);
        UnixFiles.OpenFile file;
        try {
            file = UnixFiles.open(resolved);
        } catch (IOException e) {
            throw quotingPath(e, resolved);
        }
        try {
            if (!file.status().isSameFileAs(approved)) {
                if (!last) {
                    file.close();
                    return null;
                }
                throw new AccessDeniedException(quoted(text), null, "'" + quoted(text) + "' changed between its checks and its opening, "
                        + UNIX_OPEN_ATTEMPTS + " times: the file opened at '" + quoted(resolved) + "' is not the one that was checked.");
            }
            return new OpenedFile(text, resolved, file, new InputStream() {
                @Override
                public int read() throws IOException {
                    var one = new byte[1];
                    return read(one, 0, 1) <= 0 ? -1 : one[0] & 0xFF;
                }

                @Override
                public int read(byte[] buffer, int offset, int length) throws IOException {
                    try {
                        return file.read(buffer, offset, length);
                    } catch (IOException e) {
                        throw quotingPath(e, resolved);
                    }
                }
            });
        } catch (Throwable e) {
            // An Error too: the descriptor is never left open.
            try {
                file.close();
            } catch (IOException | RuntimeException closing) {
                e.addSuppressed(closing);
            }
            throw e;
        }
    }

    private static String quoted(String path) {
        return LogText.quote(path, LogText.MAX_QUOTED_PATH_LENGTH);
    }

    /**
     * e, with path quoted (LogText.quote) wherever it names it: a copy of the same type, without
     * e as its cause, whose message would repeat the path as it is. e itself when quoting changes
     * nothing, or when it is of a type not copied.
     */
    static IOException quotingPath(IOException e, String path) {
        var quotedPath = quoted(path);
        if (quotedPath.equals(path))
            return e;
        UnaryOperator<String> quote = text -> text == null ? null : text.replace(path, quotedPath);
        IOException copy;
        if (e.getClass() == NoSuchFileException.class) {
            var f = (NoSuchFileException) e;
            copy = new NoSuchFileException(quote.apply(f.getFile()), quote.apply(f.getOtherFile()), quote.apply(f.getReason()));
        } else if (e.getClass() == AccessDeniedException.class) {
            var f = (AccessDeniedException) e;
            copy = new AccessDeniedException(quote.apply(f.getFile()), quote.apply(f.getOtherFile()), quote.apply(f.getReason()));
        } else if (e.getClass() == FileSystemException.class) {
            var f = (FileSystemException) e;
            copy = new FileSystemException(quote.apply(f.getFile()), quote.apply(f.getOtherFile()), quote.apply(f.getReason()));
        } else if (e.getClass() == IOException.class) {
            copy = new IOException(quote.apply(e.getMessage()));
        } else {
            return e;
        }
        copy.setStackTrace(e.getStackTrace());
        for (var suppressed : e.getSuppressed())
            copy.addSuppressed(suppressed);
        return copy;
    }

    /**
     * A file {@link #openTrusted} opened and checked: its contents, and the path to name it by in a
     * message (the full path on Windows, the path as given on Linux and macOS). Closing it closes
     * the file.
     */
    static final class OpenedFile extends InputStream {
        private final String path;
        private final String location;
        private final Closeable file;
        private final InputStream contents;

        private OpenedFile(String path, String location, Closeable file, InputStream contents) {
            this.path = path;
            this.location = location;
            this.file = file;
            this.contents = contents;
        }

        String path() {
            return path;
        }

        /** Where the file that was checked is: symbolic links followed on Linux and macOS, the full path on Windows. */
        String location() {
            return location;
        }

        @Override
        public int read() throws IOException {
            return contents.read();
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            return contents.read(buffer, offset, length);
        }

        @Override
        public void close() throws IOException {
            file.close();
        }
    }
}
