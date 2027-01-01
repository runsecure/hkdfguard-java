package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The version the native library states in its own note, against synthetic ELF images. */
class ElfVersionNoteTest {
    // One note, its name and contents padded to alignment.
    private static byte[] note(String name, int type, byte[] contents, int alignment) {
        var contentsAt = padded(12 + name.length(), alignment);
        return ByteBuffer.allocate(contentsAt + padded(contents.length, alignment)).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(name.length()).putInt(contents.length).putInt(type)
                .put(name.getBytes(StandardCharsets.US_ASCII))
                .position(contentsAt).put(contents)
                .array();
    }

    private static int padded(int size, int alignment) {
        return (size + alignment - 1) / alignment * alignment;
    }

    private static byte[] versionNote(String version, int alignment) {
        return note("HKDFGuard\0", 1, version.getBytes(StandardCharsets.US_ASCII), alignment);
    }

    private static byte[] versionNote(String version) {
        return versionNote(version, 4);
    }

    private static byte[] buildId() {
        return note("GNU\0", 3, new byte[20], 4);
    }

    private static byte[] join(byte[]... parts) {
        var joined = ByteBuffer.allocate(Arrays.stream(parts).mapToInt(p -> p.length).sum());
        for (var part : parts)
            joined.put(part);
        return joined.array();
    }

    // A minimal ELF image with one PT_NOTE segment, of the alignment given, per element of segments.
    private static byte[] image(int alignment, byte[]... segments) {
        var headers = ByteBuffer.allocate(64 + 56 * segments.length).order(ByteOrder.LITTLE_ENDIAN);
        headers.put(new byte[] {0x7F, 'E', 'L', 'F', 2, 1, 1});
        headers.putLong(32, 64);
        headers.putShort(54, (short) 56);
        headers.putShort(56, (short) segments.length);
        var offset = headers.capacity();
        for (var i = 0; i < segments.length; i++) {
            var at = 64 + i * 56;
            headers.putInt(at, 4);
            headers.putLong(at + 8, offset);
            headers.putLong(at + 32, segments[i].length);
            headers.putLong(at + 48, alignment);
            offset += segments[i].length;
        }
        return join(headers.array(), join(segments));
    }

    private static String parse(byte[] image) {
        return ElfDependencies.readVersionNote("test.so",
                (offset, count) -> offset + count <= image.length ? Arrays.copyOfRange(image, (int) offset, (int) offset + count) : null);
    }

    private static byte[] withSize(int at) {
        var note = versionNote("0.9.5");
        ByteBuffer.wrap(note).putInt(at, -1);
        return image(4, note);
    }

    @Test
    void theVersionNote_IsFoundAmongOthers() {
        Map.of("alone", image(4, versionNote("0.9.5")),
                "after the build id", image(4, join(buildId(), versionNote("0.9.5"))),
                "in a later segment", image(4, buildId(), versionNote("0.9.5")),
                "in an 8-byte aligned one", image(8, join(note("GNU\0", 5, new byte[12], 8), versionNote("0.9.5", 8))),
                "without trailing padding", image(4, Arrays.copyOf(versionNote("0.9.5"), 24 + 5)),
                "beside another type of it", image(4, join(note("HKDFGuard\0", 2, new byte[] {'x'}, 4), versionNote("0.9.5"))))
                .forEach((where, image) -> assertEquals("0.9.5", parse(image), where));
    }

    @Test
    void aFileWithoutOne_HasNone() {
        Map.of("only a build id", image(4, buildId()),
                "a similar name", image(4, note("HKDFGuard", 1, "0.9.5".getBytes(StandardCharsets.US_ASCII), 4)),
                "an empty segment", image(4, new byte[0]))
                .forEach((what, image) -> assertNull(parse(image), what));
    }

    @Test
    void malformedNotes_AndTwoVersions_AreRefused() {
        var whole = image(4, versionNote("0.9.5"));
        Map.of("it states its version twice", List.of(image(4, join(versionNote("0.9.5"), versionNote("9.9.9"))), image(4, versionNote("0.9.5"), versionNote("0.9.5"))),
                "a note runs past its segment", List.of(withSize(4), withSize(0)),
                "a note is cut short", List.of(image(4, join(versionNote("0.9.5"), new byte[] {1, 0, 0, 0}))),
                "its note segment runs past the end of the file", List.of(Arrays.copyOf(whole, whole.length - 8)))
                .forEach((reason, images) -> images.forEach(image -> {
                    var message = assertThrows(SecurityException.class, () -> parse(image), reason).getMessage();
                    assertTrue(message.contains("test.so") && message.contains(reason), message);
                }));
    }

    @Test
    void aFile_IsRead(@TempDir Path directory) throws IOException {
        var path = Files.write(directory.resolve("lib.so"), image(4, versionNote("0.9.5"))).toString();
        assertEquals("0.9.5", ElfDependencies.readVersionNote(path));
        assertThrows(UncheckedIOException.class, () -> ElfDependencies.readVersionNote(path + ".missing"));
        assertTrue(assertThrows(SecurityException.class,
                () -> LinuxPackageVersion.requireMinimum(path + ".missing", path, CpuArchitecture.current())).getMessage().contains("Could not read the version"));
    }

    @Test
    void theVersionAFileStates_Decides(@TempDir Path directory) throws IOException {
        // Nothing owns this file, so its package's version would refuse it either way.
        var path = Files.write(directory.resolve("lib.so"), image(4, versionNote("0.9.5"))).toString();
        LinuxPackageVersion.requireMinimum(path, path, CpuArchitecture.current());

        Files.write(Path.of(path), image(4, versionNote("0.9.3")));
        var message = assertThrows(SecurityException.class,
                () -> LinuxPackageVersion.requireMinimum(path, path, CpuArchitecture.current())).getMessage();
        assertTrue(message.contains("older than the minimum"), message);
    }
}
