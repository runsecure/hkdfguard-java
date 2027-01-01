package io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;

import io.github.runsecure.hkdfguard.diagnostics.LogText;
import io.github.runsecure.hkdfguard.remote.JsonReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Reads back the release hkdfguard-pipeline export wrote. */
final class ReleaseReader {
    /** The one manifest.json format this module reads. */
    private static final String FORMAT = "hkdfguard-pipeline-manifest-v1";

    /** It lists every value's name and every host. */
    static final int MAX_MANIFEST_LENGTH = 64 * 1024 * 1024;

    // A JSON null, which a Map would otherwise not tell from an absent property.
    private static final Object NULL = new Object();

    private ReleaseReader() {
    }

    /**
     * Reads folder's manifest.json, and checks each file it stands for is there.
     *
     * @throws PipelineAgentException the release can't be used
     */
    static SealedRelease read(Path folder, boolean signed) {
        try {
            var manifestFile = folder.resolve("manifest.json");
            var manifest = object(parse(manifestFile));
            if (!FORMAT.equals(manifest.get("format")))
                throw new IOException("manifest.json isn't in the format " + FORMAT + ".");
            if (!"sealed".equals(manifest.get("mode")) || !Boolean.valueOf(signed).equals(manifest.get("signed")))
                throw new IOException("manifest.json doesn't describe the export asked for.");

            var hosts = new ArrayList<SealedHost>();
            for (var host : property(manifest, "hosts", List.class))
                hosts.add(readHost(folder, object(host), signed));
            if (hosts.isEmpty())
                throw new IOException("manifest.json names no host.");
            return new SealedRelease(folder, manifestFile, property(manifest, "signer_fingerprint", String.class), signed, hosts);
        } catch (IOException | RuntimeException e) {
            // A FileSystemException's message is little more than the file's name.
            throw new PipelineAgentException("The DEK was sealed and the agent has ended, but its release can't be used; start again with a new agent: "
                    + (e instanceof FileSystemException ? e : e.getMessage()), e);
        }
    }

    private static SealedHost readHost(Path folder, Map<?, ?> host, boolean signed) throws IOException {
        var name = property(host, "name", String.class);
        // The tool allows a host only a plain name; anything else would lead out of the folder.
        if (name.isEmpty() || name.equals(".") || name.equals("..") || name.indexOf('/') >= 0 || name.indexOf('\0') >= 0)
            throw new IOException("manifest.json names a host '" + LogText.quote(name) + "'.");

        var own = folder.resolve("hosts").resolve(name);
        return new SealedHost(name, present(own.resolve("dek.envelope")), signed ? null : present(own.resolve("dek.message")),
                signed ? null : present(own.resolve("dek.mu")), property(host, "delivery_key_id", String.class),
                property(host, "envelope_id", String.class), Instant.ofEpochSecond(property(host, "created_at", Long.class)),
                Instant.ofEpochSecond(property(host, "expires_at", Long.class)));
    }

    // file, if it is one with something in it: not a folder, nor a link, which could be to anything.
    private static Path present(Path file) throws IOException {
        var attributes = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile() || attributes.size() == 0)
            throw new IOException(LogText.quote(file.toString(), LogText.MAX_QUOTED_PATH_LENGTH) + " isn't a file with something in it.");
        return file;
    }

    private static Map<?, ?> object(Object value) throws IOException {
        if (value instanceof Map<?, ?> object)
            return object;
        throw new IOException("manifest.json has no object where it should.");
    }

    private static <T> T property(Map<?, ?> object, String name, Class<T> type) throws IOException {
        var value = object.get(name);
        if (!type.isInstance(value))
            throw new IOException("manifest.json has no " + type.getSimpleName() + " '" + name + "' where it should.");
        return type.cast(value);
    }

    // The file's JSON, as a Map, List, String, Boolean, NULL, or a number as a Long, or a Double if it isn't one.
    private static Object parse(Path file) throws IOException {
        byte[] json;
        try (var in = Files.newInputStream(file)) {
            json = Files.size(file) > MAX_MANIFEST_LENGTH ? null : in.readNBytes(MAX_MANIFEST_LENGTH + 1);
        }
        if (json == null || json.length > MAX_MANIFEST_LENGTH)
            throw new IOException("manifest.json is over " + MAX_MANIFEST_LENGTH + " bytes.");

        var reader = new JsonReader(json, json.length);
        if (!reader.read())
            throw new IOException("manifest.json is empty.");
        var root = value(reader);
        reader.read(); // throws if anything follows
        return root;
    }

    // The value whose first token was just read. JsonReader limits how deep they nest.
    private static Object value(JsonReader reader) {
        return switch (reader.token()) {
            case START_OBJECT -> {
                var object = new HashMap<String, Object>();
                while (reader.read() && reader.token() == JsonReader.Token.PROPERTY_NAME) {
                    var name = reader.getString();
                    reader.read();
                    object.put(name, value(reader));
                }
                yield object;
            }
            case START_ARRAY -> {
                var array = new ArrayList<>();
                while (reader.read() && reader.token() != JsonReader.Token.END_ARRAY)
                    array.add(value(reader));
                yield array;
            }
            case STRING -> reader.getString();
            case TRUE -> true;
            case FALSE -> false;
            case NULL -> NULL;
            case NUMBER -> number(reader);
            case PROPERTY_NAME, END_OBJECT, END_ARRAY -> throw new IllegalStateException("Not a value's first token.");
        };
    }

    private static Object number(JsonReader reader) {
        var raw = new byte[reader.valueLength()];
        var text = new String(raw, 0, reader.copyRaw(raw), StandardCharsets.US_ASCII);
        try {
            return Long.valueOf(text);
        } catch (NumberFormatException e) {
            return Double.valueOf(text);
        }
    }
}
