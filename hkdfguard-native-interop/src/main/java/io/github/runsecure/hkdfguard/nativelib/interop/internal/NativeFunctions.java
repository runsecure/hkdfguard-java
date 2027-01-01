package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import io.github.runsecure.hkdfguard.nativelib.interop.NativeCapability;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * The native functions, bound through the FFM API from the verified library's exports - identical
 * on every platform (hkdfguard.h):
 * <pre>
 * int hkdfguard_encrypt(const char* service, const char* key_file_path, int algorithm,
 *         const uint8_t* aad, int aad_len, const uint8_t* plaintext, int plaintext_len, char* out, int* out_len);
 * int hkdfguard_decrypt(const char* service, const char* key_file_path, int algorithm,
 *         const uint8_t* aad, int aad_len, const char* value, int value_len, uint8_t* out, int* out_len);
 * int hkdfguard_generate_and_wrap_dek(const char* service, uint8_t* out, int* out_len);
 * int hkdfguard_encrypt_wrapped(const char* service, const uint8_t* payload, int payload_len, int algorithm,
 *         const uint8_t* aad, int aad_len, const uint8_t* plaintext, int plaintext_len, char* out, int* out_len);
 * int hkdfguard_decrypt_wrapped(const char* service, const uint8_t* payload, int payload_len, int algorithm,
 *         const uint8_t* aad, int aad_len, const char* value, int value_len, uint8_t* out, int* out_len);
 * int hkdfguard_wrapped_key_release(const char* service, const uint8_t* payload, int payload_len);
 * int hkdfguard_open_secret_file(const char* path, uint8_t* out, int* out_len);
 * int hkdfguard_unwrap_secret(const char* service, const char* secret_name,
 *         const uint8_t* wrapped, int wrapped_len, uint8_t* out, int* out_len);
 * int hkdfguard_harden_process_with_flags(unsigned int flags);
 * </pre>
 * An export that is missing leaves its group out of {@link #capabilities()}; {@link NativeBinding}
 * never calls into a missing group.
 * <p>
 * Java arrays can't be handed to native code, so every argument is copied into native memory owned
 * by one call (a confined arena), and the output is copied back - on success only, and only within
 * the capacity. Before the arena is released, the plaintext copy and the output buffer, which may
 * hold plaintext or a secret, are zeroed. Native memory isn't moved by the garbage collector, so
 * this zeroing reaches the only native copy. The DEK itself never crosses this boundary.
 */
@SuppressWarnings("restricted") // Native access is this class's purpose; the module requires --enable-native-access.
final class NativeFunctions implements NativeApi {
    private static final FunctionDescriptor AEAD = FunctionDescriptor.of(JAVA_INT,
            ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
    private static final FunctionDescriptor AEAD_WRAPPED = FunctionDescriptor.of(JAVA_INT,
            ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
    private static final FunctionDescriptor STRING_TO_OUTPUT = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
    private static final FunctionDescriptor RELEASE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT);
    private static final FunctionDescriptor UNWRAP_SECRET = FunctionDescriptor.of(JAVA_INT,
            ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
    // unsigned int is 32 bits on every supported platform; the flags never use the sign bit.
    private static final FunctionDescriptor WITH_FLAGS = FunctionDescriptor.of(JAVA_INT, JAVA_INT);

    private static final Map<String, FunctionDescriptor> DESCRIPTORS = Map.of(
            "hkdfguard_encrypt", AEAD,
            "hkdfguard_decrypt", AEAD,
            "hkdfguard_generate_and_wrap_dek", STRING_TO_OUTPUT,
            "hkdfguard_encrypt_wrapped", AEAD_WRAPPED,
            "hkdfguard_decrypt_wrapped", AEAD_WRAPPED,
            "hkdfguard_wrapped_key_release", RELEASE,
            "hkdfguard_open_secret_file", STRING_TO_OUTPUT,
            "hkdfguard_unwrap_secret", UNWRAP_SECRET,
            "hkdfguard_harden_process_with_flags", WITH_FLAGS);

    private final Map<String, MethodHandle> functions;
    private final int capabilities;

    private NativeFunctions(Map<String, MethodHandle> functions) {
        this.functions = functions;
        var bits = 0;
        for (var group : NativeCapability.values()) {
            if (functions.keySet().containsAll(group.exports()))
                bits |= group.bit();
        }
        this.capabilities = bits;
    }

    /**
     * Binds every export the library has, of those this module calls.
     *
     * @param exports the address of a named export of the verified library; throws
     *                IllegalStateException if it has none, which leaves that function's group out
     */
    static NativeFunctions bind(Function<String, MemorySegment> exports) {
        var linker = Linker.nativeLinker();
        var bound = new HashMap<String, MethodHandle>();
        for (var entry : DESCRIPTORS.entrySet()) {
            MemorySegment address;
            try {
                address = exports.apply(entry.getKey());
            } catch (IllegalStateException missing) {
                continue;
            }
            bound.put(entry.getKey(), linker.downcallHandle(address, entry.getValue()));
        }
        return new NativeFunctions(Map.copyOf(bound));
    }

    @Override
    public int capabilities() {
        return capabilities;
    }

    @Override
    public int encrypt(String service, String keyFilePath, int algorithm, byte[] aad, byte[] plaintext, byte[] out, int[] outLen) {
        var function = function("hkdfguard_encrypt");
        return call(out, outLen, (arena, output, length) -> {
            var plain = copy(arena, plaintext);
            try {
                return (int) function.invokeExact(arena.allocateFrom(service), arena.allocateFrom(keyFilePath), algorithm,
                        copy(arena, aad), aad.length, plain, plaintext.length, output, length);
            } finally {
                plain.fill((byte) 0);
            }
        });
    }

    @Override
    public int decrypt(String service, String keyFilePath, int algorithm, byte[] aad, byte[] value, byte[] out, int[] outLen) {
        var function = function("hkdfguard_decrypt");
        return call(out, outLen, (arena, output, length) ->
                (int) function.invokeExact(arena.allocateFrom(service), arena.allocateFrom(keyFilePath), algorithm,
                        copy(arena, aad), aad.length, copy(arena, value), value.length, output, length));
    }

    @Override
    public int generateAndWrapDek(String service, byte[] out, int[] outLen) {
        var function = function("hkdfguard_generate_and_wrap_dek");
        return call(out, outLen, (arena, output, length) -> (int) function.invokeExact(arena.allocateFrom(service), output, length));
    }

    @Override
    public int encryptWrapped(String service, byte[] payload, int algorithm, byte[] aad, byte[] plaintext, byte[] out, int[] outLen) {
        var function = function("hkdfguard_encrypt_wrapped");
        return call(out, outLen, (arena, output, length) -> {
            var plain = copy(arena, plaintext);
            try {
                return (int) function.invokeExact(arena.allocateFrom(service), copy(arena, payload), payload.length, algorithm,
                        copy(arena, aad), aad.length, plain, plaintext.length, output, length);
            } finally {
                plain.fill((byte) 0);
            }
        });
    }

    @Override
    public int decryptWrapped(String service, byte[] payload, int algorithm, byte[] aad, byte[] value, byte[] out, int[] outLen) {
        var function = function("hkdfguard_decrypt_wrapped");
        return call(out, outLen, (arena, output, length) ->
                (int) function.invokeExact(arena.allocateFrom(service), copy(arena, payload), payload.length, algorithm,
                        copy(arena, aad), aad.length, copy(arena, value), value.length, output, length));
    }

    @Override
    public int wrappedKeyRelease(String service, byte[] payload) {
        var function = function("hkdfguard_wrapped_key_release");
        try (var arena = new ZeroingArena()) {
            return (int) function.invokeExact(arena.allocateFrom(service), copy(arena, payload), payload.length);
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException("The native call failed.", t);
        }
    }

    @Override
    public int openSecretFile(String path, byte[] out, int[] outLen) {
        var function = function("hkdfguard_open_secret_file");
        return call(out, outLen, (arena, output, length) -> (int) function.invokeExact(arena.allocateFrom(path), output, length));
    }

    @Override
    public int unwrapSecret(String service, String secretName, byte[] wrapped, byte[] out, int[] outLen) {
        var function = function("hkdfguard_unwrap_secret");
        return call(out, outLen, (arena, output, length) ->
                (int) function.invokeExact(arena.allocateFrom(service), arena.allocateFrom(secretName), copy(arena, wrapped), wrapped.length,
                        output, length));
    }

    @Override
    public int hardenProcess(int flags) {
        var function = function("hkdfguard_harden_process_with_flags");
        try {
            return (int) function.invokeExact(flags);
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException("The native call failed.", t);
        }
    }

    private MethodHandle function(String name) {
        var function = functions.get(name);
        if (function == null)
            throw new IllegalStateException("The HkdfGuard native library has no '" + name + "' export.");
        return function;
    }

    /** One native call, given its arena, its output buffer and its in/out length. */
    @FunctionalInterface
    private interface Call {
        int invoke(Arena arena, MemorySegment output, MemorySegment outputLength) throws Throwable;
    }

    // Runs call with a native output buffer of out's length and an int holding that capacity, then
    // copies the output back to out on success, if the count is within the capacity - NativeBinding
    // holds the library to that and zeroes out otherwise. The native output, and every copy made in
    // the arena - a wrapped payload, say - is zeroed in every case before the arena goes.
    private static int call(byte[] out, int[] outLen, Call call) {
        try (var arena = new ZeroingArena()) {
            var output = arena.allocate(Math.max(1, out.length));
            var length = arena.allocateFrom(JAVA_INT, out.length);
            try {
                var status = call.invoke(arena, output, length);
                var written = length.get(JAVA_INT, 0);
                outLen[0] = written;
                if (status == AbstractHkdfGuardNativeLibrary.OK && written >= 0 && written <= out.length)
                    MemorySegment.copy(output, JAVA_BYTE, 0, out, 0, written);
                return status;
            } finally {
                output.fill((byte) 0);
            }
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException("The native call failed.", t);
        }
    }

    /**
     * A confined arena that zeroes everything allocated in it before freeing it: what Java copies
     * into native memory for a call - a wrapped payload, an input buffer - doesn't outlive the call.
     */
    private static final class ZeroingArena implements Arena {
        private final Arena arena = Arena.ofConfined();
        private final List<MemorySegment> allocated = new ArrayList<>();

        @Override
        public MemorySegment allocate(long byteSize, long byteAlignment) {
            var segment = arena.allocate(byteSize, byteAlignment);
            allocated.add(segment);
            return segment;
        }

        @Override
        public MemorySegment.Scope scope() {
            return arena.scope();
        }

        @Override
        public void close() {
            try {
                for (var segment : allocated)
                    segment.fill((byte) 0);
            } finally {
                arena.close();
            }
        }
    }

    // A copy of data in native memory; never a NULL pointer, even for an empty array.
    private static MemorySegment copy(Arena arena, byte[] data) {
        var segment = arena.allocate(Math.max(1, data.length));
        MemorySegment.copy(data, 0, segment, JAVA_BYTE, 0, data.length);
        return segment;
    }
}
