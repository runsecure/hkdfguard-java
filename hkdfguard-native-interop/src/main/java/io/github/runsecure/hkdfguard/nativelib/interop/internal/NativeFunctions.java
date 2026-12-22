package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.util.Objects;
import java.util.function.Function;

/**
 * The native functions this module binds so far, through the FFM API - identical on every platform:
 * <pre>
 * int hkdfguard_generate_and_wrap_dek(const char* service, uint8_t* out, int* out_len);
 * int hkdfguard_harden_process_with_flags(unsigned int flags);
 * </pre>
 * The encrypt, decrypt, wrapped-key and protected-secret functions (hkdfguard-dotnet
 * docs/specs/native-integration-v1.md §5.3) are bound beside these in step 2. Every argument is
 * copied into native memory owned by one call, and every output buffer is zeroed before that
 * memory is released. Native memory isn't moved by the garbage collector, so this zeroing reaches
 * the only native copy.
 * <p>
 * hkdfguard_generate_and_wrap_dek generates a DEK inside the library and returns only its wrapped
 * payload, which is not secret: the DEK never crosses the ABI. It is the first call a native
 * ephemeral key makes (ADR-0005).
 */
@SuppressWarnings("restricted") // Native access is this class's purpose; the module requires --enable-native-access.
final class NativeFunctions {
    private static final FunctionDescriptor WITHOUT_INPUT = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
    // unsigned int is 32 bits on every supported platform; the flags never use the sign bit.
    private static final FunctionDescriptor WITH_FLAGS = FunctionDescriptor.of(JAVA_INT, JAVA_INT);

    private final MethodHandle generateAndWrap;
    private final MethodHandle hardenProcess;

    private NativeFunctions(MethodHandle generateAndWrap, MethodHandle hardenProcess) {
        this.generateAndWrap = generateAndWrap;
        this.hardenProcess = hardenProcess;
    }

    /**
     * @param exports the address of a named export of the loaded library; throws if it has none
     */
    static NativeFunctions bind(Function<String, MemorySegment> exports) {
        var linker = Linker.nativeLinker();
        return new NativeFunctions(
                linker.downcallHandle(exports.apply("hkdfguard_generate_and_wrap_dek"), WITHOUT_INPUT),
                linker.downcallHandle(exports.apply("hkdfguard_harden_process_with_flags"), WITH_FLAGS));
    }

    NativeResult generateAndWrapDek(String service, byte[] destination) {
        return callWithoutInput(generateAndWrap, service, destination);
    }

    /** {@code flags} is a bitwise OR of the HKDFGUARD_HARDEN_* flags, or 0. */
    int hardenProcess(int flags) {
        try {
            return (int) hardenProcess.invokeExact(flags);
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException("The native call failed.", t);
        }
    }

    private static NativeResult callWithoutInput(MethodHandle function, String text, byte[] destination) {
        Objects.requireNonNull(text, "text");
        Objects.requireNonNull(destination, "destination");
        try (var arena = Arena.ofConfined()) {
            var textSegment = arena.allocateFrom(text);
            var output = arena.allocate(Math.max(1, destination.length));
            var outputLength = arena.allocateFrom(JAVA_INT, destination.length);
            try {
                var status = (int) function.invokeExact(textSegment, output, outputLength);
                return finish(status, output, outputLength, destination);
            } finally {
                output.fill((byte) 0);
            }
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException("The native call failed.", t);
        }
    }

    // Copies the output back only on success: a failed call's partial output never reaches the
    // caller's buffer at all. A success claiming fewer than 0 or more than capacity bytes breaks the
    // native contract: both buffers are erased and the call fails, rather than return a count the
    // caller would trust.
    private static NativeResult finish(int status, MemorySegment output, MemorySegment outputLength, byte[] destination) {
        var written = outputLength.get(JAVA_INT, 0);
        if (status == AbstractHkdfGuardNativeLibrary.OK) {
            if (written < 0 || written > destination.length) {
                output.fill((byte) 0);
                ArrayUtility.zeroMemory(destination);
                throw new IllegalStateException("The native call reported " + written + " bytes written into a "
                        + destination.length + "-byte buffer.");
            }
            MemorySegment.copy(output, JAVA_BYTE, 0, destination, 0, written);
        }
        return new NativeResult(status, written);
    }
}
