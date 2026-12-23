package io.github.runsecure.hkdfguard.nativelib.interop;

import io.github.runsecure.hkdfguard.nativelib.interop.internal.AbstractHkdfGuardNativeLibrary;

/**
 * Changes how strict {@link NativeProcessHardening#apply(ProcessHardeningOption...)} is. With none,
 * it refuses a JVM that leaves the Attach API on or loads a JDWP debug agent, and otherwise hardens
 * as far as this process allows; on macOS a weak code signature is only logged.
 */
public enum ProcessHardeningOption {
    /**
     * For development only: harden even though the JVM leaves the Attach API on or loads a JDWP
     * debug agent, logging a warning instead of refusing. Each of those lets another process of the
     * same user (and JDWP, anyone who reaches its socket) read the heap, so with this option the
     * hardening no longer keeps plaintexts from them. Java debuggers connect through JDWP, so a
     * debug session needs this; a run that only adds {@code -XX:+DisableAttachMechanism} does not.
     * It changes nothing the native library does.
     */
    ALLOW_DEBUGGING(0),
    /**
     * Fail unless no other process of the same user can attach a debugger to, or inject code into,
     * this process - what the native command-line tools themselves require. On Windows it also
     * closes everything the process creates afterwards (threads, child processes, named pipes and
     * other named objects) to its own user, so use it in a service that shares no objects with
     * other processes by name. On macOS it fails unless the host executable is signed with the
     * Hardened Runtime and without the get-task-allow or DYLD_* entitlements, so an unsigned host,
     * or a JDK launcher whose entitlements allow either, can't use it (check with
     * {@code codesign -d --entitlements - <executable>}). On Linux it adds nothing: the plain call
     * already guarantees it.
     */
    REQUIRE_PROTECTED_SIGNATURE(AbstractHkdfGuardNativeLibrary.HARDEN_REQUIRE_PROTECTED_SIGNATURE);

    private final int nativeFlag;

    ProcessHardeningOption(int nativeFlag) {
        this.nativeFlag = nativeFlag;
    }

    /** The HKDFGUARD_HARDEN_* bit this option sets, or 0 for an option checked in Java only. */
    int nativeFlag() {
        return nativeFlag;
    }
}
