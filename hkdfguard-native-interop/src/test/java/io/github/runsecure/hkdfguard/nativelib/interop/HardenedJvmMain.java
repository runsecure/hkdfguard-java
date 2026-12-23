package io.github.runsecure.hkdfguard.nativelib.interop;

import java.io.IOException;

/**
 * The child JVM of {@link NativeProcessHardeningTest}'s attach tests: applies the hardening with
 * the options named on its command line, prints {@link #READY}, then waits until its standard input
 * is closed. A refused or failed hardening prints the exception and exits with status 2.
 */
public final class HardenedJvmMain {
    static final String READY = "HARDENED";

    private HardenedJvmMain() {
    }

    public static void main(String[] args) throws IOException {
        var options = new ProcessHardeningOption[args.length];
        for (var i = 0; i < args.length; i++)
            options[i] = ProcessHardeningOption.valueOf(args[i]);
        try {
            NativeProcessHardening.apply(options);
        } catch (RuntimeException e) {
            System.out.println(e);
            System.out.flush();
            System.exit(2);
        }
        System.out.println(READY);
        System.out.flush();
        while (System.in.read() >= 0) {
            // Wait for the parent to close standard input.
        }
    }
}
