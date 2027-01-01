package io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;

import io.github.runsecure.hkdfguard.diagnostics.LogText;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Runs hkdfguard-pipeline. No exception it throws quotes the tool's arguments, which may name a
 * secret; a {@link PipelineToolException} quotes what the tool itself says.
 */
final class PipelineTool {
    /** More than the tool prints for any value: the longest it encrypts, in base64. */
    static final int MAX_OUTPUT_LENGTH = 2 * 1024 * 1024;

    /** The most of the tool's standard error kept. */
    private static final int MAX_MESSAGE_LENGTH = 8 * 1024;

    /** All of this process's environment the tool is given: no credential is in it. */
    private static final List<String> ENVIRONMENT = List.of("PATH", "HOME", "LANG", "TZ");

    private static final byte[] NO_INPUT = {};

    private final Path path;

    PipelineTool(Path path) {
        this.path = path;
    }

    /**
     * Runs one of the tool's commands with input as its standard input, and returns its standard
     * output.
     *
     * @throws PipelineToolException  the tool failed
     * @throws PipelineAgentException it couldn't be started, printed too much, or took longer than
     *                                timeout and was killed
     * @throws InterruptedException   this thread was interrupted, and the tool killed
     */
    String run(String command, List<String> arguments, byte[] input, Duration timeout) throws InterruptedException {
        if (Thread.interrupted())
            throw new InterruptedException();
        return run(command, arguments, input, timeout, true);
    }

    /** {@link #run} with no input, going on when this thread is interrupted, which it still is afterwards. */
    String runUninterruptibly(String command, List<String> arguments, Duration timeout) {
        var interrupted = Thread.interrupted();
        try {
            return run(command, arguments, NO_INPUT, timeout, false);
        } catch (InterruptedException e) {
            throw new AssertionError(e); // only an interruptible run throws it
        } finally {
            // Whether before the call or during it (see await).
            if (interrupted)
                Thread.currentThread().interrupt();
        }
    }

    private String run(String command, List<String> arguments, byte[] input, Duration timeout, boolean interruptible)
            throws InterruptedException {
        var commandLine = new ArrayList<>(List.of(path.toString(), command));
        commandLine.addAll(arguments);
        requireEncodable(command, commandLine);
        var builder = new ProcessBuilder(commandLine);
        builder.environment().keySet().retainAll(ENVIRONMENT);

        var deadline = System.nanoTime() + timeout.toNanos();
        Process process;
        try {
            process = builder.start();
        } catch (IOException e) {
            throw new PipelineAgentException("Can't run hkdfguard-pipeline at '" + LogText.quote(path.toString(), LogText.MAX_QUOTED_PATH_LENGTH) + "'.", e);
        }

        var finished = false;
        try {
            var stdout = inBackground(command, () -> read(process.getInputStream(), MAX_OUTPUT_LENGTH));
            var stderr = inBackground(command, () -> read(process.getErrorStream(), MAX_MESSAGE_LENGTH));
            // Not onExit(), which needs a thread of the common pool: a caller on its last one, holding or
            // waiting for PipelineAgent's lock, would never get it.
            var exitCode = inBackground(command, () -> {
                write(process.getOutputStream(), input);
                return process.waitFor();
            });
            finished = await(CompletableFuture.allOf(exitCode, stdout, stderr), deadline, interruptible);
            if (!finished)
                throw new PipelineAgentException("hkdfguard-pipeline " + command + " took over " + timeout.toSeconds() + " seconds, and was killed.");

            if (exitCode.join() != 0)
                throw new PipelineToolException(command, exitCode.join(), message(stderr.join().text()));
            var output = stdout.join();
            if (output.truncated())
                throw new PipelineAgentException("hkdfguard-pipeline " + command + " printed over " + MAX_OUTPUT_LENGTH + " bytes.");
            return output.text();
        } finally {
            // Its pipes aren't waited for: a process the tool left behind may hold them open. The threads
            // on them are daemons, which end when it does.
            if (!finished)
                process.destroyForcibly();
        }
    }

    // Java encodes a process's arguments in the locale's charset, and writes '?' for what that can't
    // hold: under LANG=C, a value would silently be bound to another name than its own. The tool reads
    // UTF-8, so an argument that would reach it as anything else is refused.
    private static void requireEncodable(String command, List<String> commandLine) {
        var charset = Charset.forName(System.getProperty("sun.jnu.encoding"));
        for (var argument : commandLine) {
            if (!Arrays.equals(argument.getBytes(charset), argument.getBytes(StandardCharsets.UTF_8)))
                throw new PipelineAgentException("A name or path given to hkdfguard-pipeline " + command
                        + " isn't ASCII, and this JVM's locale can't pass it on (sun.jnu.encoding is " + charset
                        + "): start the JVM in a UTF-8 locale, such as LC_ALL=C.UTF-8.");
        }
    }

    // Whether future completed before the deadline. An interrupt it doesn't throw stays set.
    private static boolean await(CompletableFuture<?> future, long deadline, boolean interruptible) throws InterruptedException {
        var interrupted = false;
        try {
            while (true) {
                try {
                    future.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                    return true;
                } catch (TimeoutException e) {
                    return false;
                } catch (InterruptedException e) {
                    if (interruptible)
                        throw e;
                    interrupted = true;
                } catch (ExecutionException e) {
                    throw new PipelineAgentException("hkdfguard-pipeline's output couldn't be read.", e.getCause());
                }
            }
        } finally {
            if (interrupted)
                Thread.currentThread().interrupt();
        }
    }

    private static <T> CompletableFuture<T> inBackground(String command, Callable<T> work) {
        var result = new CompletableFuture<T>();
        Thread.ofPlatform().daemon().name("hkdfguard-pipeline-" + command).inheritInheritableThreadLocals(false).start(() -> {
            try {
                result.complete(work.call());
            } catch (Throwable e) {
                result.completeExceptionally(e);
            }
        });
        return result;
    }

    private static void write(OutputStream stdin, byte[] input) {
        try (stdin) {
            stdin.write(input);
        } catch (IOException e) {
            // The tool ended before it read it all: its exit code says why.
        }
    }

    private record Output(String text, boolean truncated) {
    }

    // The first limit bytes stream gives. The rest is read and dropped, so the tool never blocks on a full pipe.
    private static Output read(InputStream stream, int limit) throws IOException {
        var kept = new ByteArrayOutputStream();
        var buffer = new byte[8192];
        var truncated = false;
        int read;
        while ((read = stream.read(buffer)) > 0) {
            var room = limit - kept.size();
            truncated |= read > room;
            kept.write(buffer, 0, Math.min(read, room));
        }
        return new Output(kept.toString(StandardCharsets.UTF_8), truncated);
    }

    private static String message(String stderr) {
        var prefix = "error: ";
        var message = stderr.startsWith(prefix) ? stderr.substring(prefix.length()) : stderr;
        return LogText.quote(message.strip().replaceAll("\\s+", " "), MAX_MESSAGE_LENGTH);
    }
}
