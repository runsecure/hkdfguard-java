package io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;

import java.nio.file.Path;
import java.time.Duration;
import java.util.Objects;

/** Paths and times as hkdfguard-pipeline takes them. */
final class Arguments {
    private Arguments() {
    }

    static String fullPath(Path path, String name) {
        Objects.requireNonNull(path, name);
        if (path.toString().isEmpty())
            throw new IllegalArgumentException(name + " must not be empty.");
        return path.toAbsolutePath().normalize().toString();
    }

    static String wholeSeconds(Duration duration, String name) {
        Objects.requireNonNull(duration, name);
        if (duration.compareTo(PipelineAgent.MIN_LIFETIME) < 0 || duration.compareTo(PipelineAgent.MAX_LIFETIME) > 0 || duration.getNano() != 0)
            throw new IllegalArgumentException(name + " must be whole seconds, from " + PipelineAgent.MIN_LIFETIME + " to "
                    + PipelineAgent.MAX_LIFETIME + "; it is " + duration + ".");
        return Long.toString(duration.toSeconds());
    }
}
