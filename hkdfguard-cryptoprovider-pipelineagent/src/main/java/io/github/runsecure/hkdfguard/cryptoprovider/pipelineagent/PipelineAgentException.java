package io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;

/**
 * hkdfguard-pipeline couldn't be run or didn't answer, or what it answered can't be used. The message
 * never quotes a secret's name or value.
 */
public class PipelineAgentException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    PipelineAgentException(String message) {
        super(message);
    }

    PipelineAgentException(String message, Throwable cause) {
        super(message, cause);
    }
}
