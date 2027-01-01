package io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;

/** hkdfguard-pipeline refused a call, or failed. */
public final class PipelineToolException extends PipelineAgentException {
    private static final long serialVersionUID = 1L;

    /** See {@link #getCommand}. */
    private final String command;
    /** See {@link #getExitCode}. */
    private final int exitCode;
    /** See {@link #getToolMessage}. */
    private final String toolMessage;

    PipelineToolException(String command, int exitCode, String toolMessage) {
        super("hkdfguard-pipeline " + command + " failed (exit code " + exitCode + "): " + toolMessage);
        this.command = command;
        this.exitCode = exitCode;
        this.toolMessage = toolMessage;
    }

    /**
     * The tool's command.
     *
     * @return start, encrypt, export or stop
     */
    public String getCommand() {
        return command;
    }

    /**
     * The tool's exit code.
     *
     * @return 1 for a failure, 2 for arguments it doesn't take (another version of the tool, say), 128
     *         plus the signal's number when a signal ended it
     */
    public int getExitCode() {
        return exitCode;
    }

    /**
     * What the tool wrote to standard error, made fit for a log line. It holds no secret value or key,
     * but may name secrets, files, hosts and the agent's socket.
     *
     * @return the tool's message
     */
    public String getToolMessage() {
        return toolMessage;
    }
}
