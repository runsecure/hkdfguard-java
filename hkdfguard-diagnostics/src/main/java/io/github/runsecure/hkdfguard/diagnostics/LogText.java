package io.github.runsecure.hkdfguard.diagnostics;

/**
 * Text that didn't come from this library - a name a file or a remote service reported, an error a
 * server sent - made fit to put in an exception message or a log line: cut to a fixed length, and
 * with every character that could start a new line, hide what follows or reorder what is shown
 * replaced. Such text is quoted so a reader can see what was wrong; it must not be able to forge a
 * log entry or fill the log.
 */
public final class LogText {
    /** The most characters {@link #quote(String)} keeps. */
    public static final int MAX_QUOTED_LENGTH = 128;

    private LogText() {
    }

    /** {@link #quote(String, int)} keeping at most {@link #MAX_QUOTED_LENGTH} characters. */
    public static String quote(String text) {
        return quote(text, MAX_QUOTED_LENGTH);
    }

    /**
     * text's first maxLength characters, each control, line-separator, formatting (bidirectional
     * overrides, zero-width characters), unassigned, private-use or unpaired-surrogate character
     * replaced by '?', and followed by how long text is when it was cut. "null" for null.
     *
     * @throws IllegalArgumentException maxLength is negative
     */
    public static String quote(String text, int maxLength) {
        if (maxLength < 0)
            throw new IllegalArgumentException("maxLength must not be negative; it is " + maxLength + ".");
        if (text == null)
            return "null";

        var length = Math.min(text.length(), maxLength);
        // Never half of a surrogate pair.
        if (length > 0 && length < text.length() && Character.isHighSurrogate(text.charAt(length - 1)))
            length--;

        var quoted = new StringBuilder(length + 32);
        for (var i = 0; i < length; ) {
            var codePoint = text.codePointAt(i);
            i += Character.charCount(codePoint);
            if (isUnsafe(codePoint))
                quoted.append('?');
            else
                quoted.appendCodePoint(codePoint);
        }
        if (length < text.length())
            quoted.append("... (").append(text.length()).append(" characters)");
        return quoted.toString();
    }

    private static boolean isUnsafe(int codePoint) {
        return switch (Character.getType(codePoint)) {
            case Character.CONTROL, Character.FORMAT, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR,
                    Character.SURROGATE, Character.PRIVATE_USE, Character.UNASSIGNED -> true;
            default -> false;
        };
    }
}
