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

    /**
     * The most characters to keep of a file path, a certificate subject or a configuration value:
     * longer than a name, so a deep path's file name, its most telling part, isn't cut off.
     */
    public static final int MAX_QUOTED_PATH_LENGTH = 1024;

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
     * <p>
     * So are the characters that show as nothing or as a space without being one - every space but
     * U+0020 (non-breaking, ideographic and the like), the combining marks, which draw over what is
     * before them, and the Hangul fillers and braille blank. That includes the combining marks of
     * scripts that need them - Devanagari, Thai, or accents decomposed (NFD) - which come out as
     * runs of '?': they can't be shown safely. The characters that would let text end the quotes it
     * is put in - {@code '}, {@code "} and {@code `} - are replaced by '?' too, so quoted text can't
     * close its quotes and pose as another {@code key=value} field. Escaping them with a backslash
     * wouldn't do: a backslash in text is kept - every Windows path has them - so {@code x\'} would
     * come out as {@code x\\'}, which a parser that honours escapes reads as a backslash and a
     * closing quote. {@code =} is kept as well: every distinguished name has it.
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
            if (isUnsafe(codePoint) || codePoint == '\'' || codePoint == '"' || codePoint == '`')
                quoted.append('?');
            else
                quoted.appendCodePoint(codePoint);
        }
        if (length < text.length())
            quoted.append("... (").append(text.length()).append(" characters)");
        return quoted.toString();
    }

    private static boolean isUnsafe(int codePoint) {
        return switch (codePoint) {
            case ' ' -> false;
            // Hangul choseong and jungseong fillers, Hangul filler, halfwidth Hangul filler, braille blank.
            case 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800 -> true;
            default -> switch (Character.getType(codePoint)) {
                case Character.CONTROL, Character.FORMAT, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR,
                        Character.SPACE_SEPARATOR, Character.NON_SPACING_MARK, Character.ENCLOSING_MARK,
                        Character.COMBINING_SPACING_MARK, Character.SURROGATE, Character.PRIVATE_USE, Character.UNASSIGNED -> true;
                default -> false;
            };
        };
    }
}
