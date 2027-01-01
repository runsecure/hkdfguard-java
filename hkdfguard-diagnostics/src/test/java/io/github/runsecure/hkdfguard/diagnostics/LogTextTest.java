package io.github.runsecure.hkdfguard.diagnostics;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Text from outside the library, as a message may quote it. */
class LogTextTest {
    @ParameterizedTest
    @ValueSource(strings = {"", "db-password", "prod/app/Db_Password.v2", "projects/123/secrets/item/versions/7", "caf\u00e9 \u65e5\u672c\u8a9e", "a b\ud83d\ude00c"})
    void ordinaryText_IsQuotedAsItIs(String text) {
        assertEquals(text, LogText.quote(text));
    }

    @Test
    void charactersThatCouldForgeOrHideALogLine_AreReplaced() {
        assertEquals("name??2026-01-01 ERROR forged", LogText.quote("name\r\n2026-01-01 ERROR forged"));
        assertEquals("a?b?c?d", LogText.quote("a\tb\u0000c\u001bd"));
        assertEquals("a?b?c", LogText.quote("a\u2028b\u2029c")); // line and paragraph separators
        assertEquals("a?b?c?d", LogText.quote("a\u202eb\u2066c\u200bd")); // bidirectional override, isolate, zero width
        assertEquals("a?b", LogText.quote("a\u0085b")); // next line
        assertEquals("a?b", LogText.quote("a\ue000b")); // private use
        assertEquals("a?b", LogText.quote("a\ud800b")); // an unpaired surrogate
    }

    /** Security review I-1: characters that show as nothing are replaced, and so are those that end a quote. */
    @Test
    void invisibleCharacters_AndQuotes_AreReplaced() {
        assertEquals("a?b?c?d", LogText.quote("a\u00a0b\u3000c\u2007d")); // non-breaking, ideographic, figure spaces
        assertEquals("e?f?", LogText.quote("e\u0301f\u20dd")); // combining acute accent, enclosing circle
        assertEquals("a?b?c?d?e?f", LogText.quote("a\u115fb\u1160c\u3164d\uffa0e\u2800f")); // Hangul fillers, braille blank
        assertEquals("name? level=ERROR msg=?forged?", LogText.quote("name' level=ERROR msg=\"forged`"));
        // 2026-12-23 L-08: a backslash before a quote can't turn an escape into a closing quote.
        assertEquals("x\\? level=ERROR", LogText.quote("x\\' level=ERROR"));
        assertEquals("x\\? level=ERROR", LogText.quote("x\\\" level=ERROR"));
        assertEquals("CN=api.example.com, O=Contoso", LogText.quote("CN=api.example.com, O=Contoso"));
        // Backslashes are kept: they are in every Windows path.
        assertEquals("C:\\keys\\a.key", LogText.quote("C:\\keys\\a.key"));
    }

    @Test
    void longText_IsCut_AndSaysHowLongItWas() {
        var text = "x".repeat(LogText.MAX_QUOTED_LENGTH + 1);

        var quoted = LogText.quote(text);

        assertEquals("x".repeat(LogText.MAX_QUOTED_LENGTH) + "... (" + text.length() + " characters)", quoted);
        assertEquals("x".repeat(LogText.MAX_QUOTED_LENGTH), LogText.quote("x".repeat(LogText.MAX_QUOTED_LENGTH)));
        assertTrue(LogText.quote("y".repeat(10_000_000)).length() < 200);
        assertEquals("abc... (6 characters)", LogText.quote("abcdef", 3));
        assertEquals("... (3 characters)", LogText.quote("abc", 0));
    }

    @Test
    void aCut_NeverSplitsASurrogatePair() {
        var quoted = LogText.quote("ab\ud83d\ude00cd", 3);

        assertEquals("ab... (6 characters)", quoted);
        assertFalse(quoted.chars().anyMatch(c -> Character.isSurrogate((char) c)));
    }

    @Test
    void null_IsQuotedAsNull_AndANegativeLengthIsRefused() {
        assertEquals("null", LogText.quote(null));
        assertThrows(IllegalArgumentException.class, () -> LogText.quote("x", -1));
    }
}
