package io.github.runsecure.hkdfguard.integration.hashicorpvault;

import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import java.util.Arrays;

/**
 * Whether a PKCS#12 file is protected by its password, read before the JDK loads it: KeyStore
 * accepts a file with no MAC, whatever password it is given, so a file that was never protected - or
 * one swapped for such - would load as if it were. The same rules as .NET's Pkcs12Protection, read as
 * BER, since a genuine file may use its indefinite lengths. (hkdfguard-options-certificate's own
 * policy is stricter, and needs a later Java than this module.)
 */
final class Pkcs12Protection {
    private static final byte[] DATA = {0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x07, 0x01}; // 1.2.840.113549.1.7.1
    private static final byte[] KEY_BAG = bag(1); // 1.2.840.113549.1.12.10.1.1
    private static final byte[] SAFE_CONTENTS_BAG = bag(6); // 1.2.840.113549.1.12.10.1.6

    private static final int INTEGER = 0x02;
    private static final int OCTET_STRING = 0x04;
    private static final int OBJECT_IDENTIFIER = 0x06;
    private static final int CONSTRUCTED = 0x20;
    private static final int SEQUENCE = 0x30;
    private static final int EXPLICIT_0 = 0xA0;

    // How deep safeContentsBags may nest: real files don't nest them at all, and a deeper one is
    // refused rather than read without bound.
    private static final int MAX_NESTING = 8;

    // How deep values of indefinite length, or constructed strings, may nest while their ends are found.
    private static final int MAX_BER_DEPTH = 32;

    private Pkcs12Protection() {
    }

    /**
     * Null when {@code pfx} carries a MAC and holds no private key in the clear: every key is in a
     * pkcs8ShroudedKeyBag, or in a safe that is itself encrypted. Otherwise why it doesn't, to be put
     * in an exception; never anything read from the file. Anything copied out of {@code pfx}, which
     * may hold a key in the clear, is zeroed.
     */
    static String unprotected(byte[] pfx) {
        try {
            // PFX ::= SEQUENCE { version, authSafe ContentInfo, macData MacData OPTIONAL }
            var parts = new Reader(pfx, 0, pfx.length).enter(SEQUENCE);
            var version = parts.next(INTEGER);
            if (version.length() != 1 || pfx[version.start()] != 3)
                return "it isn't a version 3 PKCS#12 file";

            var authSafe = parts.enter(SEQUENCE);
            if (parts.isEmpty())
                return "it has no MAC, so its password protects nothing that is checked";
            if (!authSafe.next(OBJECT_IDENTIFIER).equalTo(DATA))
                return "its contents are signed with a key, not protected by a password";
            return withOctets(authSafe, Pkcs12Protection::checkAuthenticatedSafe);
        } catch (Malformed e) {
            return "it isn't a PKCS#12 file";
        }
    }

    // AuthenticatedSafe ::= SEQUENCE OF ContentInfo. Only a plain data ContentInfo is readable
    // without the password; encryptedData and envelopedData are protected.
    private static String checkAuthenticatedSafe(Reader authenticatedSafe) {
        var safes = authenticatedSafe.enter(SEQUENCE);
        while (!safes.isEmpty()) {
            var contentInfo = safes.enter(SEQUENCE);
            if (!contentInfo.next(OBJECT_IDENTIFIER).equalTo(DATA))
                continue;
            var reason = withOctets(contentInfo, contents -> checkSafeContents(contents, 0));
            if (reason != null)
                return reason;
        }
        return null;
    }

    // SafeContents ::= SEQUENCE OF SafeBag; SafeBag ::= SEQUENCE { bagId, [0] EXPLICIT bagValue,
    // attributes }. A safeContentsBag's value is itself a SafeContents, looked in as the outer one
    // is: whether KeyStore honours a key nested there or not, it isn't protected by the password.
    private static String checkSafeContents(Reader safeContents, int depth) {
        var bags = safeContents.enter(SEQUENCE);
        while (!bags.isEmpty()) {
            var bag = bags.enter(SEQUENCE);
            var bagId = bag.next(OBJECT_IDENTIFIER);
            if (bagId.equalTo(KEY_BAG))
                return "it holds a private key in the clear (a keyBag), not encrypted under its password";
            if (!bagId.equalTo(SAFE_CONTENTS_BAG))
                continue;
            if (depth >= MAX_NESTING)
                return "its bags are nested too deeply to check";

            var reason = checkSafeContents(bag.enter(EXPLICIT_0), depth + 1);
            if (reason != null)
                return reason;
        }
        return null;
    }

    private interface Check {
        String apply(Reader contents);
    }

    // The contents of the OCTET STRING inside contentInfo's [0], passed to check: in place when it is
    // primitive, else (BER's constructed form) a copy, zeroed after. Null when there is no content.
    private static String withOctets(Reader contentInfo, Check check) {
        if (contentInfo.isEmpty())
            return null;

        var octets = contentInfo.enter(EXPLICIT_0).next();
        if (octets.tag() == OCTET_STRING)
            return check.apply(octets.contents());
        if (octets.tag() != (OCTET_STRING | CONSTRUCTED))
            throw new Malformed();

        // As long as the encoding it is gathered from, so it never has to grow and leave a copy behind.
        var copy = new byte[octets.length()];
        try {
            var length = gather(octets.contents(), copy, 0, 0);
            return check.apply(new Reader(copy, 0, length));
        } finally {
            ArrayUtility.zeroMemory(copy);
        }
    }

    // Appends the segments of a constructed OCTET STRING to copy at length; the length after them.
    private static int gather(Reader segments, byte[] copy, int length, int depth) {
        if (depth > MAX_BER_DEPTH)
            throw new Malformed();
        while (!segments.isEmpty()) {
            var segment = segments.next();
            if (segment.tag() == OCTET_STRING) {
                System.arraycopy(segment.buffer(), segment.start(), copy, length, segment.length());
                length += segment.length();
            } else if (segment.tag() == (OCTET_STRING | CONSTRUCTED)) {
                length = gather(segment.contents(), copy, length, depth + 1);
            } else {
                throw new Malformed();
            }
        }
        return length;
    }

    private static byte[] bag(int type) {
        return new byte[] {0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, (byte) type};
    }

    /** What was read isn't BER, or isn't the structure expected. */
    private static final class Malformed extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Malformed() {
            super(null, null, false, false);
        }
    }

    /** One value: its tag, and where its contents are in buffer. Not a record: two are never compared, and buffer is shared, not a value. */
    private static final class Value {
        private final byte[] buffer;
        private final int tag;
        private final int start;
        private final int end;

        Value(byte[] buffer, int tag, int start, int end) {
            this.buffer = buffer;
            this.tag = tag;
            this.start = start;
            this.end = end;
        }

        byte[] buffer() {
            return buffer;
        }

        int tag() {
            return tag;
        }

        int start() {
            return start;
        }

        int length() {
            return end - start;
        }

        Reader contents() {
            return new Reader(buffer, start, end);
        }

        boolean equalTo(byte[] expected) {
            return Arrays.equals(buffer, start, end, expected, 0, expected.length);
        }
    }

    /** Reads the BER values in buffer[position, end), one after another, in place. */
    private static final class Reader {
        private final byte[] buffer;
        private final int end;
        private int position;

        Reader(byte[] buffer, int start, int end) {
            this.buffer = buffer;
            this.position = start;
            this.end = end;
        }

        boolean isEmpty() {
            return position >= end;
        }

        /** The contents of the next value, which must have {@code tag}. */
        Reader enter(int tag) {
            return next(tag).contents();
        }

        Value next(int tag) {
            var value = next();
            if (value.tag() != tag)
                throw new Malformed();
            return value;
        }

        Value next() {
            return nested(0);
        }

        private Value nested(int depth) {
            if (depth > MAX_BER_DEPTH)
                throw new Malformed();
            var tag = octet();
            if ((tag & 0x1F) == 0x1F)
                throw new Malformed(); // a multi-byte tag: PKCS#12 has none
            var length = octet();
            if (length == 0x80)
                return indefinite(tag, depth);
            if (length > 0x80) {
                var count = length - 0x80;
                long value = 0;
                for (var i = 0; i < count; i++) {
                    value = value << 8 | octet();
                    if (value > buffer.length)
                        throw new Malformed();
                }
                length = (int) value;
            }
            if (length > end - position)
                throw new Malformed();
            var start = position;
            position += length;
            return new Value(buffer, tag, start, position);
        }

        // Of indefinite length: the values up to the end-of-contents octets, 00 00.
        private Value indefinite(int tag, int depth) {
            if ((tag & CONSTRUCTED) == 0)
                throw new Malformed();
            var start = position;
            while (true) {
                if (end - position < 2)
                    throw new Malformed();
                if (buffer[position] == 0 && buffer[position + 1] == 0) {
                    var value = new Value(buffer, tag, start, position);
                    position += 2;
                    return value;
                }
                nested(depth + 1);
            }
        }

        private int octet() {
            if (position >= end)
                throw new Malformed();
            return buffer[position++] & 0xFF;
        }
    }
}
