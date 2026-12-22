package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import java.util.ArrayList;
import java.util.LinkedHashMap;

/** Just enough JSON for test data: objects, arrays, strings, integers, booleans. */
final class MiniJson {
    private final String text;
    private int at;

    MiniJson(String text) {
        this.text = text;
    }

    Object value() {
        skipSpace();
        var c = text.charAt(at);
        if (c == '{') {
            var map = new LinkedHashMap<String, Object>();
            at++;
            skipSpace();
            if (text.charAt(at) == '}') {
                at++;
                return map;
            }
            do {
                skipSpace();
                var key = string();
                skipSpace();
                expect(':');
                map.put(key, value());
                skipSpace();
            } while (text.charAt(at++) == ',');
            if (text.charAt(at - 1) != '}')
                throw new IllegalStateException("Expected '}' at " + (at - 1));
            return map;
        }
        if (c == '[') {
            var list = new ArrayList<Object>();
            at++;
            skipSpace();
            if (text.charAt(at) == ']') {
                at++;
                return list;
            }
            do {
                list.add(value());
                skipSpace();
            } while (text.charAt(at++) == ',');
            if (text.charAt(at - 1) != ']')
                throw new IllegalStateException("Expected ']' at " + (at - 1));
            return list;
        }
        if (c == '"')
            return string();
        if (text.startsWith("true", at)) {
            at += 4;
            return true;
        }
        if (text.startsWith("false", at)) {
            at += 5;
            return false;
        }
        var start = at;
        while (at < text.length() && (text.charAt(at) == '-' || Character.isDigit(text.charAt(at))))
            at++;
        return Integer.parseInt(text.substring(start, at));
    }

    private String string() {
        expect('"');
        var out = new StringBuilder();
        while (true) {
            var c = text.charAt(at++);
            if (c == '"')
                return out.toString();
            if (c != '\\') {
                out.append(c);
                continue;
            }
            var e = text.charAt(at++);
            switch (e) {
                case 'u' -> {
                    out.append((char) Integer.parseInt(text.substring(at, at + 4), 16));
                    at += 4;
                }
                case 'n' -> out.append('\n');
                case 't' -> out.append('\t');
                case 'r' -> out.append('\r');
                case 'b' -> out.append('\b');
                case 'f' -> out.append('\f');
                default -> out.append(e);
            }
        }
    }

    private void expect(char c) {
        if (text.charAt(at++) != c)
            throw new IllegalStateException("Expected '" + c + "' at " + (at - 1));
    }

    private void skipSpace() {
        while (at < text.length() && Character.isWhitespace(text.charAt(at)))
            at++;
    }
}
