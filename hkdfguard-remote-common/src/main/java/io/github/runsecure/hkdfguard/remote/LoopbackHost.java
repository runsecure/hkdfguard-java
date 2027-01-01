package io.github.runsecure.hkdfguard.remote;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/** Decides which hosts plain http may be sent to. */
public final class LoopbackHost {
    private static final Pattern IPV4_LITERAL = Pattern.compile("[0-9]{1,3}(\\.[0-9]{1,3}){3}");

    private LoopbackHost() {
    }

    /**
     * Whether host is an IP literal on the loopback network: 127.0.0.0/8, or ::1 in brackets as a URI
     * writes it. Only literals are parsed, so no name is ever resolved - and none is loopback, not
     * even "localhost": what a name resolves to is decided when the connection is made, by a hosts
     * file and resolver this check has no say over.
     */
    public static boolean isLiteral(String host) {
        if (host == null)
            return false;
        if (host.startsWith("[")) {
            // A zone ("%lo0") names an interface, which a loopback address has no use for.
            if (!host.endsWith("]") || host.indexOf('%') >= 0)
                return false;
        } else if (!isIpv4Literal(host)) {
            return false;
        }

        try {
            return InetAddress.getByName(host).isLoopbackAddress();
        } catch (UnknownHostException e) {
            return false;
        }
    }

    // Whether host is four decimal numbers of 0-255, which is all InetAddress parses without
    // resolving: "256.0.0.1" would be looked up as a name.
    private static boolean isIpv4Literal(String host) {
        if (!IPV4_LITERAL.matcher(host).matches())
            return false;
        for (var part : host.split("\\."))
            if (Integer.parseInt(part) > 255)
                return false;
        return true;
    }
}
