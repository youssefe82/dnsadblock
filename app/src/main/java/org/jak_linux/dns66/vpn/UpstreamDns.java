/* Copyright (C) 2016-2019 Software Freedom Conservancy (author: Julian Andres Klode) <jak@jak-linux.org>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * Contributions shall also be provided under any later versions of the
 * GPL.
 */
package org.jak_linux.dns66.vpn;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * Picks real resolvers out of what the system reports. The virtual DNS addresses
 * this app installs (documentation prefixes and the IPv4 fallback subnet) must
 * never be used as an upstream, or queries loop back into the tunnel.
 */
final class UpstreamDns {

    private UpstreamDns() {
    }

    static boolean isVirtualDns(InetAddress address) {
        if (address == null) {
            return false;
        }
        byte[] raw = address.getAddress();
        if (raw.length == 4) {
            int b0 = raw[0] & 0xff;
            int b1 = raw[1] & 0xff;
            int b2 = raw[2] & 0xff;
            if (b0 == 192 && b1 == 0 && b2 == 2) {
                return true;
            }
            if (b0 == 198 && b1 == 51 && b2 == 100) {
                return true;
            }
            if (b0 == 203 && b1 == 0 && b2 == 113) {
                return true;
            }
            if (b0 == 192 && b1 == 168 && b2 == 50) {
                return true;
            }
            return false;
        }
        if (raw.length == 16) {
            return (raw[0] & 0xff) == 0x20
                    && (raw[1] & 0xff) == 0x01
                    && (raw[2] & 0xff) == 0x0d
                    && (raw[3] & 0xff) == 0xb8;
        }
        return false;
    }

    static List<InetAddress> select(Iterable<InetAddress> candidates) {
        List<InetAddress> out = new ArrayList<>();
        if (candidates == null) {
            return out;
        }
        for (InetAddress address : candidates) {
            if (address == null || address.isAnyLocalAddress() || address.isLoopbackAddress()) {
                continue;
            }
            if (isVirtualDns(address)) {
                continue;
            }
            if (!out.contains(address)) {
                out.add(address);
            }
        }
        return out;
    }
}
