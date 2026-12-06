package org.jak_linux.dns66.vpn;

import org.junit.Test;

import java.net.InetAddress;
import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class UpstreamDnsTest {

    @Test
    public void testDropsVirtualAndLoopback() throws Exception {
        InetAddress real = InetAddress.getByName("8.8.8.8");
        InetAddress real6 = InetAddress.getByName("2001:4860:4860::8888");
        InetAddress doc4 = InetAddress.getByName("192.0.2.2");
        InetAddress doc6 = InetAddress.getByName("2001:db8::2");
        InetAddress fallback = InetAddress.getByName("192.168.50.2");
        InetAddress testNet2 = InetAddress.getByName("198.51.100.2");
        InetAddress testNet3 = InetAddress.getByName("203.0.113.2");

        assertTrue(UpstreamDns.isVirtualDns(doc4));
        assertTrue(UpstreamDns.isVirtualDns(doc6));
        assertTrue(UpstreamDns.isVirtualDns(fallback));
        assertTrue(UpstreamDns.isVirtualDns(testNet2));
        assertTrue(UpstreamDns.isVirtualDns(testNet3));
        assertFalse(UpstreamDns.isVirtualDns(real));
        assertFalse(UpstreamDns.isVirtualDns(real6));

        assertEquals(Arrays.asList(real, real6), UpstreamDns.select(Arrays.asList(
                InetAddress.getByName("127.0.0.1"),
                doc4,
                real,
                real,
                InetAddress.getByName("::1"),
                doc6,
                fallback,
                real6
        )));
        assertEquals(Collections.emptyList(), UpstreamDns.select(null));
    }
}
