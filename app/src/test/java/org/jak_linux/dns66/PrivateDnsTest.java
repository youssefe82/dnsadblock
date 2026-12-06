package org.jak_linux.dns66;

import android.net.LinkProperties;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class PrivateDnsTest {

    @Test
    public void testResolve() {
        assertEquals(PrivateDns.Mode.OFF, PrivateDns.resolve(null, null, null, null));
        assertEquals(PrivateDns.Mode.OFF, PrivateDns.resolve(false, null, "off", null));
        assertEquals(PrivateDns.Mode.OFF, PrivateDns.resolve(false, "  ", "hostname", "  "));

        assertEquals(PrivateDns.Mode.OPPORTUNISTIC, PrivateDns.resolve(true, null, null, null));
        assertEquals(PrivateDns.Mode.OPPORTUNISTIC, PrivateDns.resolve(true, "", "off", null));
        assertEquals(PrivateDns.Mode.OPPORTUNISTIC, PrivateDns.resolve(false, null, "opportunistic", null));

        assertEquals(PrivateDns.Mode.STRICT, PrivateDns.resolve(true, "dns.google", null, null));
        assertEquals(PrivateDns.Mode.STRICT, PrivateDns.resolve(false, "dns.google", "off", null));
        assertEquals(PrivateDns.Mode.STRICT, PrivateDns.resolve(null, null, "hostname", "one.one.one.one"));
        assertEquals(PrivateDns.Mode.STRICT, PrivateDns.resolve(true, null, " Hostname ", " dns.quad9.net "));
    }

    @Test
    public void testFromLinkUsesServerName() {
        LinkProperties strict = mock(LinkProperties.class);
        when(strict.isPrivateDnsActive()).thenReturn(true);
        when(strict.getPrivateDnsServerName()).thenReturn("dns.google");
        assertEquals(PrivateDns.Mode.STRICT, PrivateDns.fromLink(strict, "off", null));

        LinkProperties automatic = mock(LinkProperties.class);
        when(automatic.isPrivateDnsActive()).thenReturn(true);
        when(automatic.getPrivateDnsServerName()).thenReturn(null);
        assertEquals(PrivateDns.Mode.OPPORTUNISTIC, PrivateDns.fromLink(automatic, null, null));

        LinkProperties off = mock(LinkProperties.class);
        when(off.isPrivateDnsActive()).thenReturn(false);
        when(off.getPrivateDnsServerName()).thenReturn(null);
        assertEquals(PrivateDns.Mode.OFF, PrivateDns.fromLink(off, "off", null));
        assertEquals(PrivateDns.Mode.STRICT, PrivateDns.fromLink(off, "hostname", "dns.adguard-dns.com"));
    }
}
