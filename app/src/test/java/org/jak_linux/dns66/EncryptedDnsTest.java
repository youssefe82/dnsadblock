package org.jak_linux.dns66;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class EncryptedDnsTest {

    @Test
    public void testKnownResolversAndSubdomains() {
        assertTrue(EncryptedDns.isResolverHost("dns.google"));
        assertTrue(EncryptedDns.isResolverHost("dns.google.com"));
        assertTrue(EncryptedDns.isResolverHost("dns64.dns.google"));
        assertTrue(EncryptedDns.isResolverHost("cloudflare-dns.com"));
        assertTrue(EncryptedDns.isResolverHost("mozilla.cloudflare-dns.com"));
        assertTrue(EncryptedDns.isResolverHost("chrome.cloudflare-dns.com"));
        assertTrue(EncryptedDns.isResolverHost("one.one.one.one"));
        assertTrue(EncryptedDns.isResolverHost("dns.quad9.net"));
        assertTrue(EncryptedDns.isResolverHost("doh.opendns.com"));
        assertTrue(EncryptedDns.isResolverHost("dns.nextdns.io"));
        assertTrue(EncryptedDns.isResolverHost("abc.dns.nextdns.io"));
        assertTrue(EncryptedDns.isResolverHost("dns.adguard-dns.com"));
        assertTrue(EncryptedDns.isResolverHost("use-application-dns.net"));
        assertTrue(EncryptedDns.isResolverHost("DNS.GOOGLE."));

        assertFalse(EncryptedDns.isResolverHost("example.com"));
        assertFalse(EncryptedDns.isResolverHost("google.com"));
        assertFalse(EncryptedDns.isResolverHost("notdns.google.com"));
        assertFalse(EncryptedDns.isResolverHost("lefigaro.fr"));
        assertFalse(EncryptedDns.isResolverHost(null));
    }

    @Test
    public void testSetting() {
        boolean previous = EncryptedDns.enabled();
        try {
            EncryptedDns.setEnabled(false);
            assertFalse(EncryptedDns.shouldBlock("dns.google"));
            EncryptedDns.setEnabled(true);
            assertTrue(EncryptedDns.shouldBlock("dns.google"));
            assertFalse(EncryptedDns.shouldBlock("example.com"));
        } finally {
            EncryptedDns.setEnabled(previous);
        }
    }
}
