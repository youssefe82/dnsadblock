package org.jak_linux.dns66.db;

import android.content.Context;
import android.util.Log;

import org.jak_linux.dns66.Configuration;
import org.jak_linux.dns66.FileHelper;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

import java.io.ByteArrayInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.io.StringReader;
import java.nio.CharBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.when;

public class RuleDatabaseTest {

    @Before
    public void setUp() {
    }

    @Test
    public void testGetInstance() throws Exception {
        RuleDatabase instance = RuleDatabase.getInstance();

        assertNotNull(instance);
        assertTrue(instance.isEmpty());
        assertFalse(instance.isBlocked("example.com"));
    }

    @Test
    public void testParseLine() throws Exception {
        // Standard format lines
        assertEquals("example.com", onlyHost("0.0.0.0 example.com"));
        assertEquals("example.com", onlyHost("127.0.0.1 example.com"));
        assertEquals("example.com", onlyHost("::1 example.com"));
        assertEquals("example.com", onlyHost("example.com"));
        // Comments
        assertEquals("example.com", onlyHost("example.com # foo"));
        assertEquals("example.com", onlyHost("0.0.0.0 example.com # foo"));
        assertEquals("example.com", onlyHost("::1 example.com # foo"));
        // Check lower casing
        assertEquals("example.com", onlyHost("example.cOm"));
        assertEquals("example.com", onlyHost("127.0.0.1 example.cOm"));
        assertEquals("example.com", onlyHost("::1 example.cOm"));
        // Leading and trailing space
        assertEquals("example.com", onlyHost(" 127.0.0.1 example.com"));
        assertEquals("127.0.0.1.example.com", onlyHost("127.0.0.1.example.com "));
        assertNull(onlyHost("::1.example.com "));
        assertEquals("0.0.0.0.example.com", onlyHost("0.0.0.0.example.com "));
        assertEquals("example.com", onlyHost("127.0.0.1 example.com "));
        assertEquals("example.com", onlyHost("127.0.0.1 example.com\t"));
        assertEquals("example.com", onlyHost("127.0.0.1   example.com "));
        assertEquals("example.com", onlyHost("127.0.0.1\t example.com "));
        assertEquals("example.com", onlyHost("::1\t example.com "));
        // Invalid lines
        assertNull(onlyHost("127.0.0.1 "));
        assertNull(onlyHost("127.0.0.1"));
        assertNull(onlyHost("0.0.0.0"));
        assertNull(onlyHost("0.0.0.0 "));
        assertNull(onlyHost("::1 "));
        assertNull(onlyHost("::1"));
        assertNull(onlyHost("invalid example.com"));
        assertNull(onlyHost("invalid\texample.com"));
        assertNull(onlyHost("invalid long line"));
        assertNull(onlyHost("# comment line"));
        assertNull(onlyHost(""));
        assertNull(onlyHost("\t"));
        assertNull(onlyHost(" "));
        assertEquals(Arrays.asList("a.example", "b.example"), RuleDatabase.parseLine("0.0.0.0 a.example b.example"));
        assertEquals("xn--mnchen-3ya.de", onlyHost("0.0.0.0 münchen.de"));
        assertEquals("ads.example", onlyHost("||ads.example^"));
        assertEquals("ads.example", onlyHost("||ads.example^$third-party"));
        assertNull(onlyHost("! comment"));
        assertNull(onlyHost("@@||ads.example^"));
        assertNull(onlyHost("[Adblock Plus 2.0]"));
    }

    @Test
    public void testActiveListSamples() throws Exception {
        RuleDatabase db = new RuleDatabase();
        db.nextBlockedHosts = db.blockedHosts.get();
        Configuration.Item item = new Configuration.Item();
        item.state = Configuration.Item.STATE_DENY;
        item.location = "samples";
        String samples = ""
                + "# Title: StevenBlack/hosts\n"
                + "127.0.0.1 localhost\n"
                + "127.0.0.1 localhost.localdomain\n"
                + "127.0.0.1 local\n"
                + "255.255.255.255 broadcasthost\n"
                + "::1 localhost\n"
                + "::1 ip6-localhost\n"
                + "::1 ip6-loopback\n"
                + "fe80::1%lo0 localhost\n"
                + "ff00::0 ip6-localnet\n"
                + "0.0.0.0 0.0.0.0\n"
                + "0.0.0.0 ad-assets.futurecdn.net\n"
                + "\n"
                + "# AdAway default blocklist\n"
                + "127.0.0.1  localhost\n"
                + "::1  localhost\n"
                + "127.0.0.1 analytics.163.com\n"
                + "127.0.0.1 api4.1mobile.com\n"
                + "\n"
                + "# Peter Lowe\n"
                + "127.0.0.1 1-1ads.com\n"
                + "127.0.0.1 101com.com\n";
        assertTrue(db.loadReader(item, new StringReader(samples)));

        assertFalse(db.isBlocked("localhost"));
        assertFalse(db.isBlocked("localhost.localdomain"));
        assertFalse(db.isBlocked("local"));
        assertFalse(db.isBlocked("broadcasthost"));
        assertFalse(db.isBlocked("ip6-localhost"));
        assertFalse(db.isBlocked("0.0.0.0"));
        assertTrue(db.isBlocked("ad-assets.futurecdn.net"));
        assertTrue(db.isBlocked("analytics.163.com"));
        assertTrue(db.isBlocked("api4.1mobile.com"));
        assertTrue(db.isBlocked("1-1ads.com"));
        assertTrue(db.isBlocked("101com.com"));
        assertTrue(db.isBlocked("cdn.ad-assets.futurecdn.net"));
        assertFalse(db.isBlocked("futurecdn.net"));
        assertFalse(db.isBlocked("not-ad-assets.futurecdn.net"));
    }

    @Test
    public void testFigaroTaggerParents() throws Exception {
        // StevenBlack, AdAway, and Peter Lowe all list tagger.opecloud.com.
        // They do not list utiq.lefigaro.fr or effinity.partner.lefigaro.fr.
        RuleDatabase db = new RuleDatabase();
        db.nextBlockedHosts = db.blockedHosts.get();
        Configuration.Item item = new Configuration.Item();
        item.state = Configuration.Item.STATE_DENY;
        item.location = "tagger";
        assertTrue(db.loadReader(item, new StringReader(""
                + "0.0.0.0 tagger.opecloud.com\n"
                + "127.0.0.1 tagger.opecloud.com\n"
                + "127.0.0.1 tracking.effinity.fr\n")));
        assertTrue(db.isBlocked("tagger.opecloud.com"));
        assertTrue(db.isBlocked("lefigaro.tagger.opecloud.com"));
        assertTrue(db.isBlocked("lefigaro.dcapi.tagger.opecloud.com"));
        assertTrue(db.isBlocked("tracking.effinity.fr"));
        assertFalse(db.isBlocked("utiq.lefigaro.fr"));
        assertFalse(db.isBlocked("effinity.partner.lefigaro.fr"));
        assertFalse(db.isBlocked("lefigaro.fr"));
    }

    @Test
    public void testParentDomainDoesNotMatchPublicSuffix() throws Exception {
        RuleDatabase db = new RuleDatabase();
        db.nextBlockedHosts = db.blockedHosts.get();
        Configuration.Item item = new Configuration.Item();
        item.state = Configuration.Item.STATE_DENY;
        item.location = "suffix";
        assertTrue(db.loadReader(item, new StringReader("com\nexample.com\n")));
        assertTrue(db.isBlocked("com"));
        assertTrue(db.isBlocked("example.com"));
        assertTrue(db.isBlocked("a.b.example.com"));
        assertFalse(db.isBlocked("other.com"));
        assertFalse(db.isBlocked("example.com.evil.net"));
    }

    private static String onlyHost(String line) {
        List<String> hosts = RuleDatabase.parseLine(line);
        if (hosts.isEmpty()) {
            return null;
        }
        assertEquals(line, 1, hosts.size());
        return hosts.get(0);
    }

    @Test
    public void testLoadReader() throws Exception {
        RuleDatabase db = new RuleDatabase();
        db.nextBlockedHosts = db.blockedHosts.get();

        Configuration.Item item = new Configuration.Item();

        item.location = "<some random file>";
        item.state = Configuration.Item.STATE_IGNORE;

        // Ignore. Does nothing
        assertTrue(db.loadReader(item, new StringReader("example.com")));
        assertTrue(db.isEmpty());
        assertFalse(db.isBlocked("example.com"));

        // Deny, the host should be blocked now.
        item.state = Configuration.Item.STATE_DENY;
        assertTrue(db.loadReader(item, new StringReader("example.com")));
        assertFalse(db.isEmpty());
        assertTrue(db.isBlocked("example.com"));

        // Reallow again, the entry should disappear.
        item.state = Configuration.Item.STATE_ALLOW;
        assertTrue(db.loadReader(item, new StringReader("example.com")));
        assertTrue(db.isEmpty());
        assertFalse(db.isBlocked("example.com"));

        // Check multiple lines
        item.state = Configuration.Item.STATE_DENY;
        assertFalse(db.isBlocked("example.com"));
        assertFalse(db.isBlocked("foo.com"));
        assertTrue(db.loadReader(item, new StringReader("example.com\n127.0.0.1 foo.com")));
        assertFalse(db.isEmpty());
        assertTrue(db.isBlocked("example.com"));
        assertTrue(db.isBlocked("foo.com"));

        // Interrupted test
        Thread.currentThread().interrupt();
        try {
            db.loadReader(item, new StringReader("example.com"));
            fail("Interrupted thread did not cause reader to be interrupted");
        } catch (InterruptedException e) {

        }

        // Test with an invalid line before a valid one.
        item.state = Configuration.Item.STATE_DENY;
        assertTrue(db.loadReader(item, new StringReader("invalid line\notherhost.com")));
        assertTrue(db.isBlocked("otherhost.com"));

        // Allow again
        item.state = Configuration.Item.STATE_ALLOW;
        assertTrue(db.loadReader(item, new StringReader("invalid line\notherhost.com")));
        assertFalse(db.isBlocked("otherhost.com"));

        // Reader can't read, we are aborting.
        Reader reader = Mockito.mock(Reader.class);
        doThrow(new IOException()).when(reader).read((char[]) any());
        doThrow(new IOException()).when(reader).read((char[]) any(), anyInt(), anyInt());
        doThrow(new IOException()).when(reader).read(any(CharBuffer.class));

        assertFalse(db.loadReader(item, reader));
    }

    @Test
    public void testInitialize_host() throws Exception {
        RuleDatabase ruleDatabase = spy(new RuleDatabase());

        Configuration.Item item = new Configuration.Item();

        item.location = "ahost.com";
        item.state = Configuration.Item.STATE_DENY;

        Configuration configuration = new Configuration();
        configuration.hosts = new Configuration.Hosts();
        configuration.hosts.enabled = true;
        configuration.hosts.items = new ArrayList<>();
        configuration.hosts.items.add(item);

        Context context = mock(Context.class);
        try (MockedStatic<FileHelper> files = Mockito.mockStatic(FileHelper.class)) {
            files.when(() -> FileHelper.loadCurrentSettings(context)).thenReturn(configuration);
            files.when(() -> FileHelper.openItemFile(context, item)).thenReturn(null);
            ruleDatabase.initialize(context);

            assertTrue(ruleDatabase.isBlocked("ahost.com"));

            configuration.hosts.enabled = false;

            ruleDatabase.initialize(context);

            assertFalse(ruleDatabase.isBlocked("ahost.com"));
            assertTrue(ruleDatabase.isEmpty());
        }
    }

    @Test
    public void testInitialize_disabled() throws Exception {
        RuleDatabase ruleDatabase = spy(new RuleDatabase());

        Configuration.Item item = new Configuration.Item();

        item.location = "ahost.com";
        item.state = Configuration.Item.STATE_DENY;

        Configuration configuration = new Configuration();
        configuration.hosts = new Configuration.Hosts();
        configuration.hosts.enabled = false;
        configuration.hosts.items = new ArrayList<>();
        configuration.hosts.items.add(item);

        Context context = mock(Context.class);
        try (MockedStatic<FileHelper> files = Mockito.mockStatic(FileHelper.class)) {
            files.when(() -> FileHelper.loadCurrentSettings(context)).thenReturn(configuration);
            files.when(() -> FileHelper.openItemFile(context, item)).thenReturn(null);
            ruleDatabase.initialize(context);

            assertFalse(ruleDatabase.isBlocked("ahost.com"));
            assertTrue(ruleDatabase.isEmpty());
        }
    }

    @Test
    public void testInitialize_file() throws Exception {
        RuleDatabase ruleDatabase = spy(new RuleDatabase());

        Configuration.Item item = new Configuration.Item();

        item.location = "protocol://some-weird-file-uri";
        item.state = Configuration.Item.STATE_DENY;

        Configuration configuration = new Configuration();
        configuration.hosts = new Configuration.Hosts();
        configuration.hosts.enabled = true;
        configuration.hosts.items = new ArrayList<>();
        configuration.hosts.items.add(item);

        Context context = mock(Context.class);
        try (MockedStatic<FileHelper> files = Mockito.mockStatic(FileHelper.class)) {
            files.when(() -> FileHelper.loadCurrentSettings(context)).thenReturn(configuration);
            files.when(() -> FileHelper.openItemFile(context, item)).thenReturn(new InputStreamReader(new ByteArrayInputStream("example.com".getBytes("utf-8"))));
            ruleDatabase.initialize(context);

            assertTrue(ruleDatabase.isBlocked("example.com"));

            item.state = Configuration.Item.STATE_IGNORE;

            ruleDatabase.initialize(context);

            assertTrue(ruleDatabase.isEmpty());
        }
    }

    @Test
    public void testInitialize_fileNotFound() throws Exception {
        RuleDatabase ruleDatabase = spy(new RuleDatabase());

        Configuration.Item item = new Configuration.Item();

        item.location = "protocol://some-weird-file-uri";
        item.state = Configuration.Item.STATE_DENY;

        Configuration configuration = new Configuration();
        configuration.hosts = new Configuration.Hosts();
        configuration.hosts.enabled = true;
        configuration.hosts.items = new ArrayList<>();
        configuration.hosts.items.add(item);

        Context context = mock(Context.class);
        try (MockedStatic<FileHelper> files = Mockito.mockStatic(FileHelper.class)) {
            files.when(() -> FileHelper.loadCurrentSettings(context)).thenReturn(configuration);
            files.when(() -> FileHelper.openItemFile(context, item)).thenThrow(new FileNotFoundException("foobar"));
            ruleDatabase.initialize(context);
            assertTrue(ruleDatabase.isEmpty());
        }
    }

    public static class FooException extends RuntimeException {
    }
}