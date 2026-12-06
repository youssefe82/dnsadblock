package org.jak_linux.dns66.vpn;

import android.content.Context;
import android.util.Log;

import org.jak_linux.dns66.Configuration;
import org.jak_linux.dns66.EncryptedDns;
import org.jak_linux.dns66.db.RuleDatabase;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;
import org.pcap4j.packet.IpPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV4Rfc791Tos;
import org.pcap4j.packet.IpV6Packet;
import org.pcap4j.packet.IpV6SimpleFlowLabel;
import org.pcap4j.packet.IpV6SimpleTrafficClass;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.pcap4j.packet.UnknownPacket;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.packet.namednumber.TcpPort;
import org.pcap4j.packet.namednumber.UdpPort;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.SOARecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.TXTRecord;

import java.net.DatagramPacket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;

import static org.junit.Assert.*;
import static org.xbill.DNS.Rcode.NOERROR;
import static org.xbill.DNS.Rcode.NXDOMAIN;

/**
 * Various tests for the core DNS packet proxying code.
 */
// TODO: 19/03/17 Check for correct point of error
public class DnsPacketProxyTest {
    private MockEventLoop mockEventLoop;
    private DnsPacketProxy dnsPacketProxy;
    private RuleDatabase ruleDatabase;

    @Before
    public void setUp() throws NoSuchFieldException, IllegalAccessException {
        mockEventLoop = new MockEventLoop();
        ruleDatabase = Mockito.mock(RuleDatabase.class);
        dnsPacketProxy = new DnsPacketProxy(mockEventLoop, ruleDatabase);

        Configuration.Item item = new Configuration.Item();
        item.location = "blocked.example.com";
        item.state = Configuration.Item.STATE_DENY;

        Mockito.when(ruleDatabase.isBlocked("blocked.example.com")).thenReturn(true);
        EncryptedDns.setEnabled(true);
    }

    public void tinySetUp() {
        mockEventLoop.lastOutgoing = null;
        mockEventLoop.lastResponse = null;
        dnsPacketProxy.upstreamDnsServers.clear();
    }

    @Test
    public void testInitialize() throws Exception {
        ArrayList<InetAddress> dnsServers = new ArrayList<>();
        dnsPacketProxy = new DnsPacketProxy(mockEventLoop, Mockito.mock(RuleDatabase.class));
        dnsPacketProxy.initialize(Mockito.mock(Context.class), dnsServers);
        assertSame(dnsServers, dnsPacketProxy.upstreamDnsServers);
    }

    @Test
    public void testHandleDnsRequestNotIpPacket() throws Exception {
        dnsPacketProxy.handleDnsRequest(new byte[]{'f', 'o', 'o'});
        assertNull(mockEventLoop.lastOutgoing);
        assertNull(mockEventLoop.lastResponse);
    }

    @Test
    public void testHandleDnsRequestNotUdpPacket() throws Exception {
        TcpPacket.Builder payLoadBuilder = new TcpPacket.Builder()
                .srcPort(TcpPort.HTTP)
                .dstPort(TcpPort.HTTP)
                .srcAddr(InetAddress.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr(InetAddress.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(
                        new UnknownPacket.Builder()
                                .rawData(new byte[0])
                );

        IpPacket ipOutPacket = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.UDP)
                .srcAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(payLoadBuilder)
                .build();

        dnsPacketProxy.handleDnsRequest(ipOutPacket.getRawData());
        assertNull(mockEventLoop.lastOutgoing);
        assertNull(mockEventLoop.lastResponse);
    }

    @Test
    public void testHandleDnsRequestNotDnsPacket() throws Exception {
        UdpPacket.Builder payLoadBuilder = new UdpPacket.Builder()
                .srcPort(UdpPort.HTTP)
                .dstPort(UdpPort.HTTP)
                .srcAddr(InetAddress.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr(InetAddress.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(
                        new UnknownPacket.Builder()
                                .rawData(new byte[]{1, 2, 3, 4, 5})
                );

        IpPacket ipOutPacket = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.UDP)
                .srcAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(payLoadBuilder)
                .build();

        dnsPacketProxy.handleDnsRequest(ipOutPacket.getRawData());
        assertNull(mockEventLoop.lastOutgoing);
        assertNull(mockEventLoop.lastResponse);
    }

    @Test
    public void testHandleDnsRequestEmptyPacket() throws Exception {
        UdpPacket.Builder payLoadBuilder = new UdpPacket.Builder()
                .srcPort(UdpPort.DOMAIN)
                .dstPort(UdpPort.DOMAIN)
                .srcAddr(InetAddress.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr(InetAddress.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(
                        new UnknownPacket.Builder()
                                .rawData(new byte[0])
                );

        IpPacket ipOutPacket = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.UDP)
                .srcAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(payLoadBuilder)
                .build();

        dnsPacketProxy.handleDnsRequest(ipOutPacket.getRawData());

        assertNotNull(mockEventLoop.lastOutgoing);
        assertEquals(0, mockEventLoop.lastOutgoing.getLength());
        assertEquals(Inet4Address.getByAddress(new byte[]{8, 8, 8, 8}), mockEventLoop.lastOutgoing.getAddress());

        assertNull(mockEventLoop.lastResponse);

        // Check the same thing with one upstream DNS server configured.
        tinySetUp();
        dnsPacketProxy.upstreamDnsServers.add(Inet4Address.getByAddress(new byte[]{1, 1, 1, 2}));
        dnsPacketProxy.handleDnsRequest(ipOutPacket.getRawData());

        assertNull(mockEventLoop.lastOutgoing);
        assertNull(mockEventLoop.lastResponse);

        // Check the same thing with enough upstream DNS servers configured.
        tinySetUp();
        for (byte i = 2; i < 9; i++)
            dnsPacketProxy.upstreamDnsServers.add(Inet4Address.getByAddress(new byte[]{1, 1, 1, i}));
        dnsPacketProxy.handleDnsRequest(ipOutPacket.getRawData());

        assertNotNull(mockEventLoop.lastOutgoing);
        assertEquals(0, mockEventLoop.lastOutgoing.getLength());
        assertEquals(Inet4Address.getByAddress(new byte[]{1, 1, 1, 8}), mockEventLoop.lastOutgoing.getAddress());
        assertNull(mockEventLoop.lastResponse);

        // A packet addressed at the virtual resolver must not be forwarded to itself.
        tinySetUp();
        IpPacket virtualDest = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.UDP)
                .srcAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{10, 0, 0, 2}))
                .dstAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{(byte) 192, 0, 2, 2}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(new UdpPacket.Builder()
                        .srcPort(UdpPort.DOMAIN)
                        .dstPort(UdpPort.DOMAIN)
                        .srcAddr(InetAddress.getByAddress(new byte[]{10, 0, 0, 2}))
                        .dstAddr(InetAddress.getByAddress(new byte[]{(byte) 192, 0, 2, 2}))
                        .correctChecksumAtBuild(true)
                        .correctLengthAtBuild(true)
                        .payloadBuilder(new UnknownPacket.Builder().rawData(new byte[0])))
                .build();
        dnsPacketProxy.handleDnsRequest(virtualDest.getRawData());
        assertNull(mockEventLoop.lastOutgoing);
    }

    @Test
    public void testDnsQuery() throws Exception {
        Message message = Message.newQuery(new ARecord(new Name("notblocked.example.com."),
                0x01,
                3600,
                Inet4Address.getByAddress(new byte[]{0, 0, 0, 0})
        ));

        UdpPacket.Builder payLoadBuilder = new UdpPacket.Builder()
                .srcPort(UdpPort.DOMAIN)
                .dstPort(UdpPort.DOMAIN)
                .srcAddr(InetAddress.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr(InetAddress.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(
                        new UnknownPacket.Builder()
                                .rawData(message.toWire())
                );

        IpPacket ipOutPacket = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.UDP)
                .srcAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(payLoadBuilder)
                .build();

        dnsPacketProxy.handleDnsRequest(ipOutPacket.getRawData());

        assertNull(mockEventLoop.lastResponse);
        assertNotNull(mockEventLoop.lastOutgoing);
        assertEquals(Inet4Address.getByAddress(new byte[]{8, 8, 8, 8}), mockEventLoop.lastOutgoing.getAddress());
    }

    @Test
    public void testNoQueryDnsQuery() throws Exception {
        Message message = new Message();

        UdpPacket.Builder payLoadBuilder = new UdpPacket.Builder()
                .srcPort(UdpPort.DOMAIN)
                .dstPort(UdpPort.DOMAIN)
                .srcAddr(InetAddress.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr(InetAddress.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(
                        new UnknownPacket.Builder()
                                .rawData(message.toWire())
                );

        IpPacket ipOutPacket = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.UDP)
                .srcAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(payLoadBuilder)
                .build();

        dnsPacketProxy.handleDnsRequest(ipOutPacket.getRawData());

        assertNull(mockEventLoop.lastResponse);
        assertNull(mockEventLoop.lastOutgoing);
        dnsPacketProxy.handleDnsRequest(ipOutPacket.getRawData());
    }

    @Test
    public void testBlockedDnsQuery() throws Exception {
        Message message = Message.newQuery(new ARecord(new Name("blocked.example.com."),
                0x01,
                3600,
                Inet4Address.getByAddress(new byte[]{0, 0, 0, 0})
        ));

        UdpPacket.Builder payLoadBuilder = new UdpPacket.Builder()
                .srcPort(UdpPort.DOMAIN)
                .dstPort(UdpPort.DOMAIN)
                .srcAddr(InetAddress.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr(InetAddress.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(
                        new UnknownPacket.Builder()
                                .rawData(message.toWire())
                );

        IpPacket ipOutPacket = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.UDP)
                .srcAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(payLoadBuilder)
                .build();

        dnsPacketProxy.handleDnsRequest(ipOutPacket.getRawData());

        assertNotNull(mockEventLoop.lastResponse);
        assertNull(mockEventLoop.lastOutgoing);
        assertTrue(mockEventLoop.lastResponse instanceof IpPacket);
        assertTrue(mockEventLoop.lastResponse.getPayload() instanceof UdpPacket);

        Message responseMsg = new Message(mockEventLoop.lastResponse.getPayload().getPayload().getRawData());
        assertEquals(NOERROR, responseMsg.getHeader().getRcode());
        assertTrue(responseMsg.getSectionArray(Section.ANSWER)[0] instanceof ARecord);
        assertArrayEquals(new byte[]{0, 0, 0, 0},
                ((ARecord) responseMsg.getSectionArray(Section.ANSWER)[0]).getAddress().getAddress());
        assertTrue(mockEventLoop.lastResponse.getPayload().getPayload().getRawData().length
                <= DnsPacketProxy.MAX_RESPONSE_BYTES);
    }

    @Test
    public void testBlockedResponseIsCapped() throws Exception {
        Name name = new Name("blocked.example.com.");
        Message message = Message.newQuery(new ARecord(name, DClass.IN, 3600,
                Inet4Address.getByAddress(new byte[]{0, 0, 0, 0})));
        String chunk = new String(new char[200]).replace('\0', 'x');
        for (int i = 0; i < 4; i++) {
            message.addRecord(new TXTRecord(name, DClass.IN, 0, Collections.singletonList(chunk)),
                    Section.ADDITIONAL);
        }
        assertTrue(message.toWire().length > DnsPacketProxy.MAX_RESPONSE_BYTES);

        UdpPacket.Builder payLoadBuilder = new UdpPacket.Builder()
                .srcPort(UdpPort.DOMAIN)
                .dstPort(UdpPort.DOMAIN)
                .srcAddr(InetAddress.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr(InetAddress.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(message.toWire()));

        IpPacket ipOutPacket = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.UDP)
                .srcAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 4, 4}))
                .dstAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(payLoadBuilder)
                .build();

        dnsPacketProxy.handleDnsRequest(ipOutPacket.getRawData());

        byte[] payload = mockEventLoop.lastResponse.getPayload().getPayload().getRawData();
        assertTrue(payload.length <= DnsPacketProxy.MAX_RESPONSE_BYTES);
        Message responseMsg = new Message(payload);
        assertTrue(responseMsg.getSectionArray(Section.ANSWER)[0] instanceof ARecord);
    }

    @Test
    public void testBlockedInet6DnsQuery() throws Exception {
        Message message = Message.newQuery(new ARecord(new Name("blocked.example.com."),
                0x01,
                3600,
                Inet4Address.getByAddress(new byte[]{0, 0, 0, 0})
        ));

        UdpPacket.Builder payLoadBuilder = new UdpPacket.Builder()
                .srcPort(UdpPort.DOMAIN)
                .dstPort(UdpPort.DOMAIN)
                .srcAddr((Inet6Address) Inet6Address.getByName("::0"))
                .dstAddr((Inet6Address) Inet6Address.getByName("::1"))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(
                        new UnknownPacket.Builder()
                                .rawData(message.toWire())
                );

        IpPacket ipOutPacket = new IpV6Packet.Builder()
                .version(IpVersion.IPV6)
                .trafficClass(IpV6SimpleTrafficClass.newInstance((byte) 0))
                .flowLabel(IpV6SimpleFlowLabel.newInstance(0))
                .nextHeader(IpNumber.UDP)
                .srcAddr((Inet6Address) Inet6Address.getByName("::0"))
                .dstAddr((Inet6Address) Inet6Address.getByName("::1"))
                .correctLengthAtBuild(true)
                .payloadBuilder(payLoadBuilder)
                .build();

        dnsPacketProxy.handleDnsRequest(ipOutPacket.getRawData());

        assertNotNull(mockEventLoop.lastResponse);
        assertNull(mockEventLoop.lastOutgoing);
        assertTrue(mockEventLoop.lastResponse instanceof IpPacket);
        assertTrue(mockEventLoop.lastResponse.getPayload() instanceof UdpPacket);

        Message responseMsg = new Message(mockEventLoop.lastResponse.getPayload().getPayload().getRawData());
        assertEquals(NOERROR, responseMsg.getHeader().getRcode());
        assertTrue(responseMsg.getSectionArray(Section.ANSWER)[0] instanceof ARecord);
        assertArrayEquals(new byte[]{0, 0, 0, 0},
                ((ARecord) responseMsg.getSectionArray(Section.ANSWER)[0]).getAddress().getAddress());
    }

    @Test
    public void testCnameToBlockedNameIsSinkholed() throws Exception {
        Mockito.when(ruleDatabase.isBlocked("tracker.example.net")).thenReturn(true);
        Message query = Message.newQuery(new ARecord(new Name("www.example.com."), DClass.IN, 0,
                Inet4Address.getByAddress(new byte[]{0, 0, 0, 0})));
        Message upstream = new Message(query.getHeader().getID());
        upstream.getHeader().setFlag(org.xbill.DNS.Flags.QR);
        upstream.addRecord(query.getQuestion(), Section.QUESTION);
        upstream.addRecord(new org.xbill.DNS.CNAMERecord(query.getQuestion().getName(), DClass.IN, 60,
                new Name("tracker.example.net.")), Section.ANSWER);
        upstream.addRecord(new ARecord(new Name("tracker.example.net."), DClass.IN, 60,
                Inet4Address.getByAddress(new byte[]{1, 2, 3, 4})), Section.ANSWER);

        IpPacket request = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.UDP)
                .srcAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{10, 0, 0, 2}))
                .dstAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{(byte) 192, 0, 2, 2}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(new UdpPacket.Builder()
                        .srcPort(UdpPort.getInstance((short) 53000))
                        .dstPort(UdpPort.DOMAIN)
                        .srcAddr(InetAddress.getByAddress(new byte[]{10, 0, 0, 2}))
                        .dstAddr(InetAddress.getByAddress(new byte[]{(byte) 192, 0, 2, 2}))
                        .correctChecksumAtBuild(true)
                        .correctLengthAtBuild(true)
                        .payloadBuilder(new UnknownPacket.Builder().rawData(query.toWire())))
                .build();

        dnsPacketProxy.handleDnsResponse(request, upstream.toWire());
        Message response = new Message(mockEventLoop.lastResponse.getPayload().getPayload().getRawData());
        assertTrue(response.getSectionArray(Section.ANSWER)[0] instanceof ARecord);
        assertArrayEquals(new byte[]{0, 0, 0, 0},
                ((ARecord) response.getSectionArray(Section.ANSWER)[0]).getAddress().getAddress());
    }

    @Test
    public void testLargeUdpResponseSetsTruncation() throws Exception {
        Message message = Message.newQuery(new ARecord(new Name("notblocked.example.com."),
                DClass.IN, 3600, Inet4Address.getByAddress(new byte[]{0, 0, 0, 0})));
        IpPacket request = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.UDP)
                .srcAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{10, 0, 0, 2}))
                .dstAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{(byte) 192, 0, 2, 2}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(new UdpPacket.Builder()
                        .srcPort(UdpPort.getInstance((short) 53000))
                        .dstPort(UdpPort.DOMAIN)
                        .srcAddr(InetAddress.getByAddress(new byte[]{10, 0, 0, 2}))
                        .dstAddr(InetAddress.getByAddress(new byte[]{(byte) 192, 0, 2, 2}))
                        .correctChecksumAtBuild(true)
                        .correctLengthAtBuild(true)
                        .payloadBuilder(new UnknownPacket.Builder().rawData(message.toWire())))
                .build();

        byte[] big = new byte[2000];
        big[0] = message.toWire()[0];
        big[1] = message.toWire()[1];
        dnsPacketProxy.handleDnsResponse(request, big);

        assertNotNull(mockEventLoop.lastResponse);
        assertTrue(mockEventLoop.lastResponse.getRawData().length <= AdVpnThread.VPN_MTU);
        byte[] payload = mockEventLoop.lastResponse.getPayload().getPayload().getRawData();
        assertTrue(payload.length <= DnsPacketProxy.maxUdpPayload(false));
        assertTrue((payload[2] & 0x02) != 0);
    }

    @Test
    public void testEncryptedDnsNameIsSinkholed() throws Exception {
        dnsPacketProxy.handleDnsRequest(queryPacket("dns.google.").getRawData());
        assertNull(mockEventLoop.lastOutgoing);
        Message response = new Message(mockEventLoop.lastResponse.getPayload().getPayload().getRawData());
        assertArrayEquals(new byte[]{0, 0, 0, 0},
                ((ARecord) response.getSectionArray(Section.ANSWER)[0]).getAddress().getAddress());

        tinySetUp();
        EncryptedDns.setEnabled(false);
        try {
            dnsPacketProxy.handleDnsRequest(queryPacket("dns.google.").getRawData());
            assertNotNull(mockEventLoop.lastOutgoing);
            assertNull(mockEventLoop.lastResponse);
        } finally {
            EncryptedDns.setEnabled(true);
        }
    }

    @Test
    public void testCnameToEncryptedDnsIsSinkholed() throws Exception {
        Message query = Message.newQuery(new ARecord(new Name("www.example.com."), DClass.IN, 0,
                Inet4Address.getByAddress(new byte[]{0, 0, 0, 0})));
        Message upstream = new Message(query.getHeader().getID());
        upstream.addRecord(query.getQuestion(), Section.QUESTION);
        upstream.addRecord(new org.xbill.DNS.CNAMERecord(query.getQuestion().getName(), DClass.IN, 60,
                new Name("dns.google.")), Section.ANSWER);
        byte[] sanitized = dnsPacketProxy.sanitizeUpstream(upstream.toWire());
        Message response = new Message(sanitized);
        assertTrue(response.getSectionArray(Section.ANSWER)[0] instanceof ARecord);
        assertArrayEquals(new byte[]{0, 0, 0, 0},
                ((ARecord) response.getSectionArray(Section.ANSWER)[0]).getAddress().getAddress());
    }

    @Test
    public void testTcpQueryDoesNotThrow() throws Exception {
        dnsPacketProxy.upstreamDnsServers.add(InetAddress.getByAddress(new byte[]{1, 1, 1, 1}));
        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) 12345))
                .dstPort(TcpPort.DOMAIN)
                .srcAddr(InetAddress.getByAddress(new byte[]{10, 0, 0, 2}))
                .dstAddr(InetAddress.getByAddress(new byte[]{(byte) 192, 0, 2, 2}))
                .sequenceNumber(1000)
                .acknowledgmentNumber(0)
                .window((short) 65535)
                .syn(true)
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true);
        IpPacket packet = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.TCP)
                .srcAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{10, 0, 0, 2}))
                .dstAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{(byte) 192, 0, 2, 2}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(tcp)
                .build();
        dnsPacketProxy.handleDnsRequest(packet.getRawData());
        assertNotNull(mockEventLoop.lastResponse);
        TcpPacket reply = (TcpPacket) mockEventLoop.lastResponse.getPayload();
        assertTrue(reply.getHeader().getSyn());
        assertTrue(reply.getHeader().getAck());
    }

    private IpPacket queryPacket(String name) throws Exception {
        Message message = Message.newQuery(new ARecord(new Name(name), DClass.IN, 0,
                Inet4Address.getByAddress(new byte[]{0, 0, 0, 0})));
        return new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.UDP)
                .srcAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{10, 0, 0, 2}))
                .dstAddr((Inet4Address) Inet4Address.getByAddress(new byte[]{8, 8, 8, 8}))
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(new UdpPacket.Builder()
                        .srcPort(UdpPort.getInstance((short) 53000))
                        .dstPort(UdpPort.DOMAIN)
                        .srcAddr(InetAddress.getByAddress(new byte[]{10, 0, 0, 2}))
                        .dstAddr(InetAddress.getByAddress(new byte[]{8, 8, 8, 8}))
                        .correctChecksumAtBuild(true)
                        .correctLengthAtBuild(true)
                        .payloadBuilder(new UnknownPacket.Builder().rawData(message.toWire())))
                .build();
    }

    private static class MockEventLoop implements DnsPacketProxy.EventLoop {
        DatagramPacket lastOutgoing;
        IpPacket lastResponse;
        byte[] lastTcpQuery;

        @Override
        public void forwardPacket(DatagramPacket packet, IpPacket requestPacket) throws AdVpnThread.VpnNetworkException {
            lastOutgoing = packet;
        }

        @Override
        public void queueDeviceWrite(IpPacket packet) {
            lastResponse = packet;
        }

        @Override
        public void forwardTcpDns(InetAddress upstream, byte[] query, DnsTcpProxy.ResponseSender sender) {
            lastTcpQuery = query;
        }
    }
}