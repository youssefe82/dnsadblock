package org.jak_linux.dns66.vpn;

import org.junit.Test;
import org.pcap4j.packet.IpPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV4Rfc791Tos;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UnknownPacket;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.packet.namednumber.TcpPort;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class DnsTcpProxyTest {

    private final InetAddress client = InetAddress.getByAddress(new byte[]{10, 0, 0, 2});
    private final InetAddress virtual = InetAddress.getByAddress(new byte[]{(byte) 192, 0, 2, 2});

    public DnsTcpProxyTest() throws Exception {
    }

    @Test
    public void testHandshakeAndResponse() throws Exception {
        List<IpPacket> written = new ArrayList<>();
        DnsTcpProxy proxy = new DnsTcpProxy(written::add);
        byte[] query = Message.newQuery(new ARecord(new Name("www.example.com."), DClass.IN, 0,
                Inet4Address.getByAddress(new byte[]{0, 0, 0, 0}))).toWire();

        DnsTcpProxy.AcceptResult syn = proxy.accept(segment(1000, 0, true, false, false, null));
        assertNull(syn.query);
        TcpPacket synAck = (TcpPacket) syn.replies.get(0).getPayload();
        assertTrue(synAck.getHeader().getSyn());
        assertTrue(synAck.getHeader().getAck());
        assertEquals(1001, synAck.getHeader().getAcknowledgmentNumber());
        int ourIsn = synAck.getHeader().getSequenceNumber();

        DnsTcpProxy.AcceptResult established = proxy.accept(segment(1001, ourIsn + 1, false, true, false, null));
        assertNull(established.query);
        assertTrue(established.replies.isEmpty());

        byte[] stream = new byte[query.length + 2];
        stream[0] = (byte) ((query.length >> 8) & 0xff);
        stream[1] = (byte) (query.length & 0xff);
        System.arraycopy(query, 0, stream, 2, query.length);

        DnsTcpProxy.AcceptResult got = proxy.accept(segment(1001, ourIsn + 1, false, true, false, stream));
        assertNotNull(got.query);
        assertArrayEquals(query, got.query);
        TcpPacket ack = (TcpPacket) got.replies.get(0).getPayload();
        assertEquals(1001 + stream.length, ack.getHeader().getAcknowledgmentNumber());

        byte[] answer = new byte[3000];
        Arrays.fill(answer, (byte) 7);
        got.sender.send(answer);

        assertFalse(written.isEmpty());
        int total = 0;
        int expectedSeq = ourIsn + 1;
        for (int i = 0; i < written.size(); i++) {
            IpPacket ip = written.get(i);
            assertTrue(ip.getRawData().length <= AdVpnThread.VPN_MTU);
            TcpPacket tcp = (TcpPacket) ip.getPayload();
            assertEquals(expectedSeq, tcp.getHeader().getSequenceNumber());
            byte[] chunk = tcp.getPayload().getRawData();
            total += chunk.length;
            expectedSeq += chunk.length;
            boolean last = i == written.size() - 1;
            assertEquals(last, tcp.getHeader().getFin());
            if (last) {
                expectedSeq += 1;
            }
        }
        assertEquals(answer.length + 2, total);
        assertTrue(written.size() > 1);
    }

    @Test
    public void testQuerySplitAcrossSegments() throws Exception {
        DnsTcpProxy proxy = new DnsTcpProxy();
        byte[] query = new byte[]{1, 2, 3, 4, 5};
        byte[] prefix = new byte[]{0, 5, 1, 2};

        DnsTcpProxy.AcceptResult syn = proxy.accept(segment(50, 0, true, false, false, null));
        int ourIsn = ((TcpPacket) syn.replies.get(0).getPayload()).getHeader().getSequenceNumber();

        DnsTcpProxy.AcceptResult first = proxy.accept(segment(51, ourIsn + 1, false, true, false, prefix));
        assertNull(first.query);

        byte[] rest = new byte[]{3, 4, 5};
        DnsTcpProxy.AcceptResult second = proxy.accept(segment(55, ourIsn + 1, false, true, false, rest));
        assertArrayEquals(query, second.query);
    }

    private IpPacket segment(int seq, int ack, boolean syn, boolean ackFlag, boolean fin, byte[] data) throws Exception {
        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) 12345))
                .dstPort(TcpPort.DOMAIN)
                .srcAddr(client)
                .dstAddr(virtual)
                .sequenceNumber(seq)
                .acknowledgmentNumber(ack)
                .window((short) 65535)
                .syn(syn)
                .ack(ackFlag)
                .fin(fin)
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true);
        if (data != null) {
            tcp.payloadBuilder(new UnknownPacket.Builder().rawData(data));
        }
        return new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .protocol(IpNumber.TCP)
                .srcAddr((Inet4Address) client)
                .dstAddr((Inet4Address) virtual)
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(tcp)
                .build();
    }
}
