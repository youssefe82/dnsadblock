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

import org.pcap4j.packet.IpPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV6Packet;
import org.pcap4j.packet.IpV4Rfc791Tos;
import org.pcap4j.packet.IpV6SimpleFlowLabel;
import org.pcap4j.packet.IpV6SimpleTrafficClass;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UnknownPacket;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.packet.namednumber.TcpPort;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.Consumer;

/**
 * Minimal TCP stack for DNS (port 53) sent to the virtual resolver.
 * <p>
 * Clients that receive a truncated UDP answer retry the same query over TCP.
 * Only the virtual DNS addresses are routed into the tunnel, so those retries
 * have to be answered here or the lookup never completes.
 */
class DnsTcpProxy {

    private static final int DNS_PORT = 53;
    private static final int MAX_MESSAGE = 65535;
    private static final int MAX_CONNECTIONS = 64;
    private static final long IDLE_MS = 30_000;

    /** Delivers a DNS message (no length prefix) back to the client. */
    interface ResponseSender {
        void send(byte[] dnsMessage);
    }

    static final class AcceptResult {
        final List<IpPacket> replies;
        /** DNS message extracted from the stream, without the 2-byte length. */
        final byte[] query;
        final ResponseSender sender;

        AcceptResult(List<IpPacket> replies, byte[] query, ResponseSender sender) {
            this.replies = replies;
            this.query = query;
            this.sender = sender;
        }
    }

    private final Map<String, Conn> connections = new LinkedHashMap<>();
    private final Consumer<IpPacket> writer;

    DnsTcpProxy(Consumer<IpPacket> writer) {
        this.writer = writer;
    }

    DnsTcpProxy() {
        this(packet -> {
        });
    }

    synchronized AcceptResult accept(IpPacket ip) {
        expire();
        List<IpPacket> replies = new ArrayList<>();
        if (!(ip.getPayload() instanceof TcpPacket)) {
            return new AcceptResult(replies, null, null);
        }
        TcpPacket tcp = (TcpPacket) ip.getPayload();
        if (tcp.getHeader().getDstPort().valueAsInt() != DNS_PORT) {
            return new AcceptResult(replies, null, null);
        }

        String id = key(ip);
        if (tcp.getHeader().getRst()) {
            connections.remove(id);
            return new AcceptResult(replies, null, null);
        }

        Conn conn = connections.get(id);
        byte[] payload = payloadOf(tcp);
        boolean syn = tcp.getHeader().getSyn();
        boolean ack = tcp.getHeader().getAck();
        boolean fin = tcp.getHeader().getFin();

        if (syn && !ack) {
            if (conn == null) {
                conn = new Conn(ip, tcp);
                conn.ourIsn = ThreadLocalRandom.current().nextInt() & 0x7fffffff;
                conn.ourSeq = conn.ourIsn + 1;
                conn.clientNext = tcp.getHeader().getSequenceNumber() + 1;
                evictIfNeeded();
                connections.put(id, conn);
            }
            replies.add(packet(conn, conn.ourIsn, conn.clientNext, true, true, false, false, null));
            return new AcceptResult(replies, null, null);
        }

        if (conn == null) {
            if (payload.length > 0 || fin) {
                replies.add(reset(ip, tcp));
            }
            return new AcceptResult(replies, null, null);
        }
        conn.touched = System.currentTimeMillis();

        int seq = tcp.getHeader().getSequenceNumber();
        if (payload.length == 0 && !fin) {
            return new AcceptResult(replies, null, null);
        }
        if (Integer.compareUnsigned(seq, conn.clientNext) < 0) {
            replies.add(ack(conn));
            return new AcceptResult(replies, null, null);
        }
        if (seq != conn.clientNext) {
            return new AcceptResult(replies, null, null);
        }

        if (payload.length > 0) {
            if (conn.pending.length + payload.length > MAX_MESSAGE + 2) {
                connections.remove(id);
                replies.add(reset(ip, tcp));
                return new AcceptResult(replies, null, null);
            }
            conn.pending = concat(conn.pending, payload);
            conn.clientNext += payload.length;
        }
        if (fin) {
            conn.clientNext += 1;
            conn.finReceived = true;
        }
        replies.add(ack(conn));

        byte[] query = null;
        ResponseSender sender = null;
        if (!conn.queryTaken && conn.pending.length >= 2) {
            int len = ((conn.pending[0] & 0xff) << 8) | (conn.pending[1] & 0xff);
            if (len > MAX_MESSAGE) {
                connections.remove(id);
                replies.add(reset(ip, tcp));
                return new AcceptResult(replies, null, null);
            }
            if (conn.pending.length >= 2 + len) {
                query = Arrays.copyOfRange(conn.pending, 2, 2 + len);
                conn.pending = Arrays.copyOfRange(conn.pending, 2 + len, conn.pending.length);
                conn.queryTaken = true;
                String connectionId = id;
                sender = message -> {
                    for (IpPacket reply : complete(connectionId, message)) {
                        writer.accept(reply);
                    }
                };
            }
        }
        if (conn.finReceived && conn.finSent) {
            connections.remove(id);
        }
        return new AcceptResult(replies, query, sender);
    }

    synchronized List<IpPacket> complete(String id, byte[] dnsMessage) {
        List<IpPacket> replies = new ArrayList<>();
        Conn conn = connections.get(id);
        if (conn == null || conn.finSent || dnsMessage == null) {
            return replies;
        }
        byte[] wire = new byte[dnsMessage.length + 2];
        wire[0] = (byte) ((dnsMessage.length >> 8) & 0xff);
        wire[1] = (byte) (dnsMessage.length & 0xff);
        System.arraycopy(dnsMessage, 0, wire, 2, dnsMessage.length);

        int limit = maxTcpPayload(conn.ipv6);
        int offset = 0;
        while (offset < wire.length) {
            int n = Math.min(limit, wire.length - offset);
            boolean last = offset + n >= wire.length;
            byte[] chunk = Arrays.copyOfRange(wire, offset, offset + n);
            int seq = conn.ourSeq;
            conn.ourSeq += n;
            if (last) {
                conn.ourSeq += 1;
                conn.finSent = true;
            }
            replies.add(packet(conn, seq, conn.clientNext, false, true, last, last, chunk));
            offset += n;
        }
        if (conn.finReceived && conn.finSent) {
            connections.remove(id);
        }
        return replies;
    }

    static int maxTcpPayload(boolean ipv6) {
        int ipHeader = ipv6 ? 40 : 20;
        return AdVpnThread.VPN_MTU - ipHeader - 20;
    }

    private void expire() {
        long now = System.currentTimeMillis();
        Iterator<Conn> it = connections.values().iterator();
        while (it.hasNext()) {
            if (now - it.next().touched > IDLE_MS) {
                it.remove();
            }
        }
    }

    private void evictIfNeeded() {
        while (connections.size() >= MAX_CONNECTIONS) {
            Iterator<String> it = connections.keySet().iterator();
            if (!it.hasNext()) {
                break;
            }
            it.next();
            it.remove();
        }
    }

    private IpPacket ack(Conn conn) {
        return packet(conn, conn.ourSeq, conn.clientNext, false, true, false, false, null);
    }

    private IpPacket reset(IpPacket request, TcpPacket tcp) {
        Conn fake = new Conn(request, tcp);
        int ackNo = tcp.getHeader().getSequenceNumber() + payloadOf(tcp).length + (tcp.getHeader().getSyn() || tcp.getHeader().getFin() ? 1 : 0);
        return packet(fake, 0, ackNo, false, true, false, false, null, true);
    }

    private IpPacket packet(Conn conn, int seq, int ackNo, boolean syn, boolean ack, boolean psh, boolean fin, byte[] data) {
        return packet(conn, seq, ackNo, syn, ack, psh, fin, data, false);
    }

    private IpPacket packet(Conn conn, int seq, int ackNo, boolean syn, boolean ack, boolean psh, boolean fin, byte[] data, boolean rst) {
        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) conn.virtualPort))
                .dstPort(TcpPort.getInstance((short) conn.clientPort))
                .srcAddr(conn.virtualAddr)
                .dstAddr(conn.clientAddr)
                .sequenceNumber(seq)
                .acknowledgmentNumber(ackNo)
                .window((short) 65535)
                .syn(syn)
                .ack(ack)
                .psh(psh)
                .fin(fin)
                .rst(rst)
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true);
        if (data != null && data.length > 0) {
            tcp.payloadBuilder(new UnknownPacket.Builder().rawData(data));
        }
        if (!conn.ipv6) {
            return new IpV4Packet.Builder()
                    .version(IpVersion.IPV4)
                    .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                    .protocol(IpNumber.TCP)
                    .srcAddr((Inet4Address) conn.virtualAddr)
                    .dstAddr((Inet4Address) conn.clientAddr)
                    .correctChecksumAtBuild(true)
                    .correctLengthAtBuild(true)
                    .payloadBuilder(tcp)
                    .build();
        }
        return new IpV6Packet.Builder()
                .version(IpVersion.IPV6)
                .trafficClass(IpV6SimpleTrafficClass.newInstance((byte) 0))
                .flowLabel(IpV6SimpleFlowLabel.newInstance(0))
                .nextHeader(IpNumber.TCP)
                .srcAddr((Inet6Address) conn.virtualAddr)
                .dstAddr((Inet6Address) conn.clientAddr)
                .correctLengthAtBuild(true)
                .payloadBuilder(tcp)
                .build();
    }

    private static byte[] payloadOf(TcpPacket tcp) {
        Packet payload = tcp.getPayload();
        if (payload == null || payload.getRawData() == null) {
            return new byte[0];
        }
        return payload.getRawData();
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static String key(IpPacket ip) {
        TcpPacket tcp = (TcpPacket) ip.getPayload();
        return ip.getHeader().getSrcAddr().getHostAddress() + ":" + tcp.getHeader().getSrcPort().valueAsInt()
                + ">" + ip.getHeader().getDstAddr().getHostAddress() + ":" + tcp.getHeader().getDstPort().valueAsInt();
    }

    private static final class Conn {
        final InetAddress clientAddr;
        final int clientPort;
        final InetAddress virtualAddr;
        final int virtualPort;
        final boolean ipv6;
        int ourIsn;
        int ourSeq;
        int clientNext;
        byte[] pending = new byte[0];
        boolean queryTaken;
        boolean finSent;
        boolean finReceived;
        long touched = System.currentTimeMillis();

        Conn(IpPacket ip, TcpPacket tcp) {
            this.clientAddr = ip.getHeader().getSrcAddr();
            this.clientPort = tcp.getHeader().getSrcPort().valueAsInt();
            this.virtualAddr = ip.getHeader().getDstAddr();
            this.virtualPort = tcp.getHeader().getDstPort().valueAsInt();
            this.ipv6 = ip instanceof IpV6Packet;
        }
    }
}
