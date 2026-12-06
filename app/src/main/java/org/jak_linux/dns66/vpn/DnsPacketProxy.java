/* Copyright (C) 2016-2019 Software Freedom Conservancy (author: Julian Andres Klode) <jak@jak-linux.org>
 *
 * Derived from AdBuster:
 * Copyright (C) 2016 Daniel Brodie <dbrodie@gmail.com>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * Contributions shall also be provided under any later versions of the
 * GPL.
 */
package org.jak_linux.dns66.vpn;

import android.content.Context;
import android.util.Log;

import org.jak_linux.dns66.EncryptedDns;
import org.jak_linux.dns66.db.RuleDatabase;
import org.pcap4j.packet.IpPacket;
import org.pcap4j.packet.IpSelector;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV6Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.UdpPacket;
import org.pcap4j.packet.UnknownPacket;
import org.pcap4j.packet.namednumber.IpNumber;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.SOARecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.TextParseException;
import org.xbill.DNS.Type;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;

/**
 * Creates and parses packets, and sends packets to a remote socket or the device using
 * {@link AdVpnThread}.
 */
public class DnsPacketProxy {

    private static final String TAG = "DnsPacketProxy";
    /** UDP payload cap so a blocked reply always fits the VPN MTU. */
    static final int MAX_RESPONSE_BYTES = 512;
    /** Receive buffer for upstream UDP answers. Larger than a classic 512-byte message. */
    static final int UPSTREAM_UDP_BUFFER = 4096;

    // Choose a value that is smaller than the time needed to unblock a host.
    private static final int NEGATIVE_CACHE_TTL_SECONDS = 5;
    private static final SOARecord NEGATIVE_CACHE_SOA_RECORD;

    static {
        try {
            // Let's use a guaranteed invalid hostname here, clients are not supposed to use
            // our fake values, the whole thing just exists for negative caching.
            Name name = new Name("dns66.dns66.invalid.");
            NEGATIVE_CACHE_SOA_RECORD = new SOARecord(name, DClass.IN, NEGATIVE_CACHE_TTL_SECONDS,
                    name, name, 0, 0, 0, 0, NEGATIVE_CACHE_TTL_SECONDS);
        } catch (TextParseException e) {
            throw new RuntimeException(e);
        }
    }

    final RuleDatabase ruleDatabase;
    private final EventLoop eventLoop;
    private final DnsTcpProxy tcpProxy;
    ArrayList<InetAddress> upstreamDnsServers = new ArrayList<>();

    public DnsPacketProxy(EventLoop eventLoop, RuleDatabase database) {
        this.eventLoop = eventLoop;
        this.ruleDatabase = database;
        this.tcpProxy = new DnsTcpProxy(eventLoop::queueDeviceWrite);
    }

    public DnsPacketProxy(EventLoop eventLoop) {
        this(eventLoop, RuleDatabase.getInstance());
    }

    /**
     * Initializes the rules database and the list of upstream servers.
     *
     * @param context            The context we are operating in (for the database)
     * @param upstreamDnsServers The upstream DNS servers to use; or an empty list if no
     *                           rewriting of ip addresses takes place
     * @throws InterruptedException If the database initialization was interrupted
     */
    void initialize(Context context, ArrayList<InetAddress> upstreamDnsServers) throws InterruptedException {
        ruleDatabase.initialize(context);
        this.upstreamDnsServers = upstreamDnsServers;
    }

    /**
     * Handles a responsePayload from an upstream DNS server
     *
     * @param requestPacket   The original request packet
     * @param responsePayload The payload of the response
     */
    void handleDnsResponse(IpPacket requestPacket, byte[] responsePayload) {
        responsePayload = sanitizeUpstream(responsePayload);
        responsePayload = fitUdpPayload(requestPacket, responsePayload);
        UdpPacket udpOutPacket = (UdpPacket) requestPacket.getPayload();
        UdpPacket.Builder payLoadBuilder = new UdpPacket.Builder(udpOutPacket)
                .srcPort(udpOutPacket.getHeader().getDstPort())
                .dstPort(udpOutPacket.getHeader().getSrcPort())
                .srcAddr(requestPacket.getHeader().getDstAddr())
                .dstAddr(requestPacket.getHeader().getSrcAddr())
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true)
                .payloadBuilder(
                        new UnknownPacket.Builder()
                                .rawData(responsePayload)
                );


        IpPacket ipOutPacket;
        if (requestPacket instanceof IpV4Packet) {
            ipOutPacket = new IpV4Packet.Builder((IpV4Packet) requestPacket)
                    .srcAddr((Inet4Address) requestPacket.getHeader().getDstAddr())
                    .dstAddr((Inet4Address) requestPacket.getHeader().getSrcAddr())
                    .correctChecksumAtBuild(true)
                    .correctLengthAtBuild(true)
                    .payloadBuilder(payLoadBuilder)
                    .build();

        } else {
            ipOutPacket = new IpV6Packet.Builder((IpV6Packet) requestPacket)
                    .srcAddr((Inet6Address) requestPacket.getHeader().getDstAddr())
                    .dstAddr((Inet6Address) requestPacket.getHeader().getSrcAddr())
                    .correctLengthAtBuild(true)
                    .payloadBuilder(payLoadBuilder)
                    .build();
        }

        eventLoop.queueDeviceWrite(ipOutPacket);
    }

    /**
     * Shrink a UDP answer so the IP packet fits the tunnel MTU. The TC bit tells the
     * client to retry over TCP, which this proxy can carry.
     */
    static byte[] fitUdpPayload(IpPacket requestPacket, byte[] responsePayload) {
        int max = maxUdpPayload(requestPacket instanceof IpV6Packet);
        if (responsePayload.length <= max) {
            return responsePayload;
        }
        byte[] cut = Arrays.copyOf(responsePayload, max);
        if (cut.length >= 3) {
            cut[2] |= 0x02;
        }
        return cut;
    }

    static int maxUdpPayload(boolean ipv6) {
        int ipHeader = ipv6 ? 40 : 20;
        return AdVpnThread.VPN_MTU - ipHeader - 8;
    }

    /**
     * Handles a DNS request, by either blocking it or forwarding it to the remote location.
     *
     * @param packetData The packet data to read
     * @throws AdVpnThread.VpnNetworkException If some network error occurred
     */
    void handleDnsRequest(byte[] packetData) throws AdVpnThread.VpnNetworkException {

        IpPacket parsedPacket = null;
        try {
            parsedPacket = (IpPacket) IpSelector.newPacket(packetData, 0, packetData.length);
        } catch (Exception e) {
            Log.i(TAG, "handleDnsRequest: Discarding invalid IP packet", e);
            return;
        }

        if (IpNumber.TCP.equals(parsedPacket.getHeader().getProtocol())) {
            handleTcpDns(parsedPacket);
            return;
        }

        UdpPacket parsedUdp;
        Packet udpPayload;

        try {
            parsedUdp = (UdpPacket) parsedPacket.getPayload();
            udpPayload = parsedUdp.getPayload();
        } catch (Exception e) {
            try {
                Log.i(TAG, "handleDnsRequest: Discarding unknown packet type " + parsedPacket.getHeader(), e);
            } catch (Exception e1) {
                Log.i(TAG, "handleDnsRequest: Discarding unknown packet type, could not log packet info", e1);
            }
            return;
        }

        InetAddress destAddr = translateDestinationAdress(parsedPacket);
        if (destAddr == null)
            return;

        if (udpPayload == null) {
            try {
                Log.i(TAG, "handleDnsRequest: Sending UDP packet without payload: " + parsedUdp);
            } catch (Exception e1) {
                Log.i(TAG, "handleDnsRequest: Sending UDP packet without payload");
            }

            // Let's be nice to Firefox. Firefox uses an empty UDP packet to
            // the gateway to reduce the RTT. For further details, please see
            // https://bugzilla.mozilla.org/show_bug.cgi?id=888268
            try {
                DatagramPacket outPacket = new DatagramPacket(new byte[0], 0, 0 /* length */, destAddr, parsedUdp.getHeader().getDstPort().valueAsInt());
                eventLoop.forwardPacket(outPacket, null);
            } catch (Exception e) {
                Log.i(TAG, "handleDnsRequest: Could not send empty UDP packet", e);
            }
            return;
        }

        byte[] dnsRawData = udpPayload.getRawData();
        Message dnsMsg;
        try {
            dnsMsg = new Message(dnsRawData);
        } catch (IOException e) {
            Log.i(TAG, "handleDnsRequest: Discarding non-DNS or invalid packet", e);
            return;
        }
        if (dnsMsg.getQuestion() == null) {
            Log.i(TAG, "handleDnsRequest: Discarding DNS packet with no query " + dnsMsg);
            return;
        }
        String dnsQueryName = dnsMsg.getQuestion().getName().toString(true);
        if (!nameBlocked(dnsQueryName)) {
            Log.i(TAG, "handleDnsRequest: DNS Name " + dnsQueryName + " Allowed, sending to " + destAddr);
            DatagramPacket outPacket = new DatagramPacket(dnsRawData, 0, dnsRawData.length, destAddr, parsedUdp.getHeader().getDstPort().valueAsInt());
            eventLoop.forwardPacket(outPacket, parsedPacket);
        } else {
            Log.i(TAG, "handleDnsRequest: DNS Name " + dnsQueryName + " Blocked!");
            handleDnsResponse(parsedPacket, blockedResponse(dnsMsg));
        }
    }

    private void handleTcpDns(IpPacket parsedPacket) throws AdVpnThread.VpnNetworkException {
        InetAddress destAddr = translateDestinationAdress(parsedPacket);
        if (destAddr == null) {
            return;
        }
        DnsTcpProxy.AcceptResult result = tcpProxy.accept(parsedPacket);
        for (IpPacket reply : result.replies) {
            eventLoop.queueDeviceWrite(reply);
        }
        if (result.query == null || result.sender == null) {
            return;
        }
        Message dnsMsg;
        try {
            dnsMsg = new Message(result.query);
        } catch (IOException e) {
            Log.i(TAG, "handleTcpDns: Discarding non-DNS packet", e);
            return;
        }
        if (dnsMsg.getQuestion() == null) {
            Log.i(TAG, "handleTcpDns: Discarding DNS packet with no query");
            return;
        }
        String dnsQueryName = dnsMsg.getQuestion().getName().toString(true);
        if (nameBlocked(dnsQueryName)) {
            Log.i(TAG, "handleTcpDns: DNS Name " + dnsQueryName + " Blocked!");
            result.sender.send(blockedResponse(dnsMsg));
        } else {
            Log.i(TAG, "handleTcpDns: DNS Name " + dnsQueryName + " Allowed, sending to " + destAddr);
            eventLoop.forwardTcpDns(destAddr, result.query, result.sender);
        }
    }

    /**
     * Replaces an upstream answer with a sinkhole when the question or a CNAME target is blocked.
     */
    byte[] sanitizeUpstream(byte[] wire) {
        if (wire == null || wire.length == 0) {
            return wire;
        }
        Message message;
        try {
            message = new Message(wire);
        } catch (IOException e) {
            return wire;
        }
        if (!responseIsBlocked(message)) {
            return wire;
        }
        Log.i(TAG, "sanitizeUpstream: Blocking answer that names a filtered host");
        return blockedResponse(message);
    }

    private boolean responseIsBlocked(Message message) {
        if (message.getQuestion() != null && nameBlocked(message.getQuestion().getName().toString(true))) {
            return true;
        }
        for (Record record : message.getSectionArray(Section.ANSWER)) {
            if (nameBlocked(record.getName().toString(true))) {
                return true;
            }
            if (record instanceof CNAMERecord
                    && nameBlocked(((CNAMERecord) record).getTarget().toString(true))) {
                return true;
            }
        }
        return false;
    }

    private boolean nameBlocked(String name) {
        if (EncryptedDns.shouldBlock(name)) {
            return true;
        }
        return ruleDatabase.isBlocked(name);
    }

    /**
     * A or AAAA queries get a null address. Other types get NXDOMAIN so clients stop retrying.
     */
    private byte[] blockedResponse(Message query) {
        Message response = new Message();
        response.getHeader().setID(query.getHeader().getID());
        response.getHeader().setFlag(Flags.QR);
        response.getHeader().setFlag(Flags.RD);
        response.getHeader().setFlag(Flags.RA);
        if (query.getQuestion() != null) {
            response.addRecord(query.getQuestion(), Section.QUESTION);
        }
        int type = query.getQuestion() == null ? 0 : query.getQuestion().getType();
        try {
            if (type == Type.A && query.getQuestion() != null) {
                response.getHeader().setRcode(Rcode.NOERROR);
                response.addRecord(new ARecord(query.getQuestion().getName(), DClass.IN, NEGATIVE_CACHE_TTL_SECONDS,
                        InetAddress.getByAddress(new byte[]{0, 0, 0, 0})), Section.ANSWER);
            } else if (type == Type.AAAA && query.getQuestion() != null) {
                response.getHeader().setRcode(Rcode.NOERROR);
                response.addRecord(new AAAARecord(query.getQuestion().getName(), DClass.IN, NEGATIVE_CACHE_TTL_SECONDS,
                        InetAddress.getByName("::")), Section.ANSWER);
            } else {
                response.getHeader().setRcode(Rcode.NXDOMAIN);
                response.addRecord(NEGATIVE_CACHE_SOA_RECORD, Section.AUTHORITY);
            }
        } catch (IOException e) {
            response.getHeader().setRcode(Rcode.NXDOMAIN);
            response.addRecord(NEGATIVE_CACHE_SOA_RECORD, Section.AUTHORITY);
        }
        return response.toWire(MAX_RESPONSE_BYTES);
    }

    /**
     * Translates the destination address in the packet to the real one. In
     * case address translation is not used, this just returns the original one.
     *
     * @param parsedPacket Packet to get destination address for.
     * @return The translated address or null on failure.
     */
    private InetAddress translateDestinationAdress(IpPacket parsedPacket) {
        InetAddress destAddr;
        if (upstreamDnsServers.isEmpty()) {
            destAddr = parsedPacket.getHeader().getDstAddr();
            Log.d(TAG, String.format("handleDnsRequest: Incoming packet to %s - is upstream", destAddr.getHostAddress()));
        } else {
            byte[] addr = parsedPacket.getHeader().getDstAddr().getAddress();
            int index = addr[addr.length - 1] - 2;

            try {
                destAddr = upstreamDnsServers.get(index);
            } catch (Exception e) {
                Log.e(TAG, "handleDnsRequest: Cannot handle packets to " + parsedPacket.getHeader().getDstAddr().getHostAddress() + " - not a valid address for this network", e);
                return null;
            }
            Log.d(TAG, String.format("handleDnsRequest: Incoming packet to %s AKA %d AKA %s", parsedPacket.getHeader().getDstAddr().getHostAddress(), index, destAddr));
        }
        if (UpstreamDns.isVirtualDns(destAddr)) {
            Log.w(TAG, "handleDnsRequest: Not forwarding to virtual DNS " + destAddr.getHostAddress());
            return null;
        }
        return destAddr;
    }

    /**
     * Interface abstracting away {@link AdVpnThread}.
     */
    interface EventLoop {
        /**
         * Called to send a packet to a remote location
         *
         * @param packet        The packet to send
         * @param requestPacket If specified, the event loop must wait for a response, and then
         *                      call {@link #handleDnsResponse(IpPacket, byte[])} for the data
         *                      of the response, with this packet as the first argument.
         */
        void forwardPacket(DatagramPacket packet, IpPacket requestPacket) throws AdVpnThread.VpnNetworkException;

        /**
         * Write an IP packet to the local TUN device
         *
         * @param packet The packet to write (a response to a DNS request)
         */
        void queueDeviceWrite(IpPacket packet);

        /**
         * Forward a DNS message to {@code upstream} over TCP port 53 and pass the
         * response message (no length prefix) to {@code sender}.
         */
        void forwardTcpDns(InetAddress upstream, byte[] query, DnsTcpProxy.ResponseSender sender) throws AdVpnThread.VpnNetworkException;
    }
}
