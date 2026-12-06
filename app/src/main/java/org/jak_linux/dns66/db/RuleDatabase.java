/* Copyright (C) 2016 - 2017 Software Freedom Conservancy (author: Julian Andres Klode) <jak@jak-linux.org>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */
package org.jak_linux.dns66.db;

import android.content.Context;
import androidx.annotation.Nullable;
import android.util.Log;

import org.jak_linux.dns66.Configuration;
import org.jak_linux.dns66.FileHelper;

import java.io.BufferedReader;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.net.IDN;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Represents hosts that are blocked.
 * <p>
 * This is a very basic set of hosts. But it supports lock-free
 * readers with writers active at the same time, only the writers
 * having to take a lock.
 */
public class RuleDatabase {

    private static final String TAG = "RuleDatabase";
    private static final RuleDatabase instance = new RuleDatabase();
    /** Names that hosts files use as a preamble. Blocking them breaks local resolution. */
    private static final Set<String> IGNORED_NAMES = new HashSet<>(Arrays.asList(
            "localhost",
            "localhost.localdomain",
            "local",
            "broadcasthost",
            "ip6-localhost",
            "ip6-loopback",
            "ip6-localnet",
            "ip6-mcastprefix",
            "ip6-allnodes",
            "ip6-allrouters",
            "ip6-allhosts"
    ));
    final AtomicReference<HashSet<String>> blockedHosts = new AtomicReference<>(new HashSet<String>());
    HashSet<String> nextBlockedHosts = null;

    /**
     * Package-private constructor for instance and unit tests.
     */
    RuleDatabase() {

    }


    /**
     * Returns the instance of the rule database.
     */
    public static RuleDatabase getInstance() {
        return instance;
    }

    /**
     * Hosts named by one line of a hosts file or a simple {@code ||domain^} rule.
     * Empty when the line is a comment, an address with no name, or syntax we do not use.
     */
    static List<String> parseLine(String line) {
        if (line == null) {
            return Collections.emptyList();
        }
        int comment = line.indexOf('#');
        if (comment >= 0) {
            line = line.substring(0, comment);
        }
        line = line.trim();
        if (line.isEmpty()) {
            return Collections.emptyList();
        }
        if (line.startsWith("!") || line.startsWith("@@") || line.startsWith("[") || line.contains("##")) {
            return Collections.emptyList();
        }
        if (line.startsWith("||")) {
            String domain = line.substring(2);
            int marker = domain.indexOf('^');
            if (marker >= 0) {
                domain = domain.substring(0, marker);
            }
            int options = domain.indexOf('$');
            if (options >= 0) {
                domain = domain.substring(0, options);
            }
            String host = normalizeHost(domain);
            if (host == null) {
                return Collections.emptyList();
            }
            return Collections.singletonList(host);
        }
        if (line.startsWith("|") || line.indexOf('*') >= 0 || line.indexOf('/') >= 0) {
            return Collections.emptyList();
        }

        String[] parts = line.split("\\s+");
        int firstName = 0;
        if (parts.length > 1 && isAddressToken(parts[0])) {
            firstName = 1;
        } else if (parts.length > 1) {
            return Collections.emptyList();
        }
        List<String> hosts = new ArrayList<>();
        for (int i = firstName; i < parts.length; i++) {
            String host = normalizeHost(parts[i]);
            if (host != null) {
                hosts.add(host);
            }
        }
        return hosts;
    }

    @Nullable
    private static String normalizeHost(String token) {
        if (token == null) {
            return null;
        }
        String host = token.trim().toLowerCase(Locale.ENGLISH);
        while (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        if (host.isEmpty() || isAddressToken(host) || IGNORED_NAMES.contains(host)) {
            return null;
        }
        if (host.indexOf(':') >= 0 || host.indexOf('%') >= 0 || host.indexOf(' ') >= 0) {
            return null;
        }
        try {
            host = IDN.toASCII(host, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ENGLISH);
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (host.isEmpty() || host.startsWith(".") || host.endsWith(".") || host.contains("..")) {
            return null;
        }
        return host;
    }

    private static boolean isAddressToken(String token) {
        if (token.indexOf(':') >= 0) {
            return true;
        }
        int dots = 0;
        int group = 0;
        boolean digit = false;
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c == '.') {
                if (!digit || group > 255) {
                    return false;
                }
                dots++;
                group = 0;
                digit = false;
            } else if (c >= '0' && c <= '9') {
                digit = true;
                group = group * 10 + (c - '0');
                if (group > 255) {
                    return false;
                }
            } else {
                return false;
            }
        }
        return digit && dots == 3 && group <= 255;
    }

    /**
     * Checks if a host is blocked.
     *
     * @param host A hostname
     * @return true if the host is blocked, false otherwise.
     */
    public boolean isBlocked(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String name = host.toLowerCase(Locale.ENGLISH);
        while (name.endsWith(".")) {
            name = name.substring(0, name.length() - 1);
        }
        HashSet<String> hosts = blockedHosts.get();
        while (!name.isEmpty()) {
            if (hosts.contains(name)) {
                return true;
            }
            int dot = name.indexOf('.');
            if (dot < 0) {
                return false;
            }
            String parent = name.substring(dot + 1);
            // A single label such as "com" must not block every name under it.
            if (parent.indexOf('.') < 0) {
                return false;
            }
            name = parent;
        }
        return false;
    }

    /**
     * Check if any hosts are blocked
     *
     * @return true if any hosts are blocked, false otherwise.
     */
    boolean isEmpty() {
        return blockedHosts.get().isEmpty();
    }

    /**
     * Load the hosts according to the configuration
     *
     * @param context A context used for opening files.
     * @throws InterruptedException Thrown if the thread was interrupted, so we don't waste time
     *                              reading more host files than needed.
     */
    public synchronized void initialize(Context context) throws InterruptedException {
        Configuration config = FileHelper.loadCurrentSettings(context);

        nextBlockedHosts = new HashSet<>(blockedHosts.get().size());

        Log.i(TAG, "Loading block list");

        if (!config.hosts.enabled) {
            Log.d(TAG, "loadBlockedHosts: Not loading, disabled.");
        } else {
            for (Configuration.Item item : config.hosts.items) {
                if (Thread.interrupted())
                    throw new InterruptedException("Interrupted");
                loadItem(context, item);
            }
        }

        blockedHosts.set(nextBlockedHosts);
        Runtime.getRuntime().gc();
    }

    /**
     * Loads an item. An item can be backed by a file or contain a value in the location field.
     *
     * @param context Context to open files
     * @param item    The item to load.
     * @throws InterruptedException If the thread was interrupted.
     */
    private void loadItem(Context context, Configuration.Item item) throws InterruptedException {
        if (item.state == Configuration.Item.STATE_IGNORE)
            return;

        InputStreamReader reader;
        try {
            reader = FileHelper.openItemFile(context, item);
        } catch (FileNotFoundException e) {
            Log.d(TAG, "loadItem: File not found: " + item.location);
            return;
        }

        if (reader == null) {
            addHost(item, item.location);
            return;
        } else {
            loadReader(item, reader);
        }
    }

    /**
     * Add a single host for an item.
     *
     * @param item The item the host belongs to
     * @param host The host
     */
    private void addHost(Configuration.Item item, String host) {
        // Single address to block
        if (item.state == Configuration.Item.STATE_ALLOW) {
            nextBlockedHosts.remove(host);
        } else if (item.state == Configuration.Item.STATE_DENY) {
            nextBlockedHosts.add(host);
        }
    }

    /**
     * Load a single file
     *
     * @param item   The configuration item referencing the file
     * @param reader A reader to read lines from
     * @throws InterruptedException If thread was interrupted
     */
    boolean loadReader(Configuration.Item item, Reader reader) throws InterruptedException {
        int count = 0;
        try {
            Log.d(TAG, "loadBlockedHosts: Reading: " + item.location);
            try (BufferedReader br = new BufferedReader(reader)) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (Thread.interrupted())
                        throw new InterruptedException("Interrupted");
                    for (String host : parseLine(line)) {
                        count += 1;
                        addHost(item, host);
                    }
                }
            }
            Log.d(TAG, "loadBlockedHosts: Loaded " + count + " hosts from " + item.location);
            return true;
        } catch (IOException e) {
            Log.e(TAG, "loadBlockedHosts: Error while reading " + item.location + " after " + count + " items", e);
            return false;
        } finally {
            FileHelper.closeOrWarn(reader, TAG, "loadBlockedHosts: Error closing " + item.location);
        }
    }
}
