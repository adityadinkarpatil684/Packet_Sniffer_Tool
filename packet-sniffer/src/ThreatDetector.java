package com.first;

import org.pcap4j.packet.*;

import java.text.SimpleDateFormat;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Feature 4: Intrusion Detection Alerts
 * Analyzes captured packets for: Port Scan, ARP Spoofing, DoS
 */
public class ThreatDetector {

    public static final String SEVERITY_HIGH = "HIGH";

    public interface AlertListener {
        void onAlert(String timestamp, String severity, String message);
    }

    private final List<AlertListener> listeners = new CopyOnWriteArrayList<>();
    private final SimpleDateFormat sdf = new SimpleDateFormat("HH:mm:ss.SSS");

    private final Map<String, List<long[]>> synTracker = new ConcurrentHashMap<>();
    private final Set<String> portScanAlerted = ConcurrentHashMap.newKeySet();
    private final Map<String, Set<String>> arpTable = new ConcurrentHashMap<>();
    private final Set<String> arpSpoofAlerted = ConcurrentHashMap.newKeySet();
    private final Map<String, List<Long>> volumeTracker = new ConcurrentHashMap<>();
    private final Set<String> dosAlerted = ConcurrentHashMap.newKeySet();

    private final int portScanThreshold;
    private final int portScanWindowMs;
    private final int dosThreshold;
    private final int dosWindowMs;

    public ThreatDetector() {
        this.portScanThreshold = ConfigManager.getPortScanThreshold();
        this.portScanWindowMs = ConfigManager.getPortScanWindowSeconds() * 1000;
        this.dosThreshold = ConfigManager.getDosThreshold();
        this.dosWindowMs = ConfigManager.getDosWindowSeconds() * 1000;
    }

    public void addAlertListener(AlertListener listener) { listeners.add(listener); }

    public void analyzePacket(Packet packet) {
        long now = System.currentTimeMillis();
        checkArpSpoofing(packet);
        IpV4Packet ipv4 = packet.get(IpV4Packet.class);
        if (ipv4 == null) return;
        String srcIp = ipv4.getHeader().getSrcAddr().getHostAddress();
        checkHighVolume(srcIp, now);
        TcpPacket tcp = packet.get(TcpPacket.class);
        if (tcp != null && tcp.getHeader().getSyn() && !tcp.getHeader().getAck()) {
            checkPortScan(srcIp, tcp.getHeader().getDstPort().valueAsInt(), now);
        }
    }

    private void checkPortScan(String srcIp, int dstPort, long now) {
        List<long[]> entries = synTracker.computeIfAbsent(srcIp, k -> Collections.synchronizedList(new ArrayList<>()));
        entries.add(new long[]{now, dstPort});
        entries.removeIf(e -> e[0] < now - portScanWindowMs);
        Set<Integer> uniquePorts = new HashSet<>();
        for (long[] e : entries) uniquePorts.add((int) e[1]);
        if (uniquePorts.size() > portScanThreshold && !portScanAlerted.contains(srcIp)) {
            portScanAlerted.add(srcIp);
            fireAlert(SEVERITY_HIGH, "PORT SCAN DETECTED from " + srcIp + " (" + uniquePorts.size() + " ports in " + (portScanWindowMs / 1000) + "s)");
            new Timer(true).schedule(new TimerTask() { public void run() { portScanAlerted.remove(srcIp); } }, portScanWindowMs * 2L);
        }
    }

    private void checkArpSpoofing(Packet packet) {
        ArpPacket arp = packet.get(ArpPacket.class);
        if (arp == null) return;
        String ip = arp.getHeader().getSrcProtocolAddr().getHostAddress();
        String mac = arp.getHeader().getSrcHardwareAddr().toString();
        Set<String> macs = arpTable.computeIfAbsent(ip, k -> ConcurrentHashMap.newKeySet());
        macs.add(mac);
        if (macs.size() > 1 && !arpSpoofAlerted.contains(ip)) {
            arpSpoofAlerted.add(ip);
            fireAlert(SEVERITY_HIGH, "ARP SPOOFING DETECTED for " + ip + " (MACs: " + String.join(", ", macs) + ")");
        }
    }

    private void checkHighVolume(String srcIp, long now) {
        List<Long> ts = volumeTracker.computeIfAbsent(srcIp, k -> Collections.synchronizedList(new ArrayList<>()));
        ts.add(now);
        ts.removeIf(t -> t < now - dosWindowMs);
        if (ts.size() > dosThreshold && !dosAlerted.contains(srcIp)) {
            dosAlerted.add(srcIp);
            fireAlert(SEVERITY_HIGH, "POSSIBLE DoS from " + srcIp + " (" + ts.size() + " packets in " + (dosWindowMs / 1000) + "s)");
            new Timer(true).schedule(new TimerTask() { public void run() { dosAlerted.remove(srcIp); } }, dosWindowMs * 2L);
        }
    }

    private void fireAlert(String severity, String message) {
        String ts = sdf.format(new Date());
        for (AlertListener l : listeners) l.onAlert(ts, severity, message);
    }

    public void reset() {
        synTracker.clear(); arpTable.clear(); volumeTracker.clear();
        portScanAlerted.clear(); arpSpoofAlerted.clear(); dosAlerted.clear();
    }
}
