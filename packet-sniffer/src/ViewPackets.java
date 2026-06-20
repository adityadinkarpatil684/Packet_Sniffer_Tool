package com.first;

import org.pcap4j.core.*;
import org.pcap4j.packet.*;
import java.util.List;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.*;
import javax.swing.table.*;
import java.awt.*;
import java.io.File;
import com.formdev.flatlaf.FlatLightLaf;
import org.jfree.chart.*;
import org.jfree.chart.plot.*;
import org.jfree.data.general.DefaultPieDataset;
import org.jfree.data.xy.*;

public class ViewPackets extends javax.swing.JFrame {

    PcapNetworkInterface device;
    List<Packet> p = new ArrayList<>(); // Stores the captured packets
    int index = -1;
    PcapHandle handle = null; // Stores the handle to the packet capture session
    private JLabel jLabel7;
    private JLabel jLabel6;

    // Feature 2: Chart data
    private XYSeries packetsSeries;
    private DefaultPieDataset protocolDataset;
    private final AtomicInteger packetsThisSecond = new AtomicInteger(0);
    private final Map<String, AtomicInteger> protocolCounts = new ConcurrentHashMap<>();
    private int chartTimeCounter = 0;

    // Feature 3: BPF Filter
    private JTextField filterField;

    // Feature 4: Threat Detection
    private ThreatDetector threatDetector;
    private JTextArea alertsArea;

    // Feature 5: Database
    private DatabaseManager dbManager;
    private String sessionId;

    // Feature 7: PCAP file import mode
    private File pcapFile;
    private int replayMode; // 0=1x, 1=5x, 2=instant
    private boolean isFileMode = false;

    /** Constructor for live capture mode */
    public ViewPackets(List<PcapNetworkInterface> d, int i) {
        // Set FlatLaf look and feel
        try {
            UIManager.setLookAndFeel(new FlatLightLaf());
        } catch (Exception ex) {
            System.err.println("Failed to initialize FlatLaf");
        }
        initComponents();
        if (d != null && i >= 0 && i < d.size()) {
            jLabel7.setText(d.get(i).getDescription()); // Displays the description of the selected interface
            index = i;
            device = d.get(i); // Stores the selected interface
        } else {
            jLabel7.setText("Invalid interface selection");
            JOptionPane.showMessageDialog(this, "Invalid network interface selected.", "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    /** Constructor for PCAP file import mode (Feature 7) */
    public ViewPackets(File pcapFile, int replayMode) {
        try {
            UIManager.setLookAndFeel(new FlatLightLaf());
        } catch (Exception ex) {
            System.err.println("Failed to initialize FlatLaf");
        }
        this.pcapFile = pcapFile;
        this.replayMode = replayMode;
        this.isFileMode = true;
        initComponents();
        jLabel7.setText("File: " + pcapFile.getName());
    }

    private void initComponents() {
        setTitle("Packet Viewer");
        setDefaultCloseOperation(javax.swing.WindowConstants.EXIT_ON_CLOSE);
        setSize(1200, 800);
        setLayout(new BorderLayout());

        // Initialize subsystems
        threatDetector = new ThreatDetector();
        sessionId = "session_" + System.currentTimeMillis();
        try {
            dbManager = new DatabaseManager();
        } catch (Exception e) {
            System.err.println("Database init failed: " + e.getMessage());
        }

        // Header Panel
        JPanel headerPanel = new JPanel();
        headerPanel.setLayout(new BorderLayout());
        headerPanel.setBackground(new Color(240, 240, 240));

        JLabel headerLabel = new JLabel("PACKET VIEWER", SwingConstants.CENTER);
        headerLabel.setFont(new Font("Arial", Font.BOLD, 24));
        headerLabel.setForeground(new Color(50, 50, 50));
        headerLabel.setBorder(BorderFactory.createEmptyBorder(10, 10, 5, 10));
        headerPanel.add(headerLabel, BorderLayout.NORTH);

        jLabel7 = new JLabel("", SwingConstants.LEFT);
        jLabel7.setFont(new Font("Arial", Font.PLAIN, 14));
        jLabel7.setBorder(BorderFactory.createEmptyBorder(0, 20, 5, 10));
        headerPanel.add(jLabel7, BorderLayout.CENTER);

        // ─── Feature 3: BPF Filter Bar ───
        JPanel filterPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 5));
        filterPanel.setBorder(BorderFactory.createEmptyBorder(0, 15, 5, 15));
        filterPanel.add(new JLabel("Filter (BPF syntax):"));
        filterField = new JTextField(30);
        filterField.setToolTipText("e.g., tcp, udp, host 192.168.1.1, port 80");
        filterPanel.add(filterField);

        JButton applyFilterBtn = new JButton("Apply Filter");
        applyFilterBtn.addActionListener(evt -> {
            if (handle == null || !handle.isOpen()) {
                JOptionPane.showMessageDialog(this, "Start capturing first.", "Error", JOptionPane.ERROR_MESSAGE);
                return;
            }
            String expr = filterField.getText().trim();
            if (expr.isEmpty()) {
                JOptionPane.showMessageDialog(this, "Enter a BPF filter expression.", "Error", JOptionPane.ERROR_MESSAGE);
                return;
            }
            try {
                handle.setFilter(expr, BpfProgram.BpfCompileMode.OPTIMIZE);
                JOptionPane.showMessageDialog(this, "Filter applied: " + expr, "Success", JOptionPane.INFORMATION_MESSAGE);
            } catch (PcapNativeException | NotOpenException e) {
                JOptionPane.showMessageDialog(this, "Invalid BPF expression: " + e.getMessage(), "Filter Error", JOptionPane.ERROR_MESSAGE);
            }
        });
        filterPanel.add(applyFilterBtn);

        JButton clearFilterBtn = new JButton("Clear Filter");
        clearFilterBtn.addActionListener(evt -> {
            if (handle == null || !handle.isOpen()) return;
            try {
                handle.setFilter("", BpfProgram.BpfCompileMode.OPTIMIZE);
                filterField.setText("");
                JOptionPane.showMessageDialog(this, "Filter cleared.", "Success", JOptionPane.INFORMATION_MESSAGE);
            } catch (PcapNativeException | NotOpenException e) {
                JOptionPane.showMessageDialog(this, "Error clearing filter: " + e.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
            }
        });
        filterPanel.add(clearFilterBtn);
        headerPanel.add(filterPanel, BorderLayout.SOUTH);

        // ─── Main Content: Split Pane (Packet List + Charts) ───
        DefaultListModel<String> listModel = new DefaultListModel<>();
        JList<String> jList1 = new JList<>(listModel);
        jList1.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        jList1.setToolTipText("Select a packet to view details");
        jList1.addListSelectionListener(evt -> {
            int selectedIndex = jList1.getSelectedIndex();
            if (selectedIndex >= 0 && selectedIndex < p.size()) {
                index = selectedIndex;
                jLabel6.setText("Packet " + (index + 1) + ": " + p.get(index).getHeader());
            } else if (selectedIndex >= 0 && selectedIndex == 0 && p.isEmpty()) {
                // Handle the "[Capturing started… generate some traffic]" message
                jLabel6.setText("Waiting for packets...");
            }
        });

        JScrollPane listScrollPane = new JScrollPane(jList1);
        listScrollPane.setBorder(BorderFactory.createTitledBorder("Captured Packets"));

        // ─── Feature 2: Live Charts Panel ───
        JPanel chartsPanel = createChartsPanel();

        JSplitPane splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, listScrollPane, chartsPanel);
        splitPane.setDividerLocation(550);
        splitPane.setResizeWeight(0.5);
        splitPane.setBorder(BorderFactory.createEmptyBorder(10, 10, 5, 10));

        // ─── Feature 4: Alerts Panel ───
        alertsArea = new JTextArea(5, 80);
        alertsArea.setEditable(false);
        alertsArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        alertsArea.setForeground(new Color(200, 0, 0));
        alertsArea.setBackground(new Color(255, 245, 245));
        JScrollPane alertsScroll = new JScrollPane(alertsArea);
        alertsScroll.setBorder(BorderFactory.createTitledBorder(
                BorderFactory.createLineBorder(Color.RED, 2), "⚠ Intrusion Detection Alerts"));

        threatDetector.addAlertListener((timestamp, severity, message) -> {
            SwingUtilities.invokeLater(() -> {
                alertsArea.append("[" + timestamp + "] [" + severity + "] " + message + "\n");
                alertsArea.setCaretPosition(alertsArea.getDocument().getLength());
            });
        });

        // Center panel combining split pane and alerts
        JPanel centerPanel = new JPanel(new BorderLayout(5, 5));
        centerPanel.add(splitPane, BorderLayout.CENTER);
        centerPanel.add(alertsScroll, BorderLayout.SOUTH);

        // Footer Panel
        JPanel footerPanel = new JPanel(new BorderLayout());
        footerPanel.setBorder(BorderFactory.createEmptyBorder(5, 20, 10, 20));

        JPanel footerInfoPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JLabel packetLabel = new JLabel("Selected Packet: ");
        jLabel6 = new JLabel("");
        jLabel6.setFont(new Font("Arial", Font.PLAIN, 14));
        footerInfoPanel.add(packetLabel);
        footerInfoPanel.add(jLabel6);
        footerPanel.add(footerInfoPanel, BorderLayout.NORTH);

        // Button Panel
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.CENTER, 15, 10));

        if (isFileMode) {
            // Feature 7: "Load File" button instead of "Start Capturing"
            JButton loadFileButton = new JButton("Load PCAP File");
            loadFileButton.setToolTipText("Load and replay the selected PCAP file");
            loadFileButton.addActionListener(evt -> {
                loadFileButton.setEnabled(false);
                loadPcapFile(listModel);
            });
            buttonPanel.add(loadFileButton);
        } else {
            JButton startCaptureButton = new JButton("Start Capturing!");
            startCaptureButton.setToolTipText("Start capturing packets on the selected interface");
            startCaptureButton.addActionListener(evt -> {
                if (device == null) {
                    JOptionPane.showMessageDialog(this, "No interface selected.", "Error", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                startCaptureButton.setEnabled(false);
                startLiveCapture(listModel, startCaptureButton);
            });
            buttonPanel.add(startCaptureButton);
        }

        // Feature 5: Search button
        JButton searchButton = new JButton("Search DB");
        searchButton.setToolTipText("Search previously captured packets in the database");
        searchButton.addActionListener(evt -> showSearchDialog());
        buttonPanel.add(searchButton);

        JButton detailedViewButton = new JButton("Detailed View");
        detailedViewButton.setToolTipText("View detailed information of the selected packet");
        detailedViewButton.addActionListener(evt -> {
            if (p.isEmpty()) {
                JOptionPane.showMessageDialog(this, "No packets captured yet. Please start capturing first.", "Error", JOptionPane.ERROR_MESSAGE);
                return;
            }
            if (index >= 0 && index < p.size()) {
                new PacketDetails(p, index, handle).setVisible(true);
                this.setVisible(false);
            } else {
                JOptionPane.showMessageDialog(this, "Please select a captured packet from the list.", "Error", JOptionPane.ERROR_MESSAGE);
            }
        });
        buttonPanel.add(detailedViewButton);

        JButton exitButton = new JButton("Exit");
        exitButton.setToolTipText("Exit the application");
        exitButton.addActionListener(evt -> {
            if (dbManager != null) dbManager.close();
            System.exit(0);
        });
        buttonPanel.add(exitButton);

        footerPanel.add(buttonPanel, BorderLayout.SOUTH);

        // Add panels to frame
        add(headerPanel, BorderLayout.NORTH);
        add(centerPanel, BorderLayout.CENTER);
        add(footerPanel, BorderLayout.SOUTH);

        // Start chart update timer (Feature 2)
        startChartTimer();

        setLocationRelativeTo(null);
        setVisible(true);
    }

    // ─── Feature 2: Create Charts Panel ───
    private JPanel createChartsPanel() {
        JPanel panel = new JPanel(new GridLayout(2, 1, 5, 5));
        panel.setBorder(BorderFactory.createTitledBorder("Live Traffic Charts"));

        // Line chart: Packets per second
        packetsSeries = new XYSeries("Packets/sec");
        XYSeriesCollection lineDataset = new XYSeriesCollection(packetsSeries);
        JFreeChart lineChart = ChartFactory.createXYLineChart(
                "Packets Per Second", "Time (s)", "Count", lineDataset,
                PlotOrientation.VERTICAL, false, true, false);
        lineChart.setBackgroundPaint(Color.WHITE);
        ChartPanel linePanel = new ChartPanel(lineChart);
        linePanel.setPreferredSize(new Dimension(400, 200));
        panel.add(linePanel);

        // Pie chart: Protocol distribution
        protocolDataset = new DefaultPieDataset();
        JFreeChart pieChart = ChartFactory.createPieChart(
                "Protocol Distribution", protocolDataset, true, true, false);
        pieChart.setBackgroundPaint(Color.WHITE);
        ChartPanel piePanel = new ChartPanel(pieChart);
        piePanel.setPreferredSize(new Dimension(400, 200));
        panel.add(piePanel);

        return panel;
    }

    private void startChartTimer() {
        int interval = ConfigManager.getChartUpdateIntervalMs();
        int maxHistory = ConfigManager.getChartHistorySeconds();
        javax.swing.Timer timer = new javax.swing.Timer(interval, e -> {
            // Update line chart
            int count = packetsThisSecond.getAndSet(0);
            packetsSeries.add(chartTimeCounter++, count);
            if (packetsSeries.getItemCount() > maxHistory) {
                packetsSeries.remove(0);
            }
            // Update pie chart
            protocolDataset.clear();
            for (Map.Entry<String, AtomicInteger> entry : protocolCounts.entrySet()) {
                protocolDataset.setValue(entry.getKey(), entry.getValue().get());
            }
        });
        timer.start();
    }

    // ─── Live Capture (existing + features 2,4,5 integration) ───
    private void startLiveCapture(DefaultListModel<String> listModel, JButton startBtn) {
        new Thread(() -> {
            try {
                int snaplen = ConfigManager.getCaptureSnaplen();
                int timeout = ConfigManager.getCaptureTimeout();
                handle = device.openLive(snaplen, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, timeout);

                PacketListener listener = packet -> {
                    p.add(packet);
                    packetsThisSecond.incrementAndGet();
                    String proto = PacketUtils.detectProtocol(packet);
                    protocolCounts.computeIfAbsent(proto, k -> new AtomicInteger(0)).incrementAndGet();
                    threatDetector.analyzePacket(packet);
                    if (dbManager != null) dbManager.savePacket(packet, sessionId);
                    SwingUtilities.invokeLater(() -> listModel.addElement(packet.toString()));
                };

                SwingUtilities.invokeLater(() -> listModel.addElement("[Capturing started… generate some traffic]"));
                int max = -1;
                handle.loop(max, listener);
            } catch (InterruptedException | PcapNativeException | NotOpenException e) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this, e.getMessage(), "Capture Error", JOptionPane.ERROR_MESSAGE));
            }
        }, "pcap-capture-thread").start();
    }

    // ─── Feature 7: PCAP File Import ───
    private void loadPcapFile(DefaultListModel<String> listModel) {
        JProgressBar progressBar = new JProgressBar();
        progressBar.setIndeterminate(true);
        progressBar.setString("Loading PCAP file...");
        progressBar.setStringPainted(true);

        JDialog progressDialog = new JDialog(this, "Loading...", false);
        progressDialog.setSize(300, 80);
        progressDialog.setLocationRelativeTo(this);
        progressDialog.add(progressBar);
        progressDialog.setVisible(true);

        new Thread(() -> {
            try {
                handle = Pcaps.openOffline(pcapFile.getAbsolutePath());
                Packet packet;
                List<Packet> allPackets = new ArrayList<>();
                while ((packet = handle.getNextPacket()) != null) {
                    allPackets.add(packet);
                }
                SwingUtilities.invokeLater(() -> progressBar.setMaximum(allPackets.size()));
                SwingUtilities.invokeLater(() -> progressBar.setIndeterminate(false));

                for (int idx = 0; idx < allPackets.size(); idx++) {
                    Packet pkt = allPackets.get(idx);
                    p.add(pkt);
                    packetsThisSecond.incrementAndGet();
                    String proto = PacketUtils.detectProtocol(pkt);
                    protocolCounts.computeIfAbsent(proto, k -> new AtomicInteger(0)).incrementAndGet();
                    threatDetector.analyzePacket(pkt);

                    final int fi = idx;
                    SwingUtilities.invokeLater(() -> {
                        listModel.addElement(pkt.toString());
                        progressBar.setValue(fi + 1);
                    });

                    // Replay delay
                    if (replayMode == 0) Thread.sleep(1000);      // 1x
                    else if (replayMode == 1) Thread.sleep(200);   // 5x
                    // instant = no delay
                }
                SwingUtilities.invokeLater(() -> {
                    progressDialog.dispose();
                    JOptionPane.showMessageDialog(this, "Loaded " + allPackets.size() + " packets from file.", "Done", JOptionPane.INFORMATION_MESSAGE);
                });
            } catch (Exception e) {
                SwingUtilities.invokeLater(() -> {
                    progressDialog.dispose();
                    JOptionPane.showMessageDialog(this, "Error loading PCAP file: " + e.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
                });
            }
        }, "pcap-file-reader").start();
    }

    // ─── Feature 5: Search Dialog ───
    private void showSearchDialog() {
        JDialog dialog = new JDialog(this, "Search Captured Packets", true);
        dialog.setSize(800, 550);
        dialog.setLayout(new BorderLayout(10, 10));
        dialog.setLocationRelativeTo(this);

        JPanel searchPanel = new JPanel(new GridBagLayout());
        searchPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 5, 5, 5);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        gbc.gridx = 0; gbc.gridy = 0;
        searchPanel.add(new JLabel("IP Address:"), gbc);
        JTextField ipField = new JTextField(15);
        gbc.gridx = 1;
        searchPanel.add(ipField, gbc);

        gbc.gridx = 2;
        searchPanel.add(new JLabel("Protocol:"), gbc);
        JComboBox<String> protocolCombo = new JComboBox<>(new String[]{"All", "TCP", "UDP", "ICMP", "ARP", "Other"});
        gbc.gridx = 3;
        searchPanel.add(protocolCombo, gbc);

        gbc.gridx = 0; gbc.gridy = 1;
        searchPanel.add(new JLabel("Date From (yyyy-MM-dd):"), gbc);
        JTextField dateFromField = new JTextField(12);
        gbc.gridx = 1;
        searchPanel.add(dateFromField, gbc);

        gbc.gridx = 2;
        searchPanel.add(new JLabel("Date To:"), gbc);
        JTextField dateToField = new JTextField(12);
        gbc.gridx = 3;
        searchPanel.add(dateToField, gbc);

        String[] cols = {"Timestamp", "Src IP", "Dst IP", "Protocol", "Length", "Summary"};
        DefaultTableModel tableModel = new DefaultTableModel(cols, 0);
        JTable resultTable = new JTable(tableModel);
        resultTable.setFillsViewportHeight(true);

        JButton searchBtn = new JButton("Search");
        gbc.gridx = 4; gbc.gridy = 0; gbc.gridheight = 2;
        searchBtn.addActionListener(e -> {
            tableModel.setRowCount(0);
            DatabaseManager db = new DatabaseManager();
            List<String[]> results = db.searchPackets(
                    ipField.getText(), (String) protocolCombo.getSelectedItem(),
                    dateFromField.getText(), dateToField.getText());
            db.close();
            for (String[] row : results) {
                tableModel.addRow(row);
            }
            if (results.isEmpty()) {
                JOptionPane.showMessageDialog(dialog, "No matching packets found.", "Info", JOptionPane.INFORMATION_MESSAGE);
            }
        });
        searchPanel.add(searchBtn, gbc);

        dialog.add(searchPanel, BorderLayout.NORTH);
        dialog.add(new JScrollPane(resultTable), BorderLayout.CENTER);

        JPanel bottomPanel = new JPanel(new FlowLayout());
        JButton closeBtn = new JButton("Close");
        closeBtn.addActionListener(e -> dialog.dispose());
        bottomPanel.add(closeBtn);
        dialog.add(bottomPanel, BorderLayout.SOUTH);

        dialog.setVisible(true);
    }
}
