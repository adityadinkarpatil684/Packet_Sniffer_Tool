package com.first;

import org.pcap4j.core.*;
import org.pcap4j.packet.*;
import java.util.List;
import java.util.*;
import javax.swing.*;
import java.awt.*;
import java.io.File;
import com.formdev.flatlaf.FlatLightLaf;

public class PacketDetails extends javax.swing.JFrame {

    private PcapHandle ha = null;
    private List<Packet> p1 = new ArrayList<>();
    private int i;

    public PacketDetails(List<Packet> p, int index, PcapHandle handle) {
        // List<Packet> p: List of captured packets

//int index: Selected packet index
//PcapHandle handle: Handle to packet capture session
//p1: List of captured packets
//i: Selected packet index
//ha: Handle to packet capture session
//initComponents(): Initialize the components
//jLabel4: Label to display the packet details
//headerPanel: Panel to display the header of the packet
//buttonPanel: Panel to display the buttons
//footerPanel: Panel to display the footer
        // Set FlatLaf look and feel for the GUI
        // Set FlatLaf look and feel
        try {
            UIManager.setLookAndFeel(new FlatLightLaf());
        } catch (Exception ex) {
            System.err.println("Failed to initialize FlatLaf");
        }
        p1 = p;
        i = index;
        ha = handle;
        initComponents();
        if (p1 != null && i >= 0 && i < p1.size()) {
            jLabel4.setText(String.valueOf(p1.get(i).getHeader())); //p1.get(i).getHeader(): Gets header from specific packet
        } else {
            jLabel4.setText("Invalid packet index or packet list is empty");
        }
    }

    private void initComponents() {
        setTitle("Packet Details");
        setDefaultCloseOperation(javax.swing.WindowConstants.EXIT_ON_CLOSE);
        setSize(850, 550);
        setLayout(new BorderLayout());

        // Header Panel
        JPanel headerPanel = new JPanel(new BorderLayout()); // header panel for displaying header of the packet
        headerPanel.setBackground(new Color(240, 240, 240)); // Light background

        JLabel headerLabel = new JLabel("PACKET DETAILS", SwingConstants.CENTER);
        headerLabel.setFont(new Font("Arial", Font.BOLD, 24));
        headerLabel.setForeground(new Color(50, 50, 50));
        headerLabel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        headerPanel.add(headerLabel, BorderLayout.NORTH);

        jLabel4 = new JLabel("", SwingConstants.CENTER); // Placeholder for packet details
        jLabel4.setFont(new Font("Arial", Font.PLAIN, 14));
        jLabel4.setBorder(BorderFactory.createTitledBorder("Packet Header"));
        headerPanel.add(jLabel4, BorderLayout.SOUTH);

        // Button Panel — 3 rows, 3 columns to accommodate new buttons
        JPanel buttonPanel = new JPanel(new GridLayout(3, 3, 15, 15));
        buttonPanel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));

        JButton headerButton = new JButton("Get Packet Header");
        headerButton.setToolTipText("View the header of the selected packet"); // Text shown when hovering over button
        headerButton.addActionListener(evt -> {
            if (p1 == null || i < 0 || i >= p1.size()) {
                JOptionPane.showMessageDialog(this, "Invalid packet index.", "Error", JOptionPane.ERROR_MESSAGE);
                return;
            }
            new Header(p1, i, ha).setVisible(true);
            this.setVisible(false);
        });

        JButton rawDataButton = new JButton("Get Packet Raw Data");
        rawDataButton.setToolTipText("View the raw data of the selected packet");
        rawDataButton.addActionListener(evt -> {
            if (p1 == null || i < 0 || i >= p1.size()) {
                JOptionPane.showMessageDialog(this, "Invalid packet index.", "Error", JOptionPane.ERROR_MESSAGE);
                return;
            }
            new RawData(p1, i, ha).setVisible(true);
            this.setVisible(false);
        });

        JButton payloadButton = new JButton("Get Packet Payload");
        payloadButton.setToolTipText("View the payload of the selected packet");
        payloadButton.addActionListener(evt -> {
            if (p1 == null || i < 0 || i >= p1.size()) {
                JOptionPane.showMessageDialog(this, "Invalid packet index.", "Error", JOptionPane.ERROR_MESSAGE);
                return;
            }
            new Payload(p1, i, ha).setVisible(true);
            this.setVisible(false);
        });

        JButton lengthButton = new JButton("Get Packet Length");
        lengthButton.setToolTipText("View the length of the selected packet");
        lengthButton.addActionListener(evt -> {
            if (p1 == null || i < 0 || i >= p1.size()) {
                JOptionPane.showMessageDialog(this, "Invalid packet index.", "Error", JOptionPane.ERROR_MESSAGE);
                return;
            }
            new Length(p1, i, ha).setVisible(true);
            this.setVisible(false);
        });

        JButton statsButton = new JButton("Check Statistics");
        statsButton.setToolTipText("View packet statistics");
        statsButton.addActionListener(evt -> {
            new CheckStats(p1, i, ha).setVisible(true);
            this.setVisible(false);
        });

        // ─── Feature 1: Explain with AI Button ───
        JButton explainButton = new JButton("Explain with AI");
        explainButton.setToolTipText("Send this packet to Gemini AI for analysis");
        explainButton.addActionListener(evt -> {
            if (p1 == null || i < 0 || i >= p1.size()) {
                JOptionPane.showMessageDialog(this, "Invalid packet index.", "Error", JOptionPane.ERROR_MESSAGE);
                return;
            }
            explainWithAI();
        });

        // ─── Feature 6: Export Dropdown ───
        JPanel exportPanel = new JPanel(new BorderLayout(5, 0));
        JComboBox<String> exportCombo = new JComboBox<>(new String[]{"PCAP", "CSV", "JSON"});
        JButton exportButton = new JButton("Export");
        exportButton.setToolTipText("Export all captured packets in the selected format");
        exportButton.addActionListener(evt -> {
            String format = (String) exportCombo.getSelectedItem();
            exportPackets(format);
        });
        exportPanel.add(exportCombo, BorderLayout.CENTER);
        exportPanel.add(exportButton, BorderLayout.EAST);

        // Empty placeholder for grid alignment
        JPanel spacer = new JPanel();

        buttonPanel.add(headerButton);
        buttonPanel.add(rawDataButton);
        buttonPanel.add(payloadButton);
        buttonPanel.add(lengthButton);
        buttonPanel.add(statsButton);
        buttonPanel.add(explainButton);
        buttonPanel.add(exportPanel);
        buttonPanel.add(spacer);
        // 9th slot empty for grid balance

        // Footer Panel
        JPanel footerPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 10));
        footerPanel.setBorder(BorderFactory.createEmptyBorder(10, 20, 10, 20));

        JButton exitButton = new JButton("Exit");
        exitButton.setToolTipText("Exit the application");
        exitButton.addActionListener(evt -> System.exit(0));
        footerPanel.add(exitButton);

        // Add Panels to Frame
        add(headerPanel, BorderLayout.NORTH);
        add(buttonPanel, BorderLayout.CENTER);
        add(footerPanel, BorderLayout.SOUTH);

        setLocationRelativeTo(null); // Center the window
        setVisible(true);
    }

    /**
     * Feature 1: Send packet data to Gemini AI for explanation.
     */
    private void explainWithAI() {
        Packet packet = p1.get(i);
        String headerText = packet.getHeader() != null ? packet.getHeader().toString() : "N/A";
        String payloadText = packet.getPayload() != null ? packet.getPayload().toString() : "N/A";
        String packetData = "Header: " + headerText + "\nPayload: " + payloadText;

        // Show loading dialog
        JDialog loadingDialog = new JDialog(this, "Analyzing...", false);
        loadingDialog.setSize(300, 80);
        loadingDialog.setLocationRelativeTo(this);
        JProgressBar pb = new JProgressBar();
        pb.setIndeterminate(true);
        pb.setString("Sending to Gemini AI...");
        pb.setStringPainted(true);
        loadingDialog.add(pb);
        loadingDialog.setVisible(true);

        // Background thread for API call
        new Thread(() -> {
            try {
                String explanation = GeminiExplainer.explainPacket(packetData);
                SwingUtilities.invokeLater(() -> {
                    loadingDialog.dispose();
                    // Show result in a scrollable dialog
                    JTextArea resultArea = new JTextArea(explanation);
                    resultArea.setEditable(false);
                    resultArea.setLineWrap(true);
                    resultArea.setWrapStyleWord(true);
                    resultArea.setFont(new Font("Arial", Font.PLAIN, 14));
                    JScrollPane scroll = new JScrollPane(resultArea);
                    scroll.setPreferredSize(new Dimension(600, 400));

                    JOptionPane.showMessageDialog(this, scroll,
                            "AI Packet Analysis", JOptionPane.INFORMATION_MESSAGE);
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> {
                    loadingDialog.dispose();
                    JOptionPane.showMessageDialog(this,
                            "AI analysis failed: " + ex.getMessage(),
                            "Error", JOptionPane.ERROR_MESSAGE);
                });
            }
        }, "gemini-api-thread").start();
    }

    /**
     * Feature 6: Export packets in the selected format.
     */
    private void exportPackets(String format) {
        if (p1 == null || p1.isEmpty()) {
            JOptionPane.showMessageDialog(this, "No packets to export.", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        String extension;
        switch (format) {
            case "CSV": extension = "csv"; break;
            case "JSON": extension = "json"; break;
            default: extension = "pcap"; break;
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("capture." + extension));
        chooser.setDialogTitle("Export as " + format);
        int result = chooser.showSaveDialog(this);
        if (result != JFileChooser.APPROVE_OPTION) return;

        File target = chooser.getSelectedFile();
        try {
            switch (format) {
                case "CSV":
                    ExportManager.exportCSV(p1, target);
                    break;
                case "JSON":
                    ExportManager.exportJSON(p1, target);
                    break;
                case "PCAP":
                    if (ha == null) {
                        JOptionPane.showMessageDialog(this, "PCAP export requires an active capture handle.", "Error", JOptionPane.ERROR_MESSAGE);
                        return;
                    }
                    ExportManager.exportPCAP(p1, ha, target);
                    break;
            }
            JOptionPane.showMessageDialog(this,
                    "Exported " + p1.size() + " packets to:\n" + target.getAbsolutePath(),
                    "Export Successful", JOptionPane.INFORMATION_MESSAGE);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this,
                    "Export failed: " + ex.getMessage(),
                    "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private JLabel jLabel4;

    public static void main(String args[]) {
        java.awt.EventQueue.invokeLater(() -> {
            // For testing, instantiate with empty packet list
            new PacketDetails(new ArrayList<>(), 0, null).setVisible(true);
        });
    }
}
