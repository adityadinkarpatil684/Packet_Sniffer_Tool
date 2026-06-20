package com.first.src;

import java.util.List;
import java.util.*;
import com.first.ViewPackets;
import com.first.DatabaseManager;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.*;
import org.pcap4j.packet.Packet;
import javax.swing.*;
import javax.swing.table.*;
import java.awt.*;
import java.io.File;
import com.formdev.flatlaf.FlatLightLaf;

public class Main extends javax.swing.JFrame {

    int index = -1;
    List<PcapNetworkInterface> device = null;       // list of network interfaces

    public Main() {
        // Set FlatLaf look and feel
        try {
            // Set FlatLaf look and feel for the GUI
            UIManager.setLookAndFeel(new FlatLightLaf());
        } catch (Exception ex) {
            System.err.println("Failed to initialize FlatLaf");
        }
        initComponents();
    }

    private void initComponents() {
        setTitle("Network Packet Sniffer");
        setDefaultCloseOperation(javax.swing.WindowConstants.EXIT_ON_CLOSE);
        setSize(800, 600);
        setLayout(new BorderLayout());

        JPanel headerPanel = new JPanel();
        headerPanel.setLayout(new BorderLayout());
        JLabel headerLabel = new JLabel("NETWORK PACKET SNIFFER", SwingConstants.CENTER);
        headerLabel.setFont(new Font("Arial", Font.BOLD, 24));
        headerLabel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        headerPanel.add(headerLabel, BorderLayout.CENTER);

        JPanel mainPanel = new JPanel(); // main panel for displaying interface list
        mainPanel.setLayout(new BorderLayout(10, 10));
        mainPanel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));
        
        //listModel stores interface names.
        //JList is used to display the interface names.
//When an interface is selected, its description is displayed in jLabel6.

        DefaultListModel<String> listModel = new DefaultListModel<>();
        JList<String> jList1 = new JList<>(listModel);
        jList1.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        jList1.addListSelectionListener(evt -> {
            index = jList1.getSelectedIndex();
            if (index >= 0 && device != null && index < device.size()) {
                jLabel6.setText(device.get(index).getDescription());
            }
        });

        JScrollPane listScrollPane = new JScrollPane(jList1); // Scroll pane for the list of interfaces
        mainPanel.add(listScrollPane, BorderLayout.CENTER); // Adds the scroll pane to the main panel

        JPanel infoPanel = new JPanel(); // info panel for displaying selected interface description
        infoPanel.setLayout(new GridLayout(2, 1));
        JLabel jLabel1 = new JLabel("Selected Interface:");
        jLabel6 = new JLabel("");
        jLabel6.setFont(new Font("Arial", Font.PLAIN, 14));
        infoPanel.add(jLabel1);
        infoPanel.add(jLabel6);
        mainPanel.add(infoPanel, BorderLayout.SOUTH);

        JPanel buttonPanel = new JPanel();
        buttonPanel.setLayout(new FlowLayout(FlowLayout.CENTER, 10, 10));

        JButton jButton1 = new JButton("Check Available Interfaces");
        jButton1.addActionListener(evt -> {
            try {
                device = Pcaps.findAllDevs(); // Finds all network interfaces
                listModel.clear(); // Clears the list of interfaces
                for (int i = 0; i < device.size(); i++) {
                    listModel.addElement((i + 1) + ". Name: " + device.get(i).getName() + " | Description: " + device.get(i).getDescription());
                    // Adds the interface name and description to the list
                }
            } catch (PcapNativeException e) {
                JOptionPane.showMessageDialog(this, "Error finding network interfaces: " + e.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
                e.printStackTrace();
            }
        });
        buttonPanel.add(jButton1);

        JButton jButton2 = new JButton("View Packets");
        jButton2.addActionListener(evt -> {
            if (device == null || device.isEmpty()) {
                JOptionPane.showMessageDialog(this, "Please check available interfaces first.", "Error", JOptionPane.ERROR_MESSAGE);
            } else if (index >= 0 && index < device.size()) {
                new ViewPackets(device, index).setVisible(true); // Shows the view packets window
                this.setVisible(false); // Hides the main window
            } else {
                JOptionPane.showMessageDialog(this, "Please select an interface.", "Error", JOptionPane.ERROR_MESSAGE);
            }
        });
        buttonPanel.add(jButton2);

        // ─── Feature 7: Open PCAP File Button ───
        JButton openPcapButton = new JButton("Open PCAP File");
        openPcapButton.setToolTipText("Import and replay a saved PCAP capture file");
        openPcapButton.addActionListener(evt -> {
            JFileChooser chooser = new JFileChooser();
            chooser.setDialogTitle("Open PCAP File");
            chooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("PCAP Files", "pcap", "pcapng", "cap"));
            int result = chooser.showOpenDialog(this);
            if (result == JFileChooser.APPROVE_OPTION) {
                File selectedFile = chooser.getSelectedFile();
                if (!selectedFile.exists()) {
                    JOptionPane.showMessageDialog(this, "File not found: " + selectedFile.getAbsolutePath(), "Error", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                // Ask for replay speed
                String[] speeds = {"1x (Real-time)", "5x (Fast)", "Instant"};
                String speed = (String) JOptionPane.showInputDialog(this, "Select replay speed:",
                        "Replay Speed", JOptionPane.QUESTION_MESSAGE, null, speeds, speeds[2]);
                if (speed == null) return;

                int replayMode = 2; // default instant
                if (speed.startsWith("1x")) replayMode = 0;
                else if (speed.startsWith("5x")) replayMode = 1;

                new ViewPackets(selectedFile, replayMode).setVisible(true);
                this.setVisible(false);
            }
        });
        buttonPanel.add(openPcapButton);

        // ─── Feature 5: Load Previous Session Button ───
        JButton loadSessionButton = new JButton("Load Previous Session");
        loadSessionButton.setToolTipText("Load packets from a previously saved capture session");
        loadSessionButton.addActionListener(evt -> {
            try {
                DatabaseManager dbMgr = new DatabaseManager();
                List<String[]> sessions = dbMgr.getSessions();
                dbMgr.close();

                if (sessions.isEmpty()) {
                    JOptionPane.showMessageDialog(this, "No previous sessions found in the database.", "Info", JOptionPane.INFORMATION_MESSAGE);
                    return;
                }

                // Show sessions in a dialog with a JTable
                JDialog dialog = new JDialog(this, "Previous Sessions", true);
                dialog.setSize(600, 400);
                dialog.setLayout(new BorderLayout(10, 10));
                dialog.setLocationRelativeTo(this);

                String[] columnNames = {"Session ID", "Start Time", "Packets"};
                String[][] data = sessions.toArray(new String[0][]);
                JTable table = new JTable(data, columnNames);
                table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
                table.setFillsViewportHeight(true);

                JScrollPane sp = new JScrollPane(table);
                sp.setBorder(BorderFactory.createEmptyBorder(10, 10, 5, 10));
                dialog.add(sp, BorderLayout.CENTER);

                JPanel btnPanel = new JPanel(new FlowLayout(FlowLayout.CENTER));
                JButton loadBtn = new JButton("Load Selected Session");
                loadBtn.addActionListener(e -> {
                    int row = table.getSelectedRow();
                    if (row < 0) {
                        JOptionPane.showMessageDialog(dialog, "Please select a session.", "Error", JOptionPane.ERROR_MESSAGE);
                        return;
                    }
                    String sessionId = (String) table.getValueAt(row, 0);
                    DatabaseManager db2 = new DatabaseManager();
                    List<String[]> packetRows = db2.loadSession(sessionId);
                    db2.close();

                    if (packetRows.isEmpty()) {
                        JOptionPane.showMessageDialog(dialog, "No packets found for this session.", "Info", JOptionPane.INFORMATION_MESSAGE);
                        return;
                    }

                    // Show loaded packets in a results window
                    dialog.dispose();
                    showLoadedSession(sessionId, packetRows);
                });
                btnPanel.add(loadBtn);

                JButton cancelBtn = new JButton("Cancel");
                cancelBtn.addActionListener(e -> dialog.dispose());
                btnPanel.add(cancelBtn);

                dialog.add(btnPanel, BorderLayout.SOUTH);
                dialog.setVisible(true);

            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "Error loading sessions: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
            }
        });
        buttonPanel.add(loadSessionButton);

        JButton jButton3 = new JButton("Exit");
        jButton3.addActionListener(evt -> System.exit(0)); // Exits the application
        buttonPanel.add(jButton3);

        add(headerPanel, BorderLayout.NORTH);
        add(mainPanel, BorderLayout.CENTER);
        add(buttonPanel, BorderLayout.SOUTH);

        setLocationRelativeTo(null); // Center the window
        setVisible(true);
    }

    /**
     * Show a window displaying packets loaded from a previous database session.
     */
    private void showLoadedSession(String sessionId, List<String[]> packetRows) {
        JFrame frame = new JFrame("Previous Session: " + sessionId);
        frame.setSize(900, 600);
        frame.setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
        frame.setLayout(new BorderLayout());

        JLabel header = new JLabel("SESSION: " + sessionId + " (" + packetRows.size() + " packets)", SwingConstants.CENTER);
        header.setFont(new Font("Arial", Font.BOLD, 18));
        header.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        frame.add(header, BorderLayout.NORTH);

        String[] cols = {"Timestamp", "Src IP", "Dst IP", "Protocol", "Length", "Summary"};
        String[][] data = packetRows.toArray(new String[0][]);
        JTable table = new JTable(data, cols);
        table.setFillsViewportHeight(true);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_ALL_COLUMNS);
        frame.add(new JScrollPane(table), BorderLayout.CENTER);

        JPanel btnPanel = new JPanel(new FlowLayout());
        JButton closeBtn = new JButton("Close");
        closeBtn.addActionListener(e -> {
            frame.dispose();
            this.setVisible(true);
        });
        btnPanel.add(closeBtn);
        frame.add(btnPanel, BorderLayout.SOUTH);

        frame.setLocationRelativeTo(null);
        frame.setVisible(true);
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(Main::new);
    }

    private JLabel jLabel6;
}
