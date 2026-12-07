package burp.sqlmap;

import burp.api.montoya.ui.UserInterface;

import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Frame;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.KeyEvent;

/**
 * "发送到 sqlmap"前确认命令的对话框（参考明洞的命令预览）
 *
 * 上面是命令模板，可以改；下面实时显示替换了请求文件路径之后实际要执行的命令。
 * 点"运行"时把模板返回，调用方负责记住它，下次打开 Burp 还是这条命令。
 */
public final class SqlmapDialog extends JDialog {

    private static final String HINT = "%R 会替换成请求文件路径；也可以点「选择sqlmap路径」自动填命令；改过的命令会记住";

    private final JTextArea command = new JTextArea(2, 64);
    private final JTextArea preview = new JTextArea(2, 64);
    private final String requestFile;
    private boolean confirmed;

    private SqlmapDialog(String remembered, String requestFile) {
        super((Frame) null, "发送到 sqlmap", true);
        this.requestFile = requestFile;
        command.setText(remembered);
        command.setLineWrap(true);
        command.setWrapStyleWord(true);
        preview.setEditable(false);
        preview.setLineWrap(true);
        preview.setWrapStyleWord(true);
        refresh();
        command.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                refresh();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                refresh();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                refresh();
            }
        });
    }

    /**
     * 弹出对话框
     * @return 确认后的命令模板；取消返回 null
     */
    public static String choose(final Component parent, final UserInterface ui, final String remembered,
                         final String requestFile) {
        if (!SwingUtilities.isEventDispatchThread()) {
            final String[] result = new String[1];
            try {
                SwingUtilities.invokeAndWait(() -> result[0] = choose(parent, ui, remembered, requestFile));
            } catch (Exception e) {
                return null;
            }
            return result[0];
        }

        final SqlmapDialog dialog = new SqlmapDialog(remembered == null ? "" : remembered.trim(), requestFile);
        JLabel hint = new JLabel("sqlmap 命令（" + HINT + "）");
        JLabel previewLabel = new JLabel("实际执行：");
        JButton browse = new JButton("选择sqlmap路径");
        JButton run = new JButton("运行");
        JButton cancel = new JButton("取消");
        JPanel top = new JPanel(new BorderLayout(0, 4));
        top.add(hint, BorderLayout.NORTH);
        top.add(new JScrollPane(dialog.command), BorderLayout.CENTER);
        JPanel bottom = new JPanel(new BorderLayout(0, 4));
        bottom.add(previewLabel, BorderLayout.NORTH);
        bottom.add(new JScrollPane(dialog.preview), BorderLayout.CENTER);
        JPanel buttons = new JPanel();
        buttons.add(browse);
        buttons.add(run);
        buttons.add(cancel);
        bottom.add(buttons, BorderLayout.SOUTH);

        dialog.getContentPane().add(top, BorderLayout.NORTH);
        dialog.getContentPane().add(bottom, BorderLayout.SOUTH);
        for (JComponent c : new JComponent[]{hint, previewLabel, browse, run, cancel, buttons, top, bottom,
                dialog.command, dialog.preview}) {
            if (ui != null) {
                try {
                    ui.applyThemeToComponent(c);
                } catch (Exception ignore) {
                    // 主题应用失败不影响功能
                }
            }
        }

        // 选 sqlmap 的路径（文件或所在目录），自动填出命令模板
        browse.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                javax.swing.JFileChooser chooser = new javax.swing.JFileChooser();
                chooser.setDialogTitle("选择 sqlmap.py（或它所在的目录）");
                chooser.setFileSelectionMode(javax.swing.JFileChooser.FILES_AND_DIRECTORIES);
                chooser.setAcceptAllFileFilterUsed(true);
                int rc = chooser.showOpenDialog(dialog);
                if (rc != javax.swing.JFileChooser.APPROVE_OPTION) {
                    return;
                }
                String os = SqlmapLauncher.os(System.getProperty("os.name", ""));
                String cmd = SqlmapLauncher.commandForPath(os, chooser.getSelectedFile().getAbsolutePath());
                if (cmd == null) {
                    dialog.preview.setText("选中的位置里没有找到 sqlmap.py / sqlmap / sqlmap.exe，请直接选 sqlmap.py 文件");
                } else {
                    dialog.command.setText(cmd);
                }
            }
        });

        run.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                dialog.confirmed = true;
                dialog.dispose();
            }
        });
        cancel.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                dialog.dispose();
            }
        });
        dialog.getRootPane().setDefaultButton(run);
        dialog.getRootPane().registerKeyboardAction(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                dialog.dispose();
            }
        }, KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), JComponent.WHEN_IN_FOCUSED_WINDOW);

        dialog.setMinimumSize(new Dimension(560, 260));
        dialog.pack();
        dialog.setLocationRelativeTo(parent == null ? null : SwingUtilities.getWindowAncestor(parent));
        dialog.setAlwaysOnTop(true);
        dialog.setVisible(true); // 模态，关闭后返回
        dialog.setAlwaysOnTop(false);

        return dialog.confirmed ? dialog.command.getText().trim() : null;
    }

    private void refresh() {
        preview.setText(SqlmapLauncher.render(command.getText().trim(), requestFile));
    }
}
