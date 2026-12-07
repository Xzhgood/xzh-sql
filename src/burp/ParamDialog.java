package burp;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.UserInterface;
import burp.core.ParamLocator;
import burp.core.ParamSlot;

import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Frame;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.KeyEvent;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * "选择参数发送到深度检测"的对话框
 *
 * 列出选中请求里可测试的参数位（URL / Body / JSON），勾选要测的，
 * 确定后返回每个请求被选中的参数标识（ParamSlot.uid()）。
 */
final class ParamDialog extends JDialog {

    /** 选定结果：某个请求 + 要测的参数标识 */
    static final class Pick {
        final HttpRequestResponse message;
        final Set<String> keys;

        Pick(HttpRequestResponse message, Set<String> keys) {
            this.message = message;
            this.keys = keys;
        }
    }

    private static final int MAX_VALUE_SHOWN = 80;

    /** 每行：{勾选框, 所属请求, 参数标识} */
    private final List<Object[]> rows = new ArrayList<Object[]>();
    private final List<JCheckBox> boxes = new ArrayList<JCheckBox>();
    private boolean confirmed;

    private ParamDialog(String title) {
        super((Frame) null, title, true);
    }

    /**
     * 弹出对话框。
     * @return 选定结果（只含勾选了参数的请求）；取消返回 null
     */
    static List<Pick> choose(final Component parent, final UserInterface ui, final List<HttpRequestResponse> messages) {
        if (!SwingUtilities.isEventDispatchThread()) {
            final java.util.concurrent.atomic.AtomicReference<List<Pick>> result =
                    new java.util.concurrent.atomic.AtomicReference<List<Pick>>();
            try {
                SwingUtilities.invokeAndWait(() -> result.set(choose(parent, ui, messages)));
            } catch (Exception e) {
                return null;
            }
            return result.get();
        }

        // 枚举每个请求的可测参数
        final ParamDialog dialog = new ParamDialog("选择参数发送到深度检测");
        Box list = Box.createVerticalBox();
        boolean any = false;
        for (int i = 0; i < messages.size(); i++) {
            final HttpRequestResponse m = messages.get(i);
            List<ParamSlot> slots;
            try {
                slots = ParamLocator.locate(m.request()).slots;
            } catch (Exception e) {
                slots = new ArrayList<ParamSlot>();
            }
            if (slots.isEmpty()) {
                continue;
            }
            any = true;
            JLabel header = new JLabel("请求 " + (i + 1) + "：" + describe(m));
            theme(ui, header);
            list.add(Box.createVerticalStrut(8));
            list.add(header);
            for (ParamSlot p : slots) {
                JCheckBox cb = new JCheckBox(p.typeLabel() + "　" + p.name + " = " + abbreviate(p.value), true);
                theme(ui, cb);
                dialog.rows.add(new Object[]{cb, m, p.uid()});
                dialog.boxes.add(cb);
                list.add(cb);
            }
        }
        if (!any) {
            return new ArrayList<Pick>();
        }

        // 顶部：说明 + 全选/全不选
        JLabel tip = new JLabel("勾选要用【深度检测】测试的参数（每个参数约 48 个请求，时间盲注命中时每包等 5 秒）");
        JButton all = new JButton("全选");
        JButton none = new JButton("全不选");
        JButton start = new JButton("开始检测");
        JButton cancel = new JButton("取消");
        JPanel top = new JPanel(new BorderLayout());
        JPanel buttons = new JPanel();
        buttons.add(all);
        buttons.add(none);
        top.add(tip, BorderLayout.NORTH);
        top.add(buttons, BorderLayout.SOUTH);

        // 底部：确定/取消
        JPanel bottom = new JPanel();
        bottom.add(start);
        bottom.add(cancel);

        JScrollPane scroll = new JScrollPane(list);
        dialog.getContentPane().add(top, BorderLayout.NORTH);
        dialog.getContentPane().add(scroll, BorderLayout.CENTER);
        dialog.getContentPane().add(bottom, BorderLayout.SOUTH);
        theme(ui, tip, all, none, start, cancel, buttons, top, bottom, scroll, list);

        ActionListener toggle = new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                boolean on = e.getSource() == all;
                for (JCheckBox cb : dialog.boxes) {
                    cb.setSelected(on);
                }
            }
        };
        all.addActionListener(toggle);
        none.addActionListener(toggle);
        start.addActionListener(new ActionListener() {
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
        dialog.getRootPane().setDefaultButton(start);
        // Esc 关闭
        dialog.getRootPane().registerKeyboardAction(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                dialog.dispose();
            }
        }, KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), JComponent.WHEN_IN_FOCUSED_WINDOW);

        int height = Math.min(640, 150 + dialog.boxes.size() * 24 + 20 * messages.size());
        dialog.setSize(new Dimension(620, height));
        dialog.setLocationRelativeTo(parent == null ? null : SwingUtilities.getWindowAncestor(parent));
        dialog.setAlwaysOnTop(true);
        dialog.setVisible(true); // 模态，关闭后返回
        dialog.setAlwaysOnTop(false);

        return dialog.confirmed ? dialog.collect() : null;
    }

    private static void theme(UserInterface ui, Component... components) {
        if (ui == null) {
            return;
        }
        for (Component c : components) {
            try {
                ui.applyThemeToComponent(c);
            } catch (Exception ignore) {
                // 主题应用失败不影响功能
            }
        }
    }

    /** 按请求归并被勾选的参数；一个都没勾的请求不出现 */
    private List<Pick> collect() {
        List<Pick> picks = new ArrayList<Pick>();
        for (Object[] row : rows) {
            if (!((JCheckBox) row[0]).isSelected()) {
                continue;
            }
            Pick pick = null;
            for (Pick p : picks) {
                if (p.message == row[1]) {
                    pick = p;
                    break;
                }
            }
            if (pick == null) {
                pick = new Pick((HttpRequestResponse) row[1], new LinkedHashSet<String>());
                picks.add(pick);
            }
            pick.keys.add((String) row[2]);
        }
        return picks;
    }

    private static String describe(HttpRequestResponse m) {
        try {
            HttpRequest req = m.request();
            String url = String.valueOf(req.url());
            int q = url.indexOf('?');
            return req.method() + " " + (q >= 0 ? url.substring(0, q) : url);
        } catch (Exception e) {
            return "";
        }
    }

    private static String abbreviate(String s) {
        if (s == null) {
            return "";
        }
        String one = s.replaceAll("[\\r\\n\\t]+", " ");
        return one.length() > MAX_VALUE_SHOWN ? one.substring(0, MAX_VALUE_SHOWN) + "…" : one;
    }
}
