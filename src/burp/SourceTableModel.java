package burp;

import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/**
 * 第一张表（原始流量）的 Model
 * 修复点：列表加上限，超限删除最老的记录，避免长时间运行内存溢出
 */
public class SourceTableModel extends AbstractTableModel {

    private static final int MAX_ROWS = 3000;
    private static final String[] COLS = {"#", "来源", "URL", "返回包长度", "状态"};

    private final List<LogEntry> rows = new ArrayList<LogEntry>();

    public synchronized void add(LogEntry e) {
        rows.add(e);
        while (rows.size() > MAX_ROWS) {
            rows.remove(0);
        }
        fireChanged();
    }

    public synchronized void clear() {
        rows.clear();
        fireChanged();
    }

    /** 扫描线程里也会调用，统一丢到 EDT 刷新，避免 Swing 线程问题 */
    private void fireChanged() {
        SwingUtilities.invokeLater(new Runnable() {
            @Override
            public void run() {
                fireTableDataChanged();
            }
        });
    }

    public synchronized LogEntry get(int rowIndex) {
        if (rowIndex < 0 || rowIndex >= rows.size()) {
            return null;
        }
        return rows.get(rowIndex);
    }

    /** 找到某 md5 对应的原始记录并更新状态 */
    public synchronized void setStateByMd5(String md5, String state) {
        for (LogEntry e : rows) {
            if (e.dataMd5 != null && e.dataMd5.equals(md5)) {
                e.state = state;
            }
        }
        fireChanged();
    }

    public synchronized void removeByMd5(String md5) {
        List<LogEntry> toRemove = new ArrayList<LogEntry>();
        for (LogEntry e : rows) {
            if (e.dataMd5 != null && e.dataMd5.equals(md5)) {
                toRemove.add(e);
            }
        }
        rows.removeAll(toRemove);
        fireChanged();
    }

    /**
     * 删除"扫描完但什么都没命中"的历史行（状态形如 轻度 end! / 中度 end! / 深度 end!，不带任何类型）
     * @return 删掉的行数
     */
    public synchronized int removeClean() {
        List<LogEntry> toRemove = new ArrayList<LogEntry>();
        for (LogEntry e : rows) {
            if (e.state != null && e.state.matches("(轻度|中度|深度) end!")) {
                toRemove.add(e);
            }
        }
        rows.removeAll(toRemove);
        fireChanged();
        return toRemove.size();
    }

    @Override
    public synchronized int getRowCount() {
        return rows.size();
    }

    @Override
    public int getColumnCount() {
        return COLS.length;
    }

    @Override
    public String getColumnName(int columnIndex) {
        return COLS[columnIndex];
    }

    @Override
    public Class<?> getColumnClass(int columnIndex) {
        return String.class;
    }

    @Override
    public synchronized Object getValueAt(int rowIndex, int columnIndex) {
        LogEntry e = rows.get(rowIndex);
        switch (columnIndex) {
            case 0: return e.id;
            case 1: return e.source;
            case 2: return String.valueOf(e.url);
            case 3: return e.responseLength();
            case 4: return e.state;
            default: return "";
        }
    }
}
