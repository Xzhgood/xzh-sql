package burp;

import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/**
 * 第二张表（攻击流量）的 Model
 * 全量攻击记录存 attackRows，展示层按当前选中原始请求的 md5 过滤。
 * 修复点：旧版用 == 比较 md5 字符串（引用相等，靠巧合工作），这里用 equals；
 *         记录数加上限。
 */
public class AttackTableModel extends AbstractTableModel {

    private static final int MAX_ROWS = 6000;
    private static final String[] COLS = {"参数", "payload", "返回包长度", "变化", "相似度", "用时", "响应码"};

    private final List<LogEntry> attackRows = new ArrayList<LogEntry>();
    private final List<LogEntry> displayRows = new ArrayList<LogEntry>();
    private volatile String filterMd5 = null;

    public synchronized void add(LogEntry e) {
        attackRows.add(e);
        while (attackRows.size() > MAX_ROWS) {
            attackRows.remove(0);
        }
        if (e.dataMd5 != null && e.dataMd5.equals(filterMd5)) {
            displayRows.add(e);
        }
        fireChanged();
    }

    private void fireChanged() {
        SwingUtilities.invokeLater(new Runnable() {
            @Override
            public void run() {
                fireTableDataChanged();
            }
        });
    }

    /** 某行的标记被回填后刷新显示 */
    public void refresh() {
        fireChanged();
    }

    /** 最近一次加入的行（攻击记录只在扫描线程里逐条加入，随后立即取回） */
    public synchronized LogEntry lastAdded() {
        return attackRows.isEmpty() ? null : attackRows.get(attackRows.size() - 1);
    }

    /** 某参数的攻击记录条数 */
    public synchronized int rowsFor(String paramName) {
        int n = 0;
        for (LogEntry e : attackRows) {
            if (paramName.equals(e.parameter)) {
                n++;
            }
        }
        return n;
    }

    /** 全部攻击记录的快照（测试与诊断用） */
    public synchronized List<LogEntry> rows() {
        return new ArrayList<LogEntry>(attackRows);
    }

    /** 切换选中的原始请求，重算展示列表 */
    public synchronized void setFilter(String md5) {
        this.filterMd5 = md5;
        displayRows.clear();
        if (md5 != null) {
            for (LogEntry e : attackRows) {
                if (e.dataMd5 != null && e.dataMd5.equals(md5)) {
                    displayRows.add(e);
                }
            }
        }
        fireChanged();
    }

    public synchronized void clear() {
        attackRows.clear();
        displayRows.clear();
        fireChanged();
    }

    public synchronized LogEntry getDisplay(int rowIndex) {
        if (rowIndex < 0 || rowIndex >= displayRows.size()) {
            return null;
        }
        return displayRows.get(rowIndex);
    }

    @Override
    public synchronized int getRowCount() {
        return displayRows.size();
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
        LogEntry e = displayRows.get(rowIndex);
        switch (columnIndex) {
            case 0: return e.parameter;
            case 1: return e.value;
            case 2: return e.responseLength();
            case 3: return e.change;
            case 4: return e.similarity;
            case 5: return e.times;
            case 6: return e.responseCode;
            default: return "";
        }
    }
}
