package burp;

import burp.sqlmap.SqlmapLauncher;

import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 插件运行时状态与开关
 *  - 全部开关用 volatile，保证界面线程的修改对扫描线程可见
 *  - 去重集合有上限，长时间运行不会一直涨
 *  - 支持按请求手动取消
 */
public class PluginState {

    // ---- 基础开关 ----
    public volatile boolean pluginOn = true;
    public volatile boolean listenRepeater = false;
    public volatile boolean listenProxy = false;

    // ---- 检测模式（三选一；中度在轻度之上追加，深度是单独的一套模板）----
    public static final int MODE_LIGHT = 0;   // 轻度：'、''，纯数字追加 -1、-0
    public static final int MODE_MEDIUM = 1;  // 中度：轻度 + 完整策略链
    public static final int MODE_DEEP = 2;    // 深度：只发深度模板全集
    public volatile int detectMode = MODE_LIGHT;

    public static String modeName(int mode) {
        if (mode == MODE_DEEP) {
            return "深度";
        }
        return mode == MODE_MEDIUM ? "中度" : "轻度";
    }

    // ---- 判定 ----
    public volatile double threshold = 0.9;           // 相似度阈值

    // ---- 过滤 ----
    public volatile boolean whiteOn = false;          // 域名白名单开关
    public volatile String whiteDomains = "";         // 逗号分隔

    /** 参数黑名单：列在里面的参数不测试。逗号分隔；JSON 参数写完整路径或只写末段名都算 */
    public volatile String blackParams = "";

    /** sqlmap 命令模板，%R 替换成请求文件路径 */
    public volatile String sqlmapCommand = SqlmapLauncher.detectCommand();

    // ---- 发包速率 ----
    /** 发包限速开关：开启后全局每隔 rateDelayMs 毫秒放行一条 payload（所有扫描线程共享一个节奏） */
    public volatile boolean rateLimitOn = false;
    /** 两条 payload 之间的最小间隔（毫秒），如 0.5 秒 = 500、1 秒 = 1000 */
    public volatile long rateDelayMs = 1000;

    // ---- 深度检测扫到即停 ----
    /** 深度检测扫到即停：命中（布尔差分 / 报错回显 md5 / 时间盲注确证）后不再发剩余模板 */
    public volatile boolean stopOnHit = false;

    /**
     * 停下后询问用户是否继续完整流程；返回 true = 继续发完剩余模板。
     * 实现方决定交互方式（界面弹窗等）；为 null 时视为用户选择"停下"。
     */
    public interface HitStopHandler {
        boolean askContinueFull(String hitType, String source);
    }

    public volatile HitStopHandler hitStopHandler;

    /** 每个请求（md5）只问一次、记一次决定：true = 用户要完整流程，false = 就此停下 */
    private final java.util.Map<String, Boolean> fullFlowDecisions = new java.util.HashMap<String, Boolean>();

    public synchronized void setFullFlowDecision(String md5, boolean continueFull) {
        fullFlowDecisions.put(md5, continueFull);
    }

    public synchronized boolean fullFlowDecisionMade(String md5) {
        return fullFlowDecisions.containsKey(md5);
    }

    public synchronized boolean isContinueFull(String md5) {
        Boolean d = fullFlowDecisions.get(md5);
        return d != null && d;
    }

    // ---- 去重：md5 -> 已扫描。LinkedHashSet 保序，超限淘汰最早记录 ----
    private static final int MAX_DEDUP = 10000;
    private final Set<String> dedupSet = new LinkedHashSet<String>();

    // ---- 手动取消的请求 md5 ----
    private final Set<String> cancelSet = new LinkedHashSet<String>();

    /** 全局停止：true 时正在跑的扫描跑完当前请求即停，新扫描直接不开始。按钮可再点一次恢复 */
    public volatile boolean stopAll = false;

    public final AtomicInteger idCounter = new AtomicInteger(0);

    /**
     * 去重登记
     * @return true 表示首次出现（需要扫描）；false 表示已存在（跳过）
     */
    public synchronized boolean dedupFirst(String md5) {
        if (dedupSet.contains(md5)) {
            return false;
        }
        dedupSet.add(md5);
        while (dedupSet.size() > MAX_DEDUP) {
            Iterator<String> it = dedupSet.iterator();
            it.next();
            it.remove();
        }
        return true;
    }

    public synchronized void cancel(String md5) {
        cancelSet.add(md5);
    }

    public synchronized boolean isCancelled(String md5) {
        return stopAll || cancelSet.contains(md5);
    }

    public synchronized void clearAll() {
        dedupSet.clear();
        cancelSet.clear();
        fullFlowDecisions.clear();
        idCounter.set(0);
    }

    /**
     * 参数名是否在黑名单里（在的话不测试）
     * 匹配规则：等于完整参数名，或（JSON 参数）等于路径末段名。忽略大小写。
     */
    public boolean isParamBlacklisted(String name) {
        String bp = blackParams;
        if (name == null || bp == null || bp.trim().isEmpty()) {
            return false;
        }
        String n = name.toLowerCase(Locale.ROOT);
        String tail = n;
        int dot = n.lastIndexOf('.');
        if (dot >= 0 && dot < n.length() - 1) {
            tail = n.substring(dot + 1); // user.name → name，list[0].id → id
        }
        for (String p : bp.split("[,，\n]")) {
            String rule = p.trim().toLowerCase(Locale.ROOT);
            if (rule.isEmpty()) {
                continue;
            }
            if (n.equals(rule) || tail.equals(rule)) {
                return true;
            }
        }
        return false;
    }
}
