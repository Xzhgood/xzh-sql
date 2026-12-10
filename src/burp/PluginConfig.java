package burp;

import burp.api.montoya.persistence.Preferences;

/**
 * 配置保存与载入（Montoya 的偏好存储：插件重载、Burp 重启后都还在，不依赖工作目录）
 * 只存需要跨次启动记住的东西；启动插件 / 监听开关属于当次会话的选择，不保存。
 */
public final class PluginConfig {

    private PluginConfig() {
    }

    private static final String K_THRESHOLD = "xzhSql.threshold";
    private static final String K_MODE = "xzhSql.detectMode";
    private static final String K_WHITE_ON = "xzhSql.whiteOn";
    private static final String K_WHITE_DOMAINS = "xzhSql.whiteDomains";
    private static final String K_BLACK_PARAMS = "xzhSql.blackParams";
    private static final String K_SQLMAP = "xzhSql.sqlmapCommand";
    private static final String K_RATE_ON = "xzhSql.rateLimitOn";
    private static final String K_RATE_MS = "xzhSql.rateDelayMs";
    private static final String K_STOP_ON_HIT = "xzhSql.stopOnHit";

    /** 间隔的合法范围（毫秒）：0.05 ~ 60 秒，超出按无效丢弃 */
    private static final long RATE_MS_MIN = 50;
    private static final long RATE_MS_MAX = 60000;

    /** 载入；某一项读不出来就保持默认值，不影响其它项 */
    public static void load(PluginState s, Preferences p) {
        try {
            String v = p.getString(K_THRESHOLD);
            if (v != null) {
                double d = Double.parseDouble(v);
                if (d > 0 && d <= 1) {
                    s.threshold = d;
                }
            }
        } catch (Exception ignore) {
        }
        try {
            Integer mode = p.getInteger(K_MODE);
            if (mode != null && mode >= PluginState.MODE_LIGHT && mode <= PluginState.MODE_DEEP) {
                s.detectMode = mode;
            }
        } catch (Exception ignore) {
        }
        try {
            Boolean on = p.getBoolean(K_WHITE_ON);
            if (on != null) {
                s.whiteOn = on;
            }
        } catch (Exception ignore) {
        }
        try {
            s.whiteDomains = nvl(p.getString(K_WHITE_DOMAINS));
            s.blackParams = nvl(p.getString(K_BLACK_PARAMS));
        } catch (Exception ignore) {
        }
        try {
            String cmd = p.getString(K_SQLMAP);
            if (cmd != null && !cmd.trim().isEmpty()) {
                s.sqlmapCommand = cmd.trim();
            }
        } catch (Exception ignore) {
        }
        try {
            Boolean rateOn = p.getBoolean(K_RATE_ON);
            if (rateOn != null) {
                s.rateLimitOn = rateOn;
            }
        } catch (Exception ignore) {
        }
        try {
            Integer rateMs = p.getInteger(K_RATE_MS);
            if (rateMs != null && rateMs >= RATE_MS_MIN && rateMs <= RATE_MS_MAX) {
                s.rateDelayMs = rateMs;
            }
        } catch (Exception ignore) {
        }
        try {
            Boolean stopOnHit = p.getBoolean(K_STOP_ON_HIT);
            if (stopOnHit != null) {
                s.stopOnHit = stopOnHit;
            }
        } catch (Exception ignore) {
        }
    }

    public static void save(PluginState s, Preferences p) {
        p.setString(K_THRESHOLD, String.valueOf(s.threshold));
        p.setInteger(K_MODE, s.detectMode);
        p.setBoolean(K_WHITE_ON, s.whiteOn);
        p.setString(K_WHITE_DOMAINS, s.whiteDomains == null ? "" : s.whiteDomains);
        p.setString(K_BLACK_PARAMS, s.blackParams == null ? "" : s.blackParams);
        p.setString(K_SQLMAP, s.sqlmapCommand == null ? "" : s.sqlmapCommand.trim());
        p.setBoolean(K_RATE_ON, s.rateLimitOn);
        p.setInteger(K_RATE_MS, (int) Math.max(RATE_MS_MIN, Math.min(RATE_MS_MAX, s.rateDelayMs)));
        p.setBoolean(K_STOP_ON_HIT, s.stopOnHit);
    }

    private static String nvl(String v) {
        return v == null ? "" : v;
    }
}
