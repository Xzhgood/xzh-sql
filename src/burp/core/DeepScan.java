package burp.core;

import burp.core.Scanner.ParamHandle;
import burp.core.Scanner.PokeResult;
import burp.detect.ErrDetector;
import burp.util.MyCompare;

import java.util.Set;

/**
 * 中度检测策略链
 *
 * 每条链都是"先开路、再确认"的短路结构：任何一步不符合预期立即放弃该参数，
 * 避免无差别发满所有 payload。
 *
 *  - errDeep：   报错 PoC 集（不含 ' ，由轻度流程覆盖）+ 规则库 → errsql
 *  - stringDeep：' / '' 预检（直接复用轻度响应，不重复发送）→ '+' 或 '||' 回声确认 → stringsql
 *  - numDeep：  -0-0-0 合法运算 → -abc 非法运算对比 → numsql
 *  - orderDeep：Jaccard 比较 ,0 / ,XXXXXX 报错一致、,1 / ,2 恢复正常 → ordersql
 *  - boolDeep： EXP(710) 溢出 → EXP(290) 或 1/0 → 1/1 恢复 → boolsql
 *
 * payload 一律按 URL 表单写法书写（%2B 是 +，%2F 是 /），发往任何位置都由 RequestBuilder 负责编码。
 */
public final class DeepScan {

    private DeepScan() {
    }

    /** 中度检测入口：自动走完所有链，发现的类型写入 types */
    public static void run(ParamHandle h, Set<String> types, String quickBody1, String quickBody2) {
        if (h.isCancelled()) {
            return;
        }

        // 报错增强：发送报错 PoC 集
        errDeep(h, types);
        if (h.isCancelled()) {
            return;
        }

        // 字符链（直接复用轻度已发出的 ' 与 '' 响应）
        if (stringDeep(h, types, quickBody1, quickBody2)) {
            return;
        }

        // 数字链
        if (h.value().matches("[0-9]+") && numDeep(h, types)) {
            return;
        }

        // order 链
        if (orderDeep(h, types)) {
            return;
        }

        // 布尔链
        boolDeep(h, types);
    }

    // ------------------------------------------------------------------
    // 字符链：' / '' 差异 + '+' 或 '||' 回声确认
    // ------------------------------------------------------------------

    /**
     * @return true 表示该参数已出结果（后续链跳过）
     */
    private static boolean stringDeep(ParamHandle h, Set<String> types, String quickBody1, String quickBody2) {
        double thr = h.threshold();
        boolean htmlFlag = h.htmlFlag;

        // 直接复用轻度已发出的 ' 与 '' 响应，不重复发送。
        // 轻度那次没拿到响应（发送失败）时字符链无法预检，放弃该链，不补发。
        if (quickBody1 == null || quickBody2 == null) {
            return false;
        }
        double minSim1 = Scanner.minOf(MyCompare.averageLevenshtein(h.origBody, quickBody1, "", "", htmlFlag));
        if (minSim1 > thr) {
            return false; // 单引号没改变响应 → 不是注入点
        }
        double minSim2 = Scanner.minOf(MyCompare.averageLevenshtein(quickBody1, quickBody2, "", "''", htmlFlag));
        if (minSim2 > thr) {
            return false; // 双引号与单引号相同 → 不是 SQL 注入
        }

        // 步骤 3：'+' 回声确认
        PokeResult r3 = h.pokeAndLog("'%2B'");
        if (r3 == null) {
            return false;
        }
        double maxSim3 = Scanner.maxOf(MyCompare.averageLevenshtein(h.origBody, r3.body, "", "['+]", htmlFlag));
        if (maxSim3 > thr) {
            hit(h, r3, maxSim3, types, "stringsql");
            return true;
        }

        // 步骤 4：'||' 备选连接（Oracle/PostgreSQL）
        PokeResult r4 = h.pokeAndLog("'||'");
        if (r4 == null) {
            return false;
        }
        double maxSim4 = Scanner.maxOf(MyCompare.averageLevenshtein(h.origBody, r4.body, "", "['|]", htmlFlag));
        if (maxSim4 > thr) {
            hit(h, r4, maxSim4, types, "stringsql");
            return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // 数字链：-0-0-0 合法运算 / -abc 非法运算
    // ------------------------------------------------------------------

    private static boolean numDeep(ParamHandle h, Set<String> types) {
        double thr = h.threshold();
        boolean htmlFlag = h.htmlFlag;

        PokeResult r1 = h.pokeAndLog("-0-0-0");
        if (r1 == null) {
            return false;
        }
        double maxSim1 = Scanner.maxOf(MyCompare.averageLevenshtein(h.origBody, r1.body, "", "-0-0-0", htmlFlag));
        if (maxSim1 <= thr) {
            return false; // 合法算术没保持相似 → 不是数字注入点
        }

        PokeResult r2 = h.pokeAndLog("-abc");
        if (r2 == null) {
            return false;
        }
        double minSim2Source = Scanner.minOf(MyCompare.averageLevenshtein(h.origBody, r2.body, "", "-abc", htmlFlag));
        if (minSim2Source > thr) {
            return false; // 非法算术仍与原始相似 → 参数没进 SQL
        }
        double minSim2First = Scanner.minOf(MyCompare.averageLevenshtein(r1.body, r2.body, "0-0-0", "abc", htmlFlag));
        if (minSim2First <= thr) {
            hit(h, r2, minSim2First, types, "numsql");
            return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // order 链：Jaccard，,0 与 ,XXXXXX 一致报错，,1 或 ,2 恢复正常
    // ------------------------------------------------------------------

    private static boolean orderDeep(ParamHandle h, Set<String> types) {
        if (h.value().isEmpty()) {
            return false;
        }
        double thr = h.threshold();
        boolean htmlFlag = h.htmlFlag;

        PokeResult r1 = h.pokeAndLog(",0");
        if (r1 == null) {
            return false;
        }
        if (Scanner.minOf(MyCompare.averageJaccard(h.origBody, r1.body, "", "", htmlFlag)) > thr) {
            return false;
        }

        PokeResult r2 = h.pokeAndLog(",XXXXXX");
        if (r2 == null) {
            return false;
        }
        if (Scanner.minOf(MyCompare.averageJaccard(h.origBody, r2.body, "", "", htmlFlag)) > thr) {
            return false;
        }

        // 两个无效输入的报错页应彼此相似
        if (Scanner.maxOf(MyCompare.averageJaccard(r1.body, r2.body, "", "", htmlFlag)) <= thr) {
            return false;
        }

        // ,1 应恢复正常（与原始相似，且与 ,0 报错页不同）
        PokeResult r4a = h.pokeAndLog(",1");
        if (r4a != null) {
            double maxSim4a = Scanner.maxOf(MyCompare.averageJaccard(h.origBody, r4a.body, "", "", htmlFlag));
            double minSim4aVs1 = Scanner.minOf(MyCompare.averageJaccard(r1.body, r4a.body, "", "", htmlFlag));
            if (maxSim4a > thr && minSim4aVs1 <= thr) {
                hit(h, r4a, maxSim4a, types, "ordersql");
                return true;
            }
        }

        PokeResult r4b = h.pokeAndLog(",2");
        if (r4b == null) {
            return false;
        }
        double maxSim4b = Scanner.maxOf(MyCompare.averageJaccard(h.origBody, r4b.body, "", "", htmlFlag));
        double minSim4bVs1 = Scanner.minOf(MyCompare.averageJaccard(r1.body, r4b.body, "", "", htmlFlag));
        if (maxSim4b > thr && minSim4bVs1 <= thr) {
            hit(h, r4b, maxSim4b, types, "ordersql");
            return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // 布尔链：EXP(710) 溢出 / EXP(290) 正常 / 1-0、1-1 对
    // ------------------------------------------------------------------

    private static void boolDeep(ParamHandle h, Set<String> types) {
        double thr = h.threshold();
        boolean htmlFlag = h.htmlFlag;

        PokeResult r1 = h.pokeAndLog("'||EXP(710)||'");
        if (r1 == null) {
            return;
        }
        if (Scanner.minOf(MyCompare.averageLevenshtein(h.origBody, r1.body, "", "", htmlFlag)) > thr) {
            return; // 溢出没生效 → 不是注入点
        }

        PokeResult r2 = h.pokeAndLog("'||EXP(290)||'");
        if (r2 == null) {
            return;
        }
        String referenceBody;
        if (Scanner.minOf(MyCompare.averageLevenshtein(r1.body, r2.body, "", "", htmlFlag)) <= thr) {
            referenceBody = r2.body; // 主路径成立
        } else {
            // 备选路径：'||1/0||'
            PokeResult r2b = h.pokeAndLog("'||1%2F0||'");
            if (r2b == null) {
                return;
            }
            if (Scanner.maxOf(MyCompare.averageLevenshtein(h.origBody, r2b.body, "", "'||1/0||'", htmlFlag)) <= thr) {
                return;
            }
            referenceBody = r2b.body;
        }

        // '||1/1||' 应与参考响应相似（恢复正常）
        PokeResult r3 = h.pokeAndLog("'||1%2F1||'");
        if (r3 == null) {
            return;
        }
        double maxSim3 = Scanner.maxOf(MyCompare.averageLevenshtein(
                referenceBody, r3.body, "EXP\\(290\\)", "1/1", htmlFlag));
        if (maxSim3 > thr) {
            hit(h, r3, maxSim3, types, "boolsql");
        }
    }

    // ------------------------------------------------------------------
    // 报错增强：PoC 集 + 规则库
    // ------------------------------------------------------------------

    private static void errDeep(ParamHandle h, Set<String> types) {
        for (String poc : ErrDetector.ERR_POCS) {
            if (h.isCancelled()) {
                return;
            }
            PokeResult pr = h.pokeAndLog(poc);
            if (pr == null) {
                continue;
            }
            if (ErrDetector.match(pr.body) != null) {
                types.add("error");
                h.markHit(pr, "✔ error", "", "error"); // 类型记录在该行内部，汇总进左表状态
            }
        }
    }

    /** 记录命中：类型进入汇总，变化列标 ✔ + 类型，类型同时记录在该行内部（不另起一行） */
    private static void hit(ParamHandle h, PokeResult pr, double sim, Set<String> types, String typeName) {
        types.add(typeName);
        h.markHit(pr, "✔ " + typeName, MyCompare.formatPercent(sim), typeName);
    }
}
