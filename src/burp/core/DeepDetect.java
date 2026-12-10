package burp.core;

import burp.core.Scanner.ParamHandle;
import burp.core.Scanner.PokeResult;
import burp.detect.ErrDetector;
import burp.util.MyCompare;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 深度检测（payload 全集与检测节奏来自 01-sqli.md）
 *
 * 每个参数按 基准探针 → 布尔 → 报错 → 时间 → 宽字节/转义 的顺序执行。
 * 模板全集里的每一条都会发出去：不因为基准探针的结果跳过某一家族，
 * 也不因为前面已经命中就不再发后面的。
 *
 *  - 基准：把原值整体换成固定探针串，只记录页面相似度，供人工参考
 *  - 布尔：真假成对发送，真包≈原始 且 假包≉原始 → 命中；只有真包的单发探针只标"?"
 *  - 报错：payload 带 md5(随机整数) 标记，响应里出现该 md5 → 命中
 *  - 时间：sleep(0)/sleep(N) 成对，N 比 0 慢 N-0.5 秒以上，且复测一轮仍成立 → 命中
 *  - 宽字节：鎈'"\( 与 '"\( 两包响应不同 → 可疑（置信度低，需人工确认）
 *
 * "变化"列只用短标记：✔ 命中、? 不确定（单发探针仅供参考 / 复测未复现，不计入命中）、✔ ==> ? 可疑待确认；
 * 具体是哪一类写在"命中规则"列。
 *
 * 响应比较前会先抹掉页面回显的探针文本（neutralize），否则"把输入原样显示出来"的页面
 * 会被当成每包都不同。
 */
public final class DeepDetect {

    /** 时间盲注快速放弃线：睡眠包比对照包只慢不到这个值，说明该语法没执行，不再复测 */
    private static final long FAST_FAIL_MS = 1500;

    private DeepDetect() {
    }

    /**
     * 深度检测入口：发现的类型写入 types
     * @return true = 触发「扫到即停」（用户选择不继续完整流程），剩余模板没发
     */
    public static boolean run(ParamHandle h, Set<String> types, boolean fullFlow) {
        if (h.isCancelled()) {
            return false;
        }

        // 1. 基准探针：原值整体换成固定探针串（sqli.md 的"随机串探针做 diff 基准"）。
        // 它既是参考，也是布尔单发探针的对照组
        String rand = DeepTemplates.randomString(20);
        PokeResult probe = h.pokeReplaceAndLog(rand);
        if (usable(probe)) {
            double sim = similarity(h.origBody, neutralize(probe.body, rand, h.value()), h.htmlFlag);
            h.markHit(probe, "", percent(sim));
            noteError(h, probe, types);
        }

        // 2~5：全部发送；扫到即停开启时，确证命中后停（完整流程入口不停）
        boolean stopped = false;
        if (!h.isCancelled() && !stopped) {
            stopped = boolFamily(h, types, probe, fullFlow);
        }
        if (!h.isCancelled() && !stopped) {
            stopped = errFamily(h, types, fullFlow);
        }
        if (!h.isCancelled() && !stopped) {
            stopped = timeFamily(h, types, fullFlow);
        }
        if (!h.isCancelled() && !stopped) {
            wideProbes(h, types);
        }
        return stopped;
    }

    // ------------------------------------------------------------------
    // 布尔盲注
    // ------------------------------------------------------------------

    private static boolean boolFamily(ParamHandle h, Set<String> types, PokeResult baseline, boolean fullFlow) {
        double thr = h.threshold();

        // 基准探针（sqli.md 的随机串，整体替换原值）与原始响应的相似度：单发探针的对照基准。
        // 它本身不发任何 SQL：页面把它当坏值处理（报错/查不到），"基准 ≢ 原始"说明参数值真的参与了语句/查询；
        // 若基准 ≈ 原始（页面不依赖参数），单发探针没有对照组，不做差分结论
        boolean baselineUsable = usable(baseline);
        double origVsBaseline = 1.0;
        if (baselineUsable) {
            origVsBaseline = similarity(h.origBody,
                    neutralize(baseline.body, baseline.token, h.value()), h.htmlFlag);
        }

        for (DeepTemplates.Probe p : DeepTemplates.BOOL_PAIRS) {
            if (h.isCancelled()) {
                return false;
            }
            PokeResult t = send(h, p, DeepTemplates.TRUE);
            PokeResult f = send(h, p, DeepTemplates.FALSE);
            if (!usable(t) || !usable(f)) {
                continue;
            }
            double simT = similarity(h.origBody, neutralize(t.body, t.token, ""), h.htmlFlag);
            double simF = similarity(h.origBody, neutralize(f.body, f.token, ""), h.htmlFlag);
            noteError(h, t, types);
            noteError(h, f, types);
            if (simT >= thr && simF < thr) {
                types.add(p.type);
                // 差分结论标 ✔ ==> ? + 类型：动态内容/缓存也可能造成差分，属于待人工确认的线索
                h.markHit(t, "✔ ==> ? " + p.type, percent(simT), p.type + " 真包");
                h.markHit(f, "✔ ==> ? " + p.type, percent(simF), p.type + " 假包");
                // 确证命中：扫到即停
                if (!fullFlow && h.hitStop(p.type)) {
                    return true;
                }
            }
        }

        // 单发探针（只有 sqli.md 原集里的真包，没有配对的假包）：对照不用另外造 payload，
        // 用已有的基准探针做 diff 基准——真包 ≈ 原始 且 基准探针 ≢ 原始，说明 and 尾巴执行了且为真；
        // 基准 ≈ 原始（页面不依赖参数）时对照组失效，不提示。
        // 差分结论只标在行上（✔ ==> ? 类型，待人工确认），不计入左表状态类型；
        // cast(md5) 型响应里带回 md5 标记即确证（xray 的报错向量），命中报错规则时照常提示 ✔ error
        for (DeepTemplates.Probe p : DeepTemplates.BOOL_SINGLES) {
            if (h.isCancelled()) {
                return false;
            }
            PokeResult t = send(h, p, p.variant);
            if (!usable(t)) {
                continue;
            }
            String marker = DeepTemplates.md5Hex(t.customInt);
            if (!marker.isEmpty() && t.body.toLowerCase(Locale.ROOT).contains(marker)) {
                types.add("error");
                h.markHit(t, "✔ error", "", "error md5回显");
                // md5 回显是确证命中：扫到即停
                if (!fullFlow && h.hitStop(p.type)) {
                    return true;
                }
                continue;
            }
            noteError(h, t, types);
            if (baselineUsable && origVsBaseline < thr
                    && (t.row == null || t.row.change == null || t.row.change.isEmpty())) {
                double simOrig = similarity(h.origBody, neutralize(t.body, t.token, ""), h.htmlFlag);
                if (simOrig >= thr) {
                    h.markHit(t, "✔ ==> ? " + p.type, percent(simOrig), "对照基准差分");
                }
            }
        }
        return false;
    }

    // ------------------------------------------------------------------
    // 报错回显
    // ------------------------------------------------------------------

    private static boolean errFamily(ParamHandle h, Set<String> types, boolean fullFlow) {
        for (DeepTemplates.Probe p : DeepTemplates.ERROR) {
            if (h.isCancelled()) {
                return false;
            }
            PokeResult pr = send(h, p, p.variant);
            if (!usable(pr)) {
                continue;
            }
            String marker = DeepTemplates.md5Hex(pr.customInt);
            if (!marker.isEmpty() && pr.body.toLowerCase(Locale.ROOT).contains(marker)) {
                types.add(p.type);
                h.markHit(pr, "✔ " + p.type, "", p.type);
                // md5 回显确证命中：扫到即停
                if (!fullFlow && h.hitStop(p.type)) {
                    return true;
                }
            } else {
                // md5 没回显但响应命中了报错规则：同样提示出来（✔ error）
                noteError(h, pr, types);
            }
        }
        return false;
    }

    // ------------------------------------------------------------------
    // 时间盲注
    // ------------------------------------------------------------------

    private static boolean timeFamily(ParamHandle h, Set<String> types, boolean fullFlow) {
        long threshold = DeepTemplates.timeThresholdMs();
        for (DeepTemplates.Probe p : DeepTemplates.TIME) {
            if (h.isCancelled()) {
                return false;
            }
            // 最多三轮"对照包+睡眠包"，两轮通过才算命中：单轮网络抖动或目标负载波动不再造成漏报；
            // 差值明显小于 1500ms（对照包都快）说明该语法根本没执行，立即放弃不浪费请求
            int passes = 0;
            PokeResult passSlow1 = null;
            long passDiff1 = 0;
            PokeResult passSlow2 = null;
            long passDiff2 = 0;
            PokeResult passFailSlow = null;
            boolean fastFail = false;
            for (int round = 0; round < 3 && passes < 2 && !fastFail; round++) {
                PokeResult zero = send(h, p, DeepTemplates.SLEEP_ZERO);
                if (!usable(zero)) {
                    break;
                }
                noteError(h, zero, types);
                PokeResult slow = send(h, p, DeepTemplates.SLEEP_N);
                if (!usable(slow)) {
                    break;
                }
                noteError(h, slow, types);
                long diff = (long) slow.elapsedMs - zero.elapsedMs;
                if (diff >= threshold) {
                    passes++;
                    if (passSlow1 == null) {
                        passSlow1 = slow;
                        passDiff1 = diff;
                    } else {
                        passSlow2 = slow;
                        passDiff2 = diff;
                    }
                } else if (diff < FAST_FAIL_MS) {
                    fastFail = true;
                } else {
                    passFailSlow = slow; // 差值接近阈值：可能是抖动，再测一轮
                }
            }
            if (passes >= 2) {
                types.add(p.type);
                h.markHit(passSlow1, "✔ " + p.type, "", p.type + " +" + passDiff1 + "ms");
                if (passSlow2 != null) {
                    h.markHit(passSlow2, "✔ " + p.type, "", p.type + " 复测 +" + passDiff2 + "ms");
                }
                // 时间盲注确证命中：扫到即停
                if (!fullFlow && h.hitStop(p.type)) {
                    return true;
                }
            } else if (passSlow1 != null && passSlow2 == null) {
                // 只有一轮通过、后面没复现：不算命中，标 ? 给人工看
                h.markHit(passSlow1, "?", "", p.type + " 复测未复现");
            }
        }
        return false;
    }

    // ------------------------------------------------------------------
    // 宽字节/转义探针
    // ------------------------------------------------------------------

    private static void wideProbes(ParamHandle h, Set<String> types) {
        PokeResult gbk = h.pokeAndLog(DeepTemplates.WIDE_GBK_SUFFIX);
        PokeResult plain = h.pokeAndLog(DeepTemplates.WIDE_PLAIN_SUFFIX);
        if (!usable(gbk) || !usable(plain)) {
            return;
        }
        noteError(h, gbk, types);
        noteError(h, plain, types);
        double sim = similarity(neutralize(gbk.body, gbk.token, ""), neutralize(plain.body, plain.token, ""), h.htmlFlag);
        if (sim < h.threshold()) {
            types.add("widebyte");
            h.markHit(gbk, "✔ ==> ? widebyte", percent(sim), "widebyte");
            h.markHit(plain, "✔ ==> ? widebyte", percent(sim), "widebyte 对照");
        }
    }

    /**
     * 深度模式：响应命中数据库报错规则也提示出来——该行标 ✔ error、状态加 error，不依赖 md5 回显。
     * 匹配前先抹掉页面回显的探针文本，否则"把输入原样回显"的页面会被 payload 里的 select...from 字样误命中。
     * 已经带 ✔ / ? / ✔ ==> ? 标记的行不覆盖。
     */
    private static void noteError(ParamHandle h, PokeResult pr, Set<String> types) {
        if (pr == null || pr.row == null || pr.body == null || pr.token == null) {
            return;
        }
        String change = pr.row.change;
        if (change != null && !change.isEmpty()) {
            return; // 已有标记的行不重复处理
        }
        if (ErrDetector.match(neutralize(pr.body, pr.token, "")) == null) {
            return;
        }
        types.add("error");
        h.markHit(pr, "✔ error", "");
    }

    // ------------------------------------------------------------------
    // 发送与比较
    // ------------------------------------------------------------------

    /** 渲染并发送一条模板，记录一行；报错回显模板的标记整数随结果带回 */
    private static PokeResult send(ParamHandle h, DeepTemplates.Probe p, int variant) {
        DeepTemplates.Rendered r = DeepTemplates.render(p.template, h.value(), variant);
        PokeResult pr = p.replacesValue()
                ? h.pokeReplaceAndLog(r.text)
                : h.pokeAndLog(r.appended);
        if (pr != null) {
            pr.customInt = r.customInt;
        }
        return pr;
    }

    private static boolean usable(PokeResult pr) {
        return pr != null && pr.body != null;
    }

    private static double similarity(String a, String b, boolean html) {
        return Scanner.minOf(MyCompare.averageLevenshtein(a, b, "", "", html));
    }

    private static String percent(double sim) {
        return MyCompare.formatPercent(sim);
    }

    /**
     * 抹掉响应里回显的探针文本，避免"页面把输入原样显示出来"被当成每包都不同。
     * token 是服务器收到的追加/替换文本。追加类把 token 删掉；替换类把它换回原值——
     * 这样回显原值的页面中和后与原始响应一致。
     */
    public static String neutralize(String body, String token, String replacement) {
        if (body == null || token == null || token.isEmpty()) {
            return body;
        }
        String out = body;
        for (String text : echoTexts(token)) {
            out = echoPattern(text).matcher(out).replaceAll(Matcher.quoteReplacement(replacement));
        }
        return out;
    }

    /** 探针在页面上的两种写法：原文；把 /**&#42;/ 当空白还原成空格 */
    private static List<String> echoTexts(String token) {
        List<String> out = new ArrayList<String>();
        out.add(token);
        String spaced = token.replace(DeepTemplates.SPACE, " ");
        if (!spaced.equals(token)) {
            out.add(spaced);
        }
        return out;
    }

    /**
     * 把探针文本编译成一个正则：每个字符各自匹配它在响应里可能出现的任何一种形式，
     * 所以各种编码形式可以任意组合，不用逐个枚举。可能的形式：
     *  - 原文；空格写成 + 或 %20
     *  - 百分号编码（十六进制字母大小写都认：ASP.NET 输出小写）
     *  - 引号被 HTML 转义（&quot; &#039; &apos; &#x27;）或 JSON 转义（前面多一个反斜杠）
     * 字母、数字保持原样且区分大小写——页面回显的是另一个大小写不同的值时不算探针。
     */
    private static Pattern echoPattern(String text) {
        StringBuilder sb = new StringBuilder(text.length() * 12);
        int i = 0;
        while (i < text.length()) {
            int cp = text.codePointAt(i);
            i += Character.charCount(cp);
            sb.append("(?:").append(cp < 0x80 ? asciiForms((char) cp) : utf8Forms(cp)).append(')');
        }
        return Pattern.compile(sb.toString());
    }

    /** 一个 ASCII 字符的回显形式 */
    private static String asciiForms(char c) {
        switch (c) {
            case ' ': return "[ +]|%20";
            case '/': return "/|%2[fF]";
            case '*': return "\\*|%2[aA]";
            case '+': return "\\+|%2[bB]";
            case '=': return "=|%3[dD]";
            case '%': return "%|%25";
            case '&': return "&|&amp;|%26";
            case '<': return "<|&lt;|%3[cC]";
            case '>': return ">|&gt;|%3[eE]";
            // JSON 里反斜杠自己也会被转义，所以引号和反斜杠后面可能跟着一个或两个反斜杠
            case '\'': return "\\\\?'|&#0*39;|&apos;|&#[xX]27;|%27";
            case '"': return "\\\\?\"|&quot;|%22";
            case '\\': return "\\\\{1,2}|%5[cC]";
            default:
                boolean plain = Character.isLetterOrDigit(c) || c == '-' || c == '_' || c == '.';
                return plain ? Pattern.quote(String.valueOf(c))
                        : Pattern.quote(String.valueOf(c)) + "|" + pct(c);
        }
    }

    /** 一个非 ASCII 字符的回显形式：原文，或 UTF-8 字节的百分号编码（如 %E9%8E%88） */
    private static String utf8Forms(int cp) {
        String ch = new String(Character.toChars(cp));
        StringBuilder encoded = new StringBuilder();
        for (byte b : ch.getBytes(StandardCharsets.UTF_8)) {
            encoded.append(pct(b & 0xff));
        }
        return Pattern.quote(ch) + "|" + encoded;
    }

    /** 一个字节的百分号编码，十六进制字母大小写都认 */
    private static String pct(int c) {
        return "%" + hexDigitClass(c >>> 4) + hexDigitClass(c & 15);
    }

    private static String hexDigitClass(int h) {
        char upper = Character.toUpperCase(Character.forDigit(h, 16));
        return upper >= 'A' ? "[" + upper + Character.toLowerCase(upper) + "]" : String.valueOf(upper);
    }
}
