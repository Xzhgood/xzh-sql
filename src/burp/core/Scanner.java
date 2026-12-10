package burp.core;

import burp.AttackTableModel;
import burp.LogEntry;
import burp.PluginState;
import burp.SourceTableModel;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.detect.ErrDetector;
import burp.util.MyCompare;
import burp.util.Payloads;
import burp.util.Suffix;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 扫描引擎：一条请求 → 找参数位 → 逐个参数按模式发包 → 汇总状态
 *
 *  - 轻度：' 与 '' ，纯数字追加 -1、-0；每个响应过一遍报错规则
 *  - 中度：轻度之后追加 DeepScan 的策略链
 *  - 深度：只发 DeepDetect 的模板全集
 *  - 参数定位与请求拼接见 ParamLocator / RequestBuilder
 */
public class Scanner {

    /** 右键发送时的来源名 */
    public static final String RIGHT_CLICK = "右键";

    /** 响应体长度上限（字符），超过不测 */
    private static final int MAX_BODY = 50000;

    private final MontoyaApi api;
    final PluginState state;
    private final SourceTableModel sourceModel;
    private final AttackTableModel attackModel;
    private long lastFailLog = 0;
    private long lastStopLog = 0;

    public Scanner(MontoyaApi api, PluginState state, SourceTableModel sourceModel, AttackTableModel attackModel) {
        this.api = api;
        this.state = state;
        this.sourceModel = sourceModel;
        this.attackModel = attackModel;
    }

    /**
     * @param source       来源名（Proxy / Repeater / 右键）
     * @param modeOverride 本次使用的检测模式；小于 0 表示跟随界面当前选择
     * @param onlyParams   只测这些参数位（ParamSlot.uid()）；null 表示全部可测参数
     */
    public void scan(HttpRequestResponse base, String source, int modeOverride, Set<String> onlyParams) {
        scan(base, source, modeOverride, onlyParams, false);
    }

    /**
     * @param fullFlow true = 深度检测完整流程（「扫到即停」对本次不生效，命中也发完剩余模板）
     */
    public void scan(HttpRequestResponse base, String source, int modeOverride, Set<String> onlyParams,
                     boolean fullFlow) {
        try {
            doScan(base, source, modeOverride, onlyParams, fullFlow);
        } catch (Exception e) {
            log("[xzh SQL] 扫描异常: " + e);
            api.logging().logToError("[xzh SQL] 扫描异常", e);
        }
    }

    private void doScan(HttpRequestResponse base, String source, int modeOverride, Set<String> onlyParams,
                        boolean fullFlow) {
        final int mode = (modeOverride >= PluginState.MODE_LIGHT && modeOverride <= PluginState.MODE_DEEP)
                ? modeOverride : state.detectMode;
        final String modeName = PluginState.modeName(mode);

        HttpRequest req = base.request();
        HttpResponse orig = base.response();
        if (req == null || orig == null) {
            return; // 没有响应就没有对比基准
        }
        if (state.stopAll) {
            // 全局停止中：不登记去重，恢复后重发即可重扫。
            // 这里留节流提示：停止状态下流量不再进插件，没有这条日志排查时无从下手
            long now = System.currentTimeMillis();
            if (now - lastStopLog > 5000) {
                lastStopLog = now;
                log("[xzh SQL] 扫描处于「立刻停止」状态，新流量被跳过；点侧栏「恢复扫描」继续");
            }
            return;
        }
        boolean rightClick = RIGHT_CLICK.equals(source);

        String url = "";
        String urlNoQuery;
        String method = "";
        try {
            url = req.url() == null ? "" : req.url();
            int qIdx = url.indexOf('?');
            urlNoQuery = qIdx >= 0 ? url.substring(0, qIdx) : url;
            method = req.method() == null ? "" : req.method();
        } catch (Exception e) {
            urlNoQuery = "";
        }

        // 域名白名单
        if (state.whiteOn) {
            boolean hit = false;
            for (String w : state.whiteDomains.split(",")) {
                String t = w.trim();
                if (!t.isEmpty() && urlNoQuery.contains(t)) {
                    hit = true;
                    break;
                }
            }
            if (!hit) {
                return;
            }
        }

        // 静态后缀（只拦 Proxy / Repeater 流量，右键发送不受限）
        if (!rightClick && Suffix.isStatic(urlNoQuery)) {
            return;
        }

        // 找参数位。右键"选择参数"发来的只测勾选的那些（选了就测，不看参数黑名单），
        // 其余情况测全部参数，但列在参数黑名单里的不测
        ParamLocator.Result located = ParamLocator.locate(req);
        for (String n : located.notes) {
            log("[xzh SQL] " + n);
        }
        List<ParamSlot> targets = new ArrayList<ParamSlot>();
        for (ParamSlot p : located.slots) {
            boolean wanted = onlyParams != null ? onlyParams.contains(p.uid())
                    : !state.isParamBlacklisted(p.name);
            if (wanted) {
                targets.add(p);
            }
        }
        if (targets.isEmpty()) {
            return;
        }

        // 去重：md5(url-无参 + 参数名串 + 方法)
        StringBuilder dedupBase = new StringBuilder(urlNoQuery);
        for (ParamSlot p : targets) {
            dedupBase.append("+").append(p.name);
        }
        dedupBase.append("+").append(method);
        String md5 = md5(dedupBase.toString());
        if (rightClick) {
            // 右键强制重扫：已存在则换 id
            if (!state.dedupFirst(md5)) {
                md5 = md5(String.valueOf(System.currentTimeMillis()));
                state.dedupFirst(md5);
            }
        } else if (!state.dedupFirst(md5)) {
            return;
        }
        if (state.isCancelled(md5)) {
            return;
        }

        String origBody = orig.bodyToString();
        boolean htmlFlag = orig.mimeType() == MimeType.HTML;
        byte[] baseRequest = req.toByteArray().getBytes();
        int bodyOffset = req.bodyOffset();
        HttpService service = serviceOf(req);

        int id = state.idCounter.getAndIncrement();
        if (origBody.length() > MAX_BODY) {
            sourceModel.add(new LogEntry(id, source, base, url, "", "", "", "", "",
                    md5, 0, 0, modeName + " 跳过(响应过大)"));
            return;
        }
        sourceModel.add(new LogEntry(id, source, base, url, "", "", "", "", "",
                md5, 0, 0, modeName + " run……"));

        double thr = state.threshold;
        Set<String> types = new LinkedHashSet<String>();
        boolean cancelledMidway = false;
        boolean stoppedOnHit = false;

        // 原始响应本身就带报错信息（如上一轮注入残留）
        String origErr = ErrDetector.match(origBody);
        if (origErr != null) {
            types.add("error");
        }

        for (ParamSlot param : targets) {
            if (state.isCancelled(md5)) {
                cancelledMidway = true;
                break;
            }

            ParamHandle h = new ParamHandle(service, baseRequest, bodyOffset, param,
                    origBody, htmlFlag, md5, source);
            boolean numeric = param.value.matches("[0-9]+");

            // ---------- 轻度：' 与 '' 、数字 -1 / -0（深度模式只发自己的模板，不走这一段） ----------
            PokeResult q1 = null;
            PokeResult q2 = null;
            if (mode != PluginState.MODE_DEEP) {
                q1 = h.pokeAndLog("'");
                q2 = h.pokeAndLog("''");
                if (q1 != null && q2 != null) {
                    double s1 = minOf(MyCompare.averageLevenshtein(origBody, q1.body, "", "", htmlFlag));
                    double s2 = minOf(MyCompare.averageLevenshtein(q1.body, q2.body, "", "", htmlFlag));
                    boolean quoteHit = s1 < thr && s2 < thr;
                    double sBack = maxOf(MyCompare.averageLevenshtein(origBody, q2.body, "", "''", htmlFlag));
                    boolean likely = quoteHit && sBack >= thr;
                    String change = likely ? "✔ ==> ? char" : (quoteHit ? "✔ char" : "");
                    String sim = quoteHit ? MyCompare.formatPercent(Math.min(s1, s2)) : "";
                    if (quoteHit) {
                        types.add("char");
                    }
                    // 响应命中报错规则：变化列 ✔ error，类型汇总进左表状态
                    String err1 = ErrDetector.match(q1.body);
                    String err2 = ErrDetector.match(q2.body);
                    if (err1 != null || err2 != null) {
                        types.add("error");
                    }
                    h.markHit(q1, quoteHit ? "✔ char" : "", sim);
                    h.markHit(q2, change, sim);
                }

                // 纯数字值固定追加 -1、-0
                if (numeric) {
                    PokeResult n1 = h.pokeAndLog("-1");
                    PokeResult n2 = h.pokeAndLog("-0");
                    if (n1 != null && n2 != null) {
                        double s1 = minOf(MyCompare.averageLevenshtein(origBody, n1.body, "", "", htmlFlag));
                        double s2 = minOf(MyCompare.averageLevenshtein(n1.body, n2.body, "", "", htmlFlag));
                    boolean numHit = s1 < thr && s2 < thr;
                    double sBack = maxOf(MyCompare.averageLevenshtein(origBody, n2.body, "", "", htmlFlag));
                    boolean likely = numHit && sBack >= thr;
                    String change = likely ? "✔ ==> ? num" : (numHit ? "✔ num" : "");
                    String sim = numHit ? MyCompare.formatPercent(Math.min(s1, s2)) : "";
                    if (numHit) {
                        types.add("num");
                    }
                    h.markHit(n1, numHit ? "✔ num" : "", sim);
                    h.markHit(n2, change, sim);
                    }
                }
            }

            // ---------- 中度：轻度之上追加策略链 ----------
            if (mode == PluginState.MODE_MEDIUM) {
                DeepScan.run(h, types, q1 != null ? q1.body : null, q2 != null ? q2.body : null);
            }

            // ---------- 深度：只发深度模板全集（扫到即停开启时命中即停，除非指定完整流程） ----------
            if (mode == PluginState.MODE_DEEP) {
                stoppedOnHit = DeepDetect.run(h, types, fullFlow);
                if (stoppedOnHit) {
                    break; // 扫到即停：这条请求的剩余参数也不再测
                }
            }
        }

        // 汇总状态
        String finalState;
        if (cancelledMidway) {
            finalState = modeName + " 手动停止";
        } else if (stoppedOnHit) {
            types.remove("");
            finalState = modeName + " 即停!" + (types.isEmpty() ? "" : " " + join(types, "-"));
        } else {
            types.remove("");
            finalState = modeName + " end!" + (types.isEmpty() ? "" : " " + join(types, "-"));
        }
        sourceModel.setStateByMd5(md5, finalState);
    }

    /** 请求的目标服务；请求对象没带时按 Host 头和协议拼一个 */
    static HttpService serviceOf(HttpRequest req) {
        try {
            HttpService s = req.httpService();
            if (s != null) {
                return s;
            }
        } catch (Exception ignore) {
            // 落到下面按 Host 头解析
        }
        try {
            String host = req.headerValue("Host");
            if (host == null || host.trim().isEmpty()) {
                return null;
            }
            host = host.trim();
            boolean secure = String.valueOf(req.url()).toLowerCase(Locale.ROOT).startsWith("https");
            int port = secure ? 443 : 80;
            if (host.startsWith("[")) { // IPv6 字面量
                int end = host.indexOf(']');
                if (end >= 0) {
                    if (host.length() > end + 1 && host.charAt(end + 1) == ':') {
                        port = Integer.parseInt(host.substring(end + 2));
                    }
                    host = host.substring(1, end);
                }
            } else {
                int colon = host.lastIndexOf(':');
                if (colon >= 0) {
                    port = Integer.parseInt(host.substring(colon + 1));
                    host = host.substring(0, colon);
                }
            }
            return HttpService.httpService(host, port, secure);
        } catch (Exception e) {
            return null;
        }
    }

    // ------------------------------------------------------------------
    // 参数句柄：构造请求、发送、记录
    // ------------------------------------------------------------------

    /** 单个参数位的注入句柄，DeepScan / DeepDetect 也通过它发请求 */
    public final class ParamHandle {
        public final ParamSlot param;
        public final String origBody;
        public final boolean htmlFlag;
        public final String md5;

        private final HttpService service;
        private final byte[] baseRequest;
        private final int bodyOffset;
        private final String source;

        ParamHandle(HttpService service, byte[] baseRequest, int bodyOffset,
                    ParamSlot param, String origBody, boolean htmlFlag, String md5, String source) {
            this.service = service;
            this.baseRequest = baseRequest;
            this.bodyOffset = bodyOffset;
            this.param = param;
            this.origBody = origBody;
            this.htmlFlag = htmlFlag;
            this.md5 = md5;
            this.source = source;
        }

        /** 原参数值（已解码） */
        public String value() {
            return param.value;
        }

        /** 这次扫描的来源（Proxy / Repeater / 右键），深度扫到即停的询问实现用它决定是否弹窗 */
        public String source() {
            return source;
        }

        /**
         * 深度检测扫到即停：命中后是否就此停下。
         * 完整流程入口（fullFlow）不走这里；第一次命中时问一次用户并把决定记在该请求上，
         * 同一请求后续命中不再重复问。返回 true = 停，不再发剩余模板。
         */
        public boolean hitStop(String hitType) {
            if (!state.stopOnHit) {
                return false;
            }
            if (state.fullFlowDecisionMade(md5)) {
                return !state.isContinueFull(md5);
            }
            boolean continueFull;
            PluginState.HitStopHandler handler = state.hitStopHandler;
            if (handler != null) {
                continueFull = handler.askContinueFull(hitType, source);
            } else {
                continueFull = false; // 没有交互实现（如自测环境）：直接停
            }
            state.setFullFlowDecision(md5, continueFull);
            if (continueFull) {
                log("[xzh SQL] 深度检测扫到 " + hitType + "，按用户选择继续完整流程");
            } else {
                log("[xzh SQL] 深度检测扫到即停：" + hitType + "；右键该记录可选「发送到深度检测(完整流程)」");
            }
            return !continueFull;
        }

        public boolean isCancelled() {
            return state.isCancelled(md5);
        }

        public double threshold() {
            return state.threshold;
        }

        /** 在原值后追加 payload 并发送 */
        public PokeResult poke(String payload) {
            try {
                byte[] request = RequestBuilder.append(baseRequest, bodyOffset, param, payload);
                return send(request, payload);
            } catch (Exception e) {
                logFailure(payload, e);
                return null;
            }
        }

        /** 把原值整体换成 newValue 并发送 */
        public PokeResult pokeReplace(String newValue) {
            try {
                byte[] request = RequestBuilder.replace(baseRequest, bodyOffset, param, newValue);
                return send(request, newValue);
            } catch (Exception e) {
                logFailure(newValue, e);
                return null;
            }
        }

        /** 追加 payload、发送并记录一行（payload 列显示 服务器收到的 原值 + payload，不可显示的字节保持 %XX） */
        public PokeResult pokeAndLog(String payload) {
            return logRow(param.value + Payloads.toDisplayText(payload), poke(payload));
        }

        /** 整体替换原值、发送并记录一行（payload 列显示服务器收到的新值） */
        public PokeResult pokeReplaceAndLog(String newValue) {
            return logRow(Payloads.toDisplayText(newValue), pokeReplace(newValue));
        }

        /**
         * 把一次已记录的请求标记为命中（更新同一行，不另起一行）
         * @param change 变化列文本
         * @param sim    相似度列文本；传空串则保留记录时算好的原始相似度
         */
        public void markHit(PokeResult pr, String change, String sim) {
            if (pr != null && pr.row != null) {
                pr.row.change = change;
                if (sim != null && !sim.isEmpty()) {
                    pr.row.similarity = sim;
                }
                attackModel.refresh();
            }
        }

        /** 同上，并写入"命中规则"列（传 null 表示保持该行原有的报错规则） */
        public void markHit(PokeResult pr, String change, String sim, String rule) {
            if (pr != null && pr.row != null) {
                if (rule != null) {
                    pr.row.rule = rule;
                }
                markHit(pr, change, sim);
            }
        }

        /** 输出到 Burp 的 Output 面板 */
        public void log(String msg) {
            Scanner.this.log(msg);
        }

        private PokeResult send(byte[] request, String text) {
            // 限速等待放在计时之外：时间盲注用 elapsedMs 判定，限速的间隔不能算进去
            if (!RequestSender.awaitSendSlot(state, () -> state.isCancelled(md5))) {
                return null; // 等待期间被手动停止
            }
            long t1 = System.currentTimeMillis();
            HttpRequestResponse rr = RequestSender.send(api.http(), service, request);
            long t2 = System.currentTimeMillis();
            if (rr == null) {
                logFailureThrottled(text);
                return null;
            }
            HttpResponse resp = rr.response();
            String body = resp.bodyToString();
            int code;
            try {
                code = resp.statusCode();
            } catch (Exception e) {
                code = 0;
            }
            PokeResult result = new PokeResult(rr, body, (int) (t2 - t1), code, Payloads.toText(text));
            // 每行都记录"响应 vs 原始响应"的相似度，列表里才能逐行对照（命中标记会用中和回显后的值覆盖）
            result.rawSim = minOf(MyCompare.averageLevenshtein(origBody, body, "", "", htmlFlag));
            return result;
        }

        private void logFailure(String payload, Exception e) {
            // 不吞掉原因：否则参数被静默跳过，排查时无从下手
            log("[xzh SQL] 构造请求失败 " + param.name + " -> " + payload + " : " + e);
        }

        /** 发送失败（超时 / 连不上）太多时只隔几秒提示一次，避免刷屏 */
        private void logFailureThrottled(String payload) {
            long now = System.currentTimeMillis();
            if (now - lastFailLog > 5000) {
                lastFailLog = now;
                log("[xzh SQL] 请求发送失败（超时或连接不上）: " + param.name + " -> " + payload);
            }
        }

        /** 发送失败时不记录 */
        private PokeResult logRow(String valueText, PokeResult pr) {
            if (pr == null) {
                return null;
            }
            String errRule = pr.body == null ? "" : ErrDetector.pretty(ErrDetector.match(pr.body));
            LogEntry e = new LogEntry(
                    state.idCounter.getAndIncrement(),
                    source,
                    pr.response,
                    urlOf(pr.response),
                    param.name,
                    valueText,
                    "",
                    MyCompare.formatPercent(pr.rawSim),
                    errRule,
                    md5,
                    pr.elapsedMs,
                    pr.statusCode,
                    "end");
            attackModel.add(e);
            pr.row = e;
            return pr;
        }
    }

    public static final class PokeResult {
        public final HttpRequestResponse response;
        public final String body;
        public final int elapsedMs;
        public final int statusCode;
        /** 服务器收到的追加/替换文本，深度检测用它抹掉页面回显 */
        final String token;
        /** 报错回显模板本次使用的标记整数 */
        String customInt;
        /** 该次请求在攻击表里的那一行，命中标记更新这一行 */
        LogEntry row;
        /** 响应与原始响应的原始相似度（未中和回显），记录行时写进相似度列 */
        public double rawSim = 1.0;

        PokeResult(HttpRequestResponse response, String body, int elapsedMs, int statusCode, String token) {
            this.response = response;
            this.body = body;
            this.elapsedMs = elapsedMs;
            this.statusCode = statusCode;
            this.token = token;
        }
    }

    // ------------------------------------------------------------------
    // 工具
    // ------------------------------------------------------------------

    private static String urlOf(HttpRequestResponse rr) {
        try {
            String u = rr.request().url();
            return u == null ? "" : u;
        } catch (Exception e) {
            return "";
        }
    }

    private void log(String msg) {
        api.logging().logToOutput(msg);
    }

    static double minOf(List<Double> list) {
        if (list == null || list.isEmpty()) {
            return 1.0;
        }
        return Collections.min(list);
    }

    static double maxOf(List<Double> list) {
        if (list == null || list.isEmpty()) {
            return 0.0;
        }
        return Collections.max(list);
    }

    static String join(Set<String> set, String sep) {
        StringBuilder sb = new StringBuilder();
        for (String s : set) {
            if (sb.length() > 0) {
                sb.append(sep);
            }
            sb.append(s);
        }
        return sb.toString();
    }

    public static String md5(String key) {
        try {
            MessageDigest mdInst = MessageDigest.getInstance("MD5");
            mdInst.update(key.getBytes(StandardCharsets.UTF_8));
            byte[] md = mdInst.digest();
            char[] hexDigits = "0123456789ABCDEF".toCharArray();
            char[] str = new char[md.length * 2];
            int k = 0;
            for (byte byte0 : md) {
                str[k++] = hexDigits[byte0 >>> 4 & 0xf];
                str[k++] = hexDigits[byte0 & 0xf];
            }
            return new String(str);
        } catch (Exception e) {
            return String.valueOf(System.currentTimeMillis());
        }
    }
}
