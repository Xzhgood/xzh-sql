package burptest;

import burp.LogEntry;
import burp.PluginConfig;
import burp.PluginState;
import burp.SourceTableModel;
import burp.api.montoya.persistence.Preferences;
import burp.core.DeepTemplates;
import burp.core.ParamSlot;
import burp.core.RequestBuilder;
import burp.detect.ErrDetector;
import burp.sqlmap.SqlmapLauncher;
import burp.util.JsonScanner;
import burp.util.MyCompare;
import burp.util.Payloads;

import java.io.File;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 离线自测（无 JUnit 依赖）：相似度、JSON 扫描、payload 编码、请求拼接、报错规则、深度检测模板、
 * sqlmap 启动器、参数黑名单、配置保存。
 * JSON 相关的核对用测试自带的独立解析器 MiniJson，不借用插件自己的扫描器。
 * 运行：./test.sh
 */
public class SelfTest {

    private static int pass = 0;
    private static int fail = 0;

    public static void main(String[] args) throws Exception {
        testLevenshtein();
        testJaccard();
        testCalculateSimilarity();
        testUpgradeStr();
        testMiniJsonItself();
        testJsonScanner();
        testPayloads();
        testRequestBuilderUrl();
        testRequestBuilderForm();
        testRequestBuilderJson();
        testEveryTemplateKeepsJsonValid();
        testErrDetector();
        testTemplates();
        testSqlmap();
        testParamBlacklist();
        testRemoveClean();
        testConfig();

        System.out.println();
        System.out.println("PASS=" + pass + " FAIL=" + fail);
        if (fail > 0) {
            System.exit(1);
        }
    }

    private static void check(String name, boolean cond) {
        if (cond) {
            pass++;
            System.out.println("[PASS] " + name);
        } else {
            fail++;
            System.out.println("[FAIL] " + name);
        }
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static String str(byte[] b) {
        return new String(b, StandardCharsets.UTF_8);
    }

    // ---------------- 相似度 ----------------

    private static void testLevenshtein() {
        check("lev 完全相同=1.0", MyCompare.levenshtein("abc", "abc") == 1.0);
        check("lev 空 vs 非空=0.0", MyCompare.levenshtein("", "abc") == 0.0);
        double sim = MyCompare.levenshtein("abcdef", "abcxef");
        check("lev 一个编辑差异>0.8: " + sim, sim > 0.8);
        double diff = MyCompare.levenshtein("aaaabbbbcccc", "xxxxxxxxxxxx");
        check("lev 完全不同<0.2: " + diff, diff < 0.2);
        check("lev 长度差过大低相似", MyCompare.levenshtein("a", "aaaaaaaaaaaaaaaaaaaaaa") < 0.1);
    }

    private static void testJaccard() {
        check("jac 相同=1.0", MyCompare.jaccard("hello", "hello") == 1.0);
        double j = MyCompare.jaccard("abcd", "abcd");
        check("jac 字符集相同=1.0: " + j, j == 1.0);
        double j2 = MyCompare.jaccard("abcdef", "abcxyz");
        check("jac 部分重叠在(0,1): " + j2, j2 > 0 && j2 < 1);
    }

    private static void testCalculateSimilarity() {
        List<Double> r1 = MyCompare.averageLevenshtein("page-a", "page-b", "", "", false);
        check("lenDiff<=1 → 1.0", r1.size() == 1 && r1.get(0) == 1.0);
        StringBuilder big1 = new StringBuilder();
        StringBuilder big2 = new StringBuilder();
        for (int i = 0; i < 300; i++) {
            big1.append("x");
        }
        for (int i = 0; i < 3; i++) {
            big2.append("x");
        }
        List<Double> r2 = MyCompare.averageLevenshtein(big1.toString(), big2.toString(), "", "", false);
        check("lenDiff>=100 → 0.0", r2.get(0) == 0.0);
        List<Double> r3 = MyCompare.averageLevenshtein("hello-world-page", "hello-world-page-EXTRA", "", "", false);
        check("包含关系 → 0.0", r3.get(0) == 0.0);
        String page1 = htmlPage("12345678", "商品A");
        String page2 = htmlPage("87654321", "商品A");
        List<Double> r4 = MyCompare.averageLevenshtein(page1, page2, "", "", true);
        check("同模板不同随机数 高相似: " + r4.get(0), r4.get(0) >= 0.9);
        List<Double> r5 = MyCompare.averageLevenshtein(htmlPage("12345678", ""), page1, "", "'", true);
        check("内容差异大 低相似: " + r5.get(0), r5.get(0) < 0.9);
    }

    private static String htmlPage(String rand, String item) {
        return "<html><head><title>shop</title></head><body>"
                + "<div id='r'>" + rand + "</div>"
                + "<table>" + (item.isEmpty() ? "" : "<tr><td>" + item + "</td></tr><tr><td>99.00</td></tr>")
                + "</table><footer>copyright</footer></body></html>";
    }

    private static void testUpgradeStr() {
        String[] r = MyCompare.upgradeStr("abcXdef", "abcYdef");
        check("upgradeStr 中段差异", r[0].equals("X") && r[1].equals("Y"));
        String[] r2 = MyCompare.upgradeStr("hello", "hello world");
        check("upgradeStr 前缀情形", r2[0].isEmpty() && r2[1].equals(" world"));
        String[] r3 = MyCompare.upgradeStr("test", "test");
        check("upgradeStr 相等情形", r3[0].isEmpty() && r3[1].isEmpty());
    }

    // ---------------- 测试自带的 JSON 解析器自检 ----------------

    private static boolean parses(String json) {
        try {
            MiniJson.parse(json);
            return true;
        } catch (MiniJson.Bad e) {
            return false;
        }
    }

    private static void testMiniJsonItself() {
        check("MiniJson 能解析标准 JSON", parses("{\"a\":[1,2,{\"b\":\"x\\\"y\"}],\"c\":null,\"d\":true,\"e\":-1.5e3}"));
        check("MiniJson 拒绝尾逗号/单引号/未加引号的键/多余内容",
                !parses("{\"a\":1,}") && !parses("[1,]") && !parses("{'a':1}") && !parses("{a:1}") && !parses("{} x"));
        check("MiniJson 解码转义", MiniJson.parse("\"\\u4e2d\\t\\\"\"").text.equals("中\t\""));
        MiniJson.Node a = MiniJson.parse("{\"a\":{\"b\":\"1\"},\"l\":[1,\"x\"]}");
        MiniJson.Node b = MiniJson.parse("{\"a\":{\"b\":\"1'\"},\"l\":[1,\"x\"]}");
        check("MiniJson 找出唯一变化的叶子", "a.b".equals(MiniJson.changedLeaf(a, b))
                && MiniJson.changedLeaf(a, a) == null);
        boolean threw = false;
        try {
            MiniJson.changedLeaf(a, MiniJson.parse("{\"a\":{\"b\":\"1'\"},\"l\":[1,\"y\"]}"));
        } catch (MiniJson.Bad e) {
            threw = true;
        }
        check("MiniJson 改动多处时报警", threw);
    }

    // ---------------- JSON 叶子扫描 ----------------

    private static List<JsonScanner.Leaf> scan(String json) {
        return JsonScanner.scan(bytes(json));
    }

    private static List<String> paths(String json) {
        List<String> out = new ArrayList<String>();
        List<JsonScanner.Leaf> leaves = scan(json);
        if (leaves == null) {
            out.add("(null)");
            return out;
        }
        for (JsonScanner.Leaf l : leaves) {
            out.add(l.path);
        }
        return out;
    }

    private static String leafText(String json, String path) {
        for (JsonScanner.Leaf l : scan(json)) {
            if (l.path.equals(path)) {
                return l.text;
            }
        }
        return "(missing)";
    }

    /** 每个叶子的区间切出来必须就是原文里的那个记号（字符串含两侧引号，数字是裸数字） */
    private static boolean offsetsExact(String json) {
        byte[] b = bytes(json);
        List<JsonScanner.Leaf> leaves = JsonScanner.scan(b);
        if (leaves == null) {
            return false;
        }
        for (JsonScanner.Leaf l : leaves) {
            byte[] raw = Arrays.copyOfRange(b, l.start, l.end);
            if (l.string) {
                if (raw.length < 2 || (raw[0] != '"' && raw[0] != '\'') || raw[raw.length - 1] != raw[0]
                        || raw[0] != l.quote) {
                    return false;
                }
            } else if (!new String(raw, StandardCharsets.ISO_8859_1).equals(l.text)) {
                return false;
            }
        }
        return true;
    }

    private static void testJsonScanner() {
        String flat = "{\"a\":\"1\",\"b\":\"hello\"}";
        check("scan 扁平对象", paths(flat).toString().equals("[a, b]")
                && leafText(flat, "b").equals("hello") && offsetsExact(flat));

        String nested = "{\"a\":{\"b\":\"target\",\"c\":2},\"d\":[1,2]}";
        check("scan 嵌套对象与数组", paths(nested).toString().equals("[a.b, a.c, d[0], d[1]]")
                && leafText(nested, "a.c").equals("2") && offsetsExact(nested));

        String nums = "{\"i\":-12,\"f\":3.5,\"e\":1e-3,\"E\":2E+4,\"z\":0,\"neg\":-0.25e+2}";
        check("scan 各种数字写法", paths(nums).toString().equals("[i, f, e, E, z, neg]")
                && leafText(nums, "i").equals("-12") && leafText(nums, "e").equals("1e-3")
                && leafText(nums, "E").equals("2E+4") && leafText(nums, "neg").equals("-0.25e+2") && offsetsExact(nums));

        check("scan true/false/null 不是叶子", paths("{\"t\":true,\"f\":false,\"n\":null}").toString().equals("[]"));

        String dup = "{\"id\":\"first\",\"inner\":{\"id\":\"second\"}}";
        check("scan 同名键各算一个", paths(dup).toString().equals("[id, inner.id]")
                && leafText(dup, "id").equals("first") && leafText(dup, "inner.id").equals("second"));

        String rootArr = "[{\"id\":1},{\"id\":2}]";
        check("scan 根数组", paths(rootArr).toString().equals("[[0].id, [1].id]")
                && leafText(rootArr, "[1].id").equals("2"));

        String arr = "{\"tags\":[\"a\",\"b\"],\"nums\":[1,2],\"mix\":[{\"k\":\"v\"},[3,\"w\"]]}";
        check("scan 数组里的标量与嵌套", paths(arr).toString()
                .equals("[tags[0], tags[1], nums[0], nums[1], mix[0].k, mix[1][0], mix[1][1]]") && offsetsExact(arr));

        String esc = "{\"s\":\"say \\\"hi\\\"\",\"u\":\"\\u4e2d\\u6587\",\"t\":\"a\\tb\\\\c\\/d\"}";
        check("scan 转义还原", leafText(esc, "s").equals("say \"hi\"") && leafText(esc, "u").equals("中文")
                && leafText(esc, "t").equals("a\tb\\c/d") && offsetsExact(esc));

        String cn = "{\"name\":\"张三\",\"o\":{\"x\":\"中文值\"}}";
        check("scan 原始 UTF-8 中文（偏移按字节算）", leafText(cn, "name").equals("张三")
                && leafText(cn, "o.x").equals("中文值") && offsetsExact(cn));

        String ws = "{\n  \"a\" : \"x\" ,\r\n\t\"b\" : [ 1 , 2 ] ,\n \"c\":{ \"d\" : \"y\" }\n}\n";
        check("scan 带空白/换行的美化 JSON", paths(ws).toString().equals("[a, b[0], b[1], c.d]") && offsetsExact(ws));

        String tricky = "{\"q\":\"a{b}c,d:e[f]\",\"r\":\"\\\"k\\\":\\\"v\\\"\",\"s\":\"}]}\"}";
        check("scan 值里的花括号/方括号/逗号/引号不干扰结构", paths(tricky).toString().equals("[q, r, s]")
                && leafText(tricky, "q").equals("a{b}c,d:e[f]") && leafText(tricky, "r").equals("\"k\":\"v\"")
                && leafText(tricky, "s").equals("}]}") && offsetsExact(tricky));

        check("scan 空容器", paths("{\"a\":{},\"b\":[],\"c\":[],\"d\":\"x\"}").toString().equals("[d]")
                && paths("{}").toString().equals("[]") && paths("[]").toString().equals("[]"));
        check("scan 键里的转义点号", paths("{\"a.b\":\"v\",\"c\":{\"d\":\"w\"}}").toString().equals("[a.b, c.d]"));
        List<JsonScanner.Leaf> emptyKey = scan("{\"\":\"v\"}");
        check("scan 键是空串时路径就是空串", emptyKey.size() == 1 && emptyKey.get(0).path.isEmpty()
                && emptyKey.get(0).text.equals("v"));

        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < 100; i++) {
            deep.append("{\"a\":");
        }
        deep.append("1");
        for (int i = 0; i < 100; i++) {
            deep.append("}");
        }
        check("scan 100 层嵌套可以", scan(deep.toString()) != null && scan(deep.toString()).size() == 1);
        StringBuilder tooDeep = new StringBuilder();
        for (int i = 0; i < 300; i++) {
            tooDeep.append("[");
        }
        for (int i = 0; i < 300; i++) {
            tooDeep.append("]");
        }
        check("scan 过深返回 null", scan(tooDeep.toString()) == null);

        String single = "{'a':'1','b':2,\"c\":{\"d\":'x y'}}";
        check("scan 兼容单引号字符串与尾逗号（Newtonsoft、Gson 默认接受的写法）",
                paths(single).toString().equals("[a, b, c.d]") && leafText(single, "a").equals("1")
                        && leafText(single, "c.d").equals("x y") && offsetsExact(single));
        check("scan 记下字符串值的引号字符",
                scan(single).get(0).quote == '\'' && scan(single).get(1).quote == 0 && scan("{\"a\":\"1\"}").get(0).quote == '"');
        check("scan 兼容数组尾逗号", paths("[1,2,]").toString().equals("[[0], [1]]")
                && paths("{\"a\":[{\"k\":\"v\"},],}").toString().equals("[a[0].k]"));
        byte[] bom = java.nio.ByteBuffer.allocate(3 + bytes("{\"a\":1}").length)
                .put(new byte[]{(byte) 0xEF, (byte) 0xBB, (byte) 0xBF}).put(bytes("{\"a\":1}")).array();
        check("scan 跳过开头的 UTF-8 BOM", JsonScanner.scan(bom) != null && JsonScanner.scan(bom).size() == 1
                && JsonScanner.scan(bom).get(0).start == 8);
        check("scan 单引号里的转义单引号不会提前结束字符串", leafText("{'a':'it\\'s'}", "a").equals("it's")
                && offsetsExact("{'a':'it\\'s'}"));

        String[][] bad = {
                {"键没加引号", "{a:1}"},
                {"单引号没闭合", "{'a':'1}"},
                {"两种引号混用", "{\"a\":'1\"}"},
                {"字符串没闭合", "{\"a\":\"unclosed}"},
                {"缺少冒号", "{\"a\" 1}"},
                {"拼写错误的字面量", "{\"a\":tru}"},
                {"NaN", "{\"a\":NaN}"},
                {"末尾多余内容", "{\"a\":1} x"},
                {"数字后跟字母", "{\"a\":1x}"},
                {"缺少逗号", "{\"a\":1 \"b\":2}"},
                {"非法转义", "{\"a\":\"\\q\"}"},
                {"非法 \\u 转义", "{\"a\":\"\\u12\"}"},
                {"括号没闭合", "{\"a\":[1,2}"},
        };
        for (String[] b : bad) {
            check("scan 非法 JSON 返回 null：" + b[0], scan(b[1]) == null);
        }
        check("scan 根不是对象/数组返回 null",
                scan("\"str\"") == null && scan("123") == null && scan("true") == null);
        check("scan 空输入/空白返回 null",
                JsonScanner.scan(new byte[0]) == null && scan("   \n") == null && JsonScanner.scan(null) == null);
        check("scan 表单编码的 body 不会被当成 JSON", scan("a=1&b=2") == null);
    }

    // ---------------- payload 编码 ----------------

    /** 全部模板在全部变体下的渲染结果 + 报错 PoC + 宽字节探针 */
    private static List<String> allPayloadTexts() {
        List<String> all = new ArrayList<String>();
        for (DeepTemplates.Probe[] group : new DeepTemplates.Probe[][]{
                DeepTemplates.BOOL_PAIRS, DeepTemplates.BOOL_SINGLES, DeepTemplates.ERROR, DeepTemplates.TIME}) {
            for (DeepTemplates.Probe pr : group) {
                for (int v : new int[]{DeepTemplates.PLAIN, DeepTemplates.TRUE, DeepTemplates.FALSE,
                        DeepTemplates.SLEEP_ZERO, DeepTemplates.SLEEP_N}) {
                    all.add(DeepTemplates.render(pr.template, "o'ne\"il\\l", v).text);
                    all.add(DeepTemplates.render(pr.template, "5", v).text);
                }
            }
        }
        all.addAll(Arrays.asList(ErrDetector.ERR_POCS));
        all.addAll(Arrays.asList("'", "''", "-1", "-0", "'%2B'", "'||'", "-0-0-0", "-abc", ",0", ",XXXXXX", ",1", ",2",
                "'||EXP(710)||'", "'||EXP(290)||'", "'||1%2F0||'", "'||1%2F1||'"));
        all.add(DeepTemplates.WIDE_GBK_SUFFIX);
        all.add(DeepTemplates.WIDE_PLAIN_SUFFIX);
        return all;
    }

    private static void testPayloads() {
        check("toBytes 普通字符原样", str(Payloads.toBytes("'")).equals("'"));
        check("toBytes + 是空格", str(Payloads.toBytes("and+0=0")).equals("and 0=0"));
        check("toBytes %2B 还原成 +", str(Payloads.toBytes("'%2B'")).equals("'+'"));
        check("toBytes %2F 还原成 /", str(Payloads.toBytes("'||1%2F0||'")).equals("'||1/0||'"));
        byte[] df = Payloads.toBytes("%DF'");
        check("toBytes %DF 是原始字节 0xDF", df.length == 2 && (df[0] & 0xff) == 0xDF && df[1] == '\'');
        check("toBytes 不完整的 % 保持原样", str(Payloads.toBytes("100%")).equals("100%")
                && str(Payloads.toBytes("a%2")).equals("a%2") && str(Payloads.toBytes("a%2G")).equals("a%2G"));
        check("toBytes 中文按 UTF-8", Arrays.equals(Payloads.toBytes("鎈'\"\\("), bytes("鎈'\"\\(")));

        check("formEncode 空格写成 +，= 被编码", str(Payloads.formEncode(bytes("and 0=0"))).equals("and+0%3D0"));
        check("formEncode 单引号、括号、注释原样（服务器都按数据处理）",
                str(Payloads.formEncode(bytes("'||EXP(710)||'/**/"))).equals("'%7C%7CEXP(710)%7C%7C'/**/"));
        check("formEncode 会被 HTTP 解析器拒绝的字符全部编码", str(Payloads.formEncode(bytes("\"<>[]\\^`{}|")))
                .equals("%22%3C%3E%5B%5D%5C%5E%60%7B%7D%7C"));
        check("formEncode 原始高位字节写成 %XX", str(Payloads.formEncode(df)).equals("%DF'"));
        check("formEncode 会破坏参数结构的字符全部编码",
                str(Payloads.formEncode(bytes("a=b&c d%e+f#g?h;i"))).equals("a%3Db%26c+d%25e%2Bf%23g%3Fh%3Bi"));
        check("formEncode 注释与括号保留",
                str(Payloads.formEncode(bytes("cast(md5(1))/**/x>0"))).equals("cast(md5(1))/**/x%3E0"));
        check("formDecode 还原 + 与 %XX", str(Payloads.formDecode(bytes("a+b%20c%27"), 0, 10)).equals("a b c'"));

        check("jsonEscape 引号反斜杠控制字符",
                str(Payloads.jsonEncode(bytes("a\"b\\c\nd\te"))).equals("a\\\"b\\\\c\\nd\\te"));
        check("jsonEscape 其它控制字符写成 \\u00XX",
                str(Payloads.jsonEncode(new byte[]{1, 0x1f})).equals("\\u0001\\u001F"));
        check("jsonEscape 合法 UTF-8 中文原样", str(Payloads.jsonEncode(bytes("中文"))).equals("中文"));
        check("jsonEscape 落单的高位字节写成 \\u00XX", str(Payloads.jsonEncode(df)).equals("\\u00DF'"));

        // 往返：每条 payload 表单编码后解码得到同样的字节；编码结果里没有会破坏参数结构的裸字符
        boolean roundTrip = true;
        boolean jsonValid = true;
        for (String text : allPayloadTexts()) {
            byte[] logical = Payloads.toBytes(text);
            byte[] encoded = Payloads.formEncode(logical);
            if (!Arrays.equals(Payloads.formDecode(encoded, 0, encoded.length), logical)) {
                roundTrip = false;
                System.out.println("       表单编码往返失败: " + text);
            }
            for (byte x : encoded) {
                int c = x & 0xff;
                if (c < 0x20 || c >= 0x7f || c == '&' || c == '=' || c == '#' || c == ';') {
                    roundTrip = false;
                    System.out.println("       表单编码里出现了裸的结构字符: " + text);
                    break;
                }
            }
            // 放进 JSON 字符串后必须是严格合法的 UTF-8 JSON，解出来的值等于服务器应收到的文本
            byte[] body = ("{\"v\":\"" + str(Payloads.jsonEncode(logical)) + "\"}").getBytes(StandardCharsets.UTF_8);
            try {
                String decoded = StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(body)).toString();
                String value = MiniJson.parse(decoded).items.get(0).text;
                if (!value.equals(serverText(logical))) {
                    jsonValid = false;
                    System.out.println("       JSON 解出来的值不对: " + text + " -> " + value);
                }
            } catch (Exception e) {
                jsonValid = false;
                System.out.println("       放进 JSON 后不合法: " + text + " -> " + e);
            }
        }
        check("formEncode/formDecode 全部 payload 往返一致，且不含裸的结构字符", roundTrip);
        check("jsonEncode 全部 payload 放进 JSON 后都是严格合法的 UTF-8 JSON", jsonValid);

        // 显示文本：正文解码、落单高位字节保持 %XX（列表里不出现乱码）
        check("toDisplayText 空格还原、%2F 解码", Payloads.toDisplayText("a%2Fb+c").equals("a/b c"));
        check("toDisplayText 宽字节 %DF 保持原样不乱码",
                Payloads.toDisplayText("x%DF'").equals("x%DF'") && Payloads.toDisplayText("x%DF\"").equals("x%DF\""));
        check("toDisplayText 合法 UTF-8 高位字节照常解码", Payloads.toDisplayText("%E9%8E%88'\"\\(").equals("鎈'\"\\("));
        check("toDisplayText 控制字节也保持 %XX", Payloads.toDisplayText("a%09b%00").equals("a%09b%00"));
    }

    /** 服务器按严格 JSON 解码后应得到的文本：合法 UTF-8 序列照常解码，落单的高位字节对应 U+00XX */
    private static String serverText(byte[] logical) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < logical.length; ) {
            int c = logical[i] & 0xff;
            int len = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
            boolean ok = len > 0 && i + len <= logical.length;
            for (int k = 1; ok && k < len; k++) {
                ok = (logical[i + k] & 0xC0) == 0x80;
            }
            if (len == 1) {
                sb.append((char) c);
                i++;
            } else if (ok) {
                sb.append(new String(logical, i, len, StandardCharsets.UTF_8));
                i += len;
            } else {
                sb.append((char) c);
                i++;
            }
        }
        return sb.toString();
    }

    // ---------------- 请求拼接 ----------------

    /** 取请求头里声明的 Content-Length；没有返回 -1 */
    private static int declaredLength(byte[] request) {
        int headerEnd = RequestBuilder.headerEnd(request);
        for (String line : str(Arrays.copyOf(request, Math.max(headerEnd, 0))).split("\n")) {
            String l = line.trim();
            if (l.toLowerCase(java.util.Locale.ROOT).startsWith("content-length:")) {
                return Integer.parseInt(l.substring("content-length:".length()).trim());
            }
        }
        return -1;
    }

    private static int bodyLength(byte[] request) {
        int headerEnd = RequestBuilder.headerEnd(request);
        return request.length - (headerEnd < 0 ? request.length : headerEnd);
    }

    private static ParamSlot slot(byte[] request, int kind, String name, String rawValue, int from) {
        String s = str(request);
        int at = s.indexOf(rawValue, from);
        if (at < 0) {
            throw new AssertionError("请求里找不到 " + rawValue);
        }
        return ParamSlot.of(kind, name, str(Payloads.formDecode(request, at, at + rawValue.length())),
                at, at + rawValue.length(), false, false, false);
    }

    private static void testRequestBuilderUrl() {
        byte[] req = bytes("GET /s?id=1&n=x HTTP/1.1\r\nHost: t\r\n\r\n");
        String head = "GET /s?id=";
        String tail = "&n=x HTTP/1.1\r\nHost: t\r\n\r\n";
        ParamSlot id = slot(req, ParamSlot.URL, "id", "1", 0);
        check("URL 追加 '：只动这个值", str(RequestBuilder.append(req, req.length, id, "'")).equals(head + "1'" + tail)
                && id.value.equals("1") && id.name.equals("id"));
        check("URL 追加带空格、注释、等号的 payload（空格写成 +，等号编码）",
                str(RequestBuilder.append(req, req.length, id, "/**/and+0=0")).equals(head + "1/**/and+0%3D0" + tail));
        check("URL 追加含 & = 的 payload 会被编码", str(RequestBuilder.append(req, req.length, id, "a&b=c")).equals(head + "1a%26b%3Dc" + tail));
        check("URL 追加含双引号与反斜杠的 payload",
                str(RequestBuilder.append(req, req.length, id, "\"and\\x")).equals(head + "1%22and%5Cx" + tail));
        check("URL 追加含原始高位字节的宽字节探针",
                Arrays.equals(RequestBuilder.append(req, req.length, id, "%DF'"), bytes(head + "1%DF'" + tail)));
        check("URL 整体替换", str(RequestBuilder.replace(req, req.length, id, "jcfbtmtytlzllcoyysel")).equals(head + "jcfbtmtytlzllcoyysel" + tail));
        check("URL 整体替换成无前缀模板（括号、注释保留，等号编码）",
                str(RequestBuilder.replace(req, req.length, id, "[Origin]x".replace("[Origin]x", "(select*from(select+sleep(0)union/**/select+1)a)")))
                        .equals(head + "(select*from(select+sleep(0)union/**/select+1)a)" + tail));

        byte[] dup = bytes("GET /s?id=1&id=2&n=x HTTP/1.1\r\nHost: t\r\n\r\n");
        check("同名 URL 参数：改第二个，第一个不动", str(RequestBuilder.append(dup, dup.length, slot(dup, ParamSlot.URL, "id", "2", 0), "'"))
                .equals("GET /s?id=1&id=2'&n=x HTTP/1.1\r\nHost: t\r\n\r\n"));

        byte[] empty = bytes("GET /s?id=&n=x HTTP/1.1\r\nHost: t\r\n\r\n");
        int at = str(empty).indexOf("&n=x");
        check("空值参数也能追加", str(RequestBuilder.append(empty, empty.length,
                ParamSlot.of(ParamSlot.URL, "id", "", at, at, false, false, false), "'"))
                .equals("GET /s?id='&n=x HTTP/1.1\r\nHost: t\r\n\r\n"));

        byte[] enc = bytes("GET /s?q=a%20b&n=x HTTP/1.1\r\nHost: t\r\n\r\n");
        int qv = str(enc).indexOf("a%20b");
        check("原值带百分号编码：追加时原值的编码原样保留",
                str(RequestBuilder.append(enc, enc.length, ParamSlot.of(ParamSlot.URL, "q", "a b", qv, qv + 5, false, false, false), "'"))
                        .equals("GET /s?q=a%20b'&n=x HTTP/1.1\r\nHost: t\r\n\r\n"));

        check("只改 URL 参数时请求体与 Content-Length 不受影响", RequestBuilder.append(
                bytes("POST /s?id=1 HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nabc"), 55,
                ParamSlot.of(ParamSlot.URL, "id", "1", 13, 14, false, false, false), "'").length == 57
                && declaredLength(RequestBuilder.append(bytes("POST /s?id=1 HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nabc"), 55,
                        ParamSlot.of(ParamSlot.URL, "id", "1", 13, 14, false, false, false), "'")) == 3);

        check("headerEnd CRLF/LF/没有空行",
                RequestBuilder.headerEnd(bytes("A: 1\r\nB: 2\r\n\r\nbody")) == 14
                        && RequestBuilder.headerEnd(bytes("A: 1\nB: 2\n\nbody")) == 11
                        && RequestBuilder.headerEnd(bytes("A: 1\r\nB: 2")) == -1
                        && RequestBuilder.headerEnd(bytes("A: 1\r\n\r\n")) == 8);
    }

    private static void testRequestBuilderForm() {
        String head = "POST /x HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 8\r\n\r\n";
        byte[] form = bytes(head + "a=1&bb=22");
        byte[] out = RequestBuilder.append(form, head.length(), slot(form, ParamSlot.BODY, "a", "1", head.length()), "'");
        check("表单追加 ' + Content-Length 同步", str(out).equals(head.replace("Length: 8", "Length: 10") + "a=1'&bb=22")
                && declaredLength(out) == bodyLength(out));

        byte[] out2 = RequestBuilder.append(form, head.length(), slot(form, ParamSlot.BODY, "bb", "22", head.length()), "'||EXP(710)||'");
        check("表单追加带括号与竖线的 payload，另一个参数不动",
                str(out2).endsWith("a=1&bb=22'%7C%7CEXP(710)%7C%7C'") && declaredLength(out2) == bodyLength(out2));

        byte[] out2b = RequestBuilder.append(form, head.length(), slot(form, ParamSlot.BODY, "bb", "22", head.length()), "/**/and+0=0");
        check("表单追加含空格与等号的 payload", str(out2b).endsWith("a=1&bb=22/**/and+0%3D0") && declaredLength(out2b) == bodyLength(out2b));

        String noLenHead = "POST /x HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n";
        byte[] noLen = bytes(noLenHead + "a=1&bb=22");
        byte[] out3 = RequestBuilder.append(noLen, noLenHead.length(), slot(noLen, ParamSlot.BODY, "a", "1", noLenHead.length()), "'");
        check("没有 Content-Length 时补上正确的值",
                str(out3).equals("POST /x HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                        + "Content-Length: 10\r\n\r\na=1'&bb=22"));

        String lfHead = "POST /x HTTP/1.1\nHost: t\nContent-Length: 8\n\n";
        byte[] lf = bytes(lfHead + "a=1&bb=22");
        byte[] out4 = RequestBuilder.append(lf, lfHead.length(), slot(lf, ParamSlot.BODY, "a", "1", lfHead.length()), "'");
        check("LF 换行的请求也能同步 Content-Length，换行风格保持",
                str(out4).equals("POST /x HTTP/1.1\nHost: t\nContent-Length: 10\n\na=1'&bb=22"));

        String spacedHead = "POST /x HTTP/1.1\r\nHost: t\r\ncontent-length:   8 \r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n";
        byte[] spaced = bytes(spacedHead + "a=1&bb=22");
        byte[] out5 = RequestBuilder.append(spaced, spacedHead.length(), slot(spaced, ParamSlot.BODY, "a", "1", spacedHead.length()), "'");
        check("Content-Length 大小写与多余空格都能识别", str(out5).contains("content-length:   10 \r\n") && declaredLength(out5) == bodyLength(out5));

        byte[] dupBody = bytes("POST /x HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\na=1&b=2&a=333");
        int lastA = str(dupBody).indexOf("333");
        byte[] out7 = RequestBuilder.append(dupBody, str(dupBody).indexOf("\r\n\r\n") + 4,
                ParamSlot.of(ParamSlot.BODY, "a", "333", lastA, lastA + 3, false, false, false), "'");
        check("同名表单参数：改第二个 a，第一个 a 与 b 不动", str(out7).endsWith("a=1&b=2&a=333'")
                && declaredLength(out7) == bodyLength(out7));

        // multipart：字段值按原始字节追加
        String mp = "POST /up HTTP/1.1\r\nHost: t\r\nContent-Type: multipart/form-data; boundary=BOUND\r\nContent-Length: 0\r\n\r\n"
                + "--BOUND\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nabc\r\n--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nxyz\r\n--BOUND--\r\n";
        byte[] mpFixed = RequestBuilder.fixContentLength(bytes(mp));
        String mpText = str(mpFixed);
        int bodyAt = mpText.indexOf("--BOUND");
        int nameAt = mpText.indexOf("abc\r\n--BOUND");
        ParamSlot mpSlot = ParamSlot.of(ParamSlot.BODY, "name", "abc", nameAt, nameAt + 3, false, false, true);
        byte[] out6 = RequestBuilder.append(mpFixed, bodyAt, mpSlot, "%DF'/**/and+0=0");
        String wantSegment = "form-data; name=\"name\"\r\n\r\nabc" + str(Payloads.toBytes("%DF'/**/and+0=0")) + "\r\n--BOUND";
        check("multipart 字段按原始字节追加（不编码），文件部分不动，Content-Length 同步",
                str(out6).contains(wantSegment)
                        && str(out6).contains("filename=\"a.txt\"\r\n\r\nxyz\r\n--BOUND--")
                        && declaredLength(out6) == bodyLength(out6) && bodyLength(out6) == bodyLength(mpFixed) + 13);
    }

    // ---- JSON ----

    private static byte[] post(String body) {
        return bytes("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: "
                + str(bytes(body)).length() + "\r\n\r\n" + body);
    }

    private static int bodyOffset(byte[] request) {
        return RequestBuilder.headerEnd(request);
    }

    private static ParamSlot jsonSlot(byte[] request, String path) {
        int off = bodyOffset(request);
        byte[] body = Arrays.copyOfRange(request, off, request.length);
        for (JsonScanner.Leaf l : JsonScanner.scan(body)) {
            if (l.path.equals(path)) {
                return ParamSlot.of(ParamSlot.JSON, l.path, l.text, l.start + off, l.end + off, l.string, !l.string, false);
            }
        }
        throw new AssertionError("JSON 里没有 " + path);
    }

    private static byte[] appendLeaf(byte[] request, String path, String payload) {
        return RequestBuilder.append(request, bodyOffset(request), jsonSlot(request, path), payload);
    }

    private static byte[] replaceLeaf(byte[] request, String path, String newValue) {
        return RequestBuilder.replace(request, bodyOffset(request), jsonSlot(request, path), newValue);
    }

    /** 按路径取叶子的值（a.b / list[0].id / [0].id / m[1][0]） */
    private static String valueAt(MiniJson.Node root, String path) {
        MiniJson.Node cur = root;
        int i = 0;
        while (i < path.length()) {
            if (path.charAt(i) == '[') {
                int end = path.indexOf(']', i);
                cur = cur.items.get(Integer.parseInt(path.substring(i + 1, end)));
                i = end + 1;
                if (i < path.length() && path.charAt(i) == '.') {
                    i++;
                }
                continue;
            }
            int stop = path.length();
            int bracket = path.indexOf('[', i);
            int dot = path.indexOf('.', i);
            if (bracket >= 0) {
                stop = Math.min(stop, bracket);
            }
            if (dot >= 0) {
                stop = Math.min(stop, dot);
            }
            cur = cur.items.get(cur.keys.indexOf(path.substring(i, stop)));
            i = stop; // 停在分隔符上：'.' 跳过，'[' 留给下一轮
            if (i < path.length() && path.charAt(i) == '.') {
                i++;
            }
        }
        return cur.text;
    }

    /**
     * 用独立解析器核对新请求：请求体仍是严格合法的 JSON、恰好只有 path 这个叶子变了、Content-Length 正确；
     * 返回该叶子在服务器那边的值
     */
    private static String verify(byte[] before, byte[] after, String path) {
        String problem = null;
        String newValue = null;
        try {
            byte[] body = Arrays.copyOfRange(after, bodyOffset(after), after.length);
            String text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(body)).toString();
            MiniJson.Node a = MiniJson.parse(str(Arrays.copyOfRange(before, bodyOffset(before), before.length)));
            MiniJson.Node b = MiniJson.parse(text);
            String changed = MiniJson.changedLeaf(a, b);
            if (!path.equals(changed)) {
                problem = "改动的叶子是 " + changed + "，应为 " + path;
            } else {
                newValue = valueAt(b, path);
            }
        } catch (Exception e) {
            problem = e.toString();
        }
        if (declaredLength(after) != bodyLength(after)) {
            problem = "Content-Length 不对: 声明 " + declaredLength(after) + "，实际 " + bodyLength(after);
        }
        if (problem != null) {
            throw new AssertionError(problem + "\n       新请求体: " + str(Arrays.copyOfRange(after, bodyOffset(after), after.length)));
        }
        return newValue;
    }

    private static void testRequestBuilderJson() {
        byte[] r1 = post("{\"a\":\"1\",\"b\":\"hello\"}");
        check("JSON 字符串追加：插在闭引号之前，Content-Length 同步",
                verify(r1, appendLeaf(r1, "b", "'"), "b").equals("hello'")
                        && str(appendLeaf(r1, "b", "'")).endsWith("{\"a\":\"1\",\"b\":\"hello'\"}"));
        check("JSON 字符串追加带空格的 payload", verify(r1, appendLeaf(r1, "b", "/**/and+0=0"), "b").equals("hello/**/and 0=0"));
        check("JSON 字符串追加双引号会转义", verify(r1, appendLeaf(r1, "b", "\"and\"o\"=\"o"), "b").equals("hello\"and\"o\"=\"o")
                && str(appendLeaf(r1, "b", "\"")).endsWith("{\"a\":\"1\",\"b\":\"hello\\\"\"}"));
        check("JSON 字符串追加反斜杠会转义", str(appendLeaf(r1, "b", "\\")).endsWith("{\"a\":\"1\",\"b\":\"hello\\\\\"}"));
        check("JSON 字符串整体替换", verify(r1, replaceLeaf(r1, "b", "R"), "b").equals("R")
                && str(replaceLeaf(r1, "b", "R")).endsWith("{\"a\":\"1\",\"b\":\"R\"}"));
        check("JSON 字符串替换成含引号/反斜杠/换行/中文的值",
                verify(r1, replaceLeaf(r1, "b", "q\"\\\n中文"), "b").equals("q\"\\\n中文"));
        check("JSON 字符串追加 %DF'：落单高位字节写成 \\u00DF，请求体仍是合法 JSON",
                verify(r1, appendLeaf(r1, "b", "%DF'"), "b").equals("hello\u00DF'"));
        check("JSON 字符串追加宽字节探针", verify(r1, appendLeaf(r1, "b", DeepTemplates.WIDE_GBK_SUFFIX), "b")
                .equals("hello鎈'\"\\("));

        byte[] r2 = post("{\"id\":1}");
        check("JSON 数字改成带引号的字符串再追加",
                verify(r2, appendLeaf(r2, "id", "'"), "id").equals("1'") && str(appendLeaf(r2, "id", "'")).endsWith("{\"id\":\"1'\"}"));
        check("JSON 数字整体替换", verify(r2, replaceLeaf(r2, "id", "jcfbtmtytlzllcoyysel"), "id").equals("jcfbtmtytlzllcoyysel")
                && str(replaceLeaf(r2, "id", "jcfbtmtytlzllcoyysel")).endsWith("{\"id\":\"jcfbtmtytlzllcoyysel\"}"));

        byte[] r3 = post("{\"x\":1e5,\"y\":-2.5}");
        check("JSON 科学计数法/负数叶子的区间准确", verify(r3, appendLeaf(r3, "y", "'"), "y").equals("-2.5'")
                && str(appendLeaf(r3, "y", "'")).endsWith("{\"x\":1e5,\"y\":\"-2.5'\"}")
                && verify(r3, appendLeaf(r3, "x", "'"), "x").equals("1e5'"));

        byte[] r4 = post("{\n  \"a\" : \"1\" ,\n  \"b\" : \"x y\",\n  \"c\" : [ 1 , 2 ]\n}\n");
        check("美化排版的 JSON 也能准确拼接", verify(r4, appendLeaf(r4, "b", "'"), "b").equals("x y'")
                && verify(r4, appendLeaf(r4, "c[1]", "'"), "c[1]").equals("2'"));

        byte[] r5 = post("{\"id\":\"first\",\"inner\":{\"id\":\"second\"}}");
        check("JSON 同名键：改第二个，第一个不动", "second'".equals(verify(r5, appendLeaf(r5, "inner.id", "'"), "inner.id")));

        byte[] r6 = post("[{\"id\":1},{\"id\":2}]");
        check("JSON 根数组", "2'".equals(verify(r6, appendLeaf(r6, "[1].id", "'"), "[1].id")));

        byte[] r7 = post("{\"list\":[{\"k\":\"v1\"},{\"k\":\"v2\"}],\"m\":[[1,2],[3,4]]}");
        check("JSON 数组里对象的字段、二维数组元素",
                "v2'".equals(verify(r7, appendLeaf(r7, "list[1].k", "'"), "list[1].k"))
                        && "4'".equals(verify(r7, appendLeaf(r7, "m[1][1]", "'"), "m[1][1]")));

        byte[] r8 = bytes("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n\r\n{\"a\":\"say \\\"hi\\\"\",\"b\":\"\\u4e2d\\u6587\"}");
        check("值里有转义引号/\\u 转义时不被干扰；没有 Content-Length 时补上",
                "\u4e2d\u6587'".equals(verify(r8, appendLeaf(r8, "b", "'"), "b"))
                        && str(appendLeaf(r8, "b", "'")).contains("Content-Length: ")
                        && str(appendLeaf(r8, "b", "'")).contains("{\"a\":\"say \\\"hi\\\"\",\"b\":\"\\u4e2d\\u6587'\"}"));

        byte[] r9 = post("{\"a\":true,\"b\":null,\"c\":{\"d\":[]},\"e\":\"ok\"}");
        check("布尔/null/空容器不是叶子，只有 e 被测", "ok'".equals(verify(r9, appendLeaf(r9, "e", "'"), "e")));

        // 宽松写法：单引号字符串里的 ' 必须转义成 \'，" 保持原样
        byte[] sq = post("{'a':'x','b':'y'}");
        List<String[]> sqPairs = FakeMontoya.FakeRequest.flatPairs(str(bodyOf(appendLeaf(sq, "b", "'"))));
        check("JSON 单引号字符串追加含 ' 的 payload：转义成 \\'，值不被截断",
                sqPairs.size() == 2 && sqPairs.get(0)[1].equals("'x'") && sqPairs.get(1)[1].equals("'y\\''"));
        check("JSON 单引号字符串替换：' 转义，\" 原样",
                FakeMontoya.FakeRequest.flatPairs(str(bodyOf(replaceLeaf(sq, "b", "it's \"q\"")))).get(1)[1]
                        .equals("'it\\'s \"q\"'")
                        && declaredLength(replaceLeaf(sq, "b", "it's")) == bodyLength(replaceLeaf(sq, "b", "it's")));
        byte[] tc = post("{\"a\":\"1\",\"b\":\"hello\",}");
        check("JSON 尾逗号的请求体也能准确拼接", str(appendLeaf(tc, "b", "'")).endsWith("{\"a\":\"1\",\"b\":\"hello'\",}")
                && declaredLength(appendLeaf(tc, "b", "'")) == bodyLength(appendLeaf(tc, "b", "'")));

        byte[] big = post("{\"s\":\"" + repeat("x", 60000) + "\",\"t\":\"y\"}");
        check("很大的 JSON 体也能拼接，Content-Length 正确", "y'".equals(verify(big, appendLeaf(big, "t", "'"), "t")));
    }

    private static byte[] bodyOf(byte[] request) {
        int off = RequestBuilder.headerEnd(request);
        return Arrays.copyOfRange(request, off, request.length);
    }

    private static String repeat(String s, int n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) {
            sb.append(s);
        }
        return sb.toString();
    }

    /** 全部深度模板 + 全部变体，打到 JSON 字符串值和数字值上：请求体必须始终合法、只动目标叶子 */
    private static void testEveryTemplateKeepsJsonValid() {
        String origin = "o'ne\"il\\l";
        String body = "{\"q\":\"" + origin.replace("\\", "\\\\").replace("\"", "\\\"") + "\",\"n\":7,\"o\":{\"k\":\"v\"},\"l\":[1,\"w\"]}";
        byte[] req = post(body);
        int total = 0;
        String problem = null;
        for (DeepTemplates.Probe[] group : new DeepTemplates.Probe[][]{
                DeepTemplates.BOOL_PAIRS, DeepTemplates.BOOL_SINGLES, DeepTemplates.ERROR, DeepTemplates.TIME}) {
            for (DeepTemplates.Probe pr : group) {
                for (int v : new int[]{DeepTemplates.PLAIN, DeepTemplates.TRUE, DeepTemplates.FALSE,
                        DeepTemplates.SLEEP_ZERO, DeepTemplates.SLEEP_N}) {
                    DeepTemplates.Rendered r = DeepTemplates.render(pr.template, origin, v);
                    total++;
                    try {
                        if (pr.replacesValue()) {
                            String got = verify(req, replaceLeaf(req, "q", r.text), "q");
                            if (!got.equals(Payloads.toText(r.text))) {
                                problem = r.text + " -> " + got;
                            }
                        } else {
                            String got = verify(req, appendLeaf(req, "q", r.appended), "q");
                            if (!got.equals(origin + Payloads.toText(r.appended))) {
                                problem = r.appended + " -> " + got;
                            }
                        }
                    } catch (AssertionError e) {
                        problem = e.getMessage();
                        break;
                    }
                }
            }
        }
        // 数字值：模板无前缀时整体替换，带 [Origin] 时追加到原值后面
        byte[] numReq = post("{\"q\":\"z\",\"n\":7}");
        for (DeepTemplates.Probe pr : DeepTemplates.TIME) {
            DeepTemplates.Rendered r = DeepTemplates.render(pr.template, "7", DeepTemplates.SLEEP_N);
            total++;
            try {
                String got = pr.replacesValue()
                        ? verify(numReq, replaceLeaf(numReq, "n", r.text), "n")
                        : verify(numReq, appendLeaf(numReq, "n", r.appended), "n");
                String expect = pr.replacesValue() ? Payloads.toText(r.text) : "7" + Payloads.toText(r.appended);
                if (!got.equals(expect)) {
                    problem = r.text + " -> " + got;
                }
            } catch (AssertionError e) {
                problem = e.getMessage();
            }
        }
        check("全部深度模板（" + total + " 次渲染）打到 JSON 上，请求体始终合法且只动目标叶子" + (problem == null ? "" : "：" + problem),
                problem == null);
    }

    // ---------------- 报错检测 ----------------

    private static void testErrDetector() {
        check("err MySQL 语法错误", ErrDetector.match("You have an error in your SQL syntax; check the manual") != null);
        check("err 大小写不敏感", ErrDetector.match("warning: mysql_fetch_array() expects") != null);
        check("err ORA 错误", ErrDetector.match("ORA-00933: SQL command not properly ended") != null);
        check("err 中文规则", ErrDetector.match("系统提示：附近有语法错误。") != null);
        check("err 跨行规则容忍", ErrDetector.match("You have an error in your SQL\nsyntax") != null);
        check("err 正常页面不误报", ErrDetector.match("<html><body>welcome to our shop</body></html>") == null);
        check("err 空输入", ErrDetector.match("") == null && ErrDetector.match(null) == null);
        check("pretty 把 \\s+ 显示成空格",
                ErrDetector.pretty(ErrDetector.match("You have an error in your SQL syntax; check the manual"))
                        .equals("You have an error in your SQL syntax"));
        check("pretty 去掉方括号的转义", ErrDetector.pretty("\\[MySQL\\]\\[ODBC").equals("[MySQL][ODBC") && ErrDetector.pretty(null).equals(""));
        check("内置报错规则 96 条，且没有重复、没有空规则", ErrDetector.ruleCount() == 96 && noDuplicateRules());
        check("中度报错 PoC 集不含 ' （轻度已经发过）",
                !Arrays.asList(ErrDetector.ERR_POCS).contains("'") && Arrays.asList(ErrDetector.ERR_POCS).contains("%DF'"));
    }

    /** 每条规则都能编译、都不为空、互不重复 */
    private static boolean noDuplicateRules() {
        java.util.Set<String> seen = new java.util.HashSet<String>();
        for (String body : new String[]{"x", "y"}) {
            // 触发类加载；逐条规则单独验证
        }
        try {
            java.lang.reflect.Field f = ErrDetector.class.getDeclaredField("RULES");
            f.setAccessible(true);
            for (String rule : (String[]) f.get(null)) {
                if (rule.trim().isEmpty() || !seen.add(rule) || java.util.regex.Pattern.compile(rule) == null) {
                    return false;
                }
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    // ---------------- 深度检测模板 ----------------

    private static void testTemplates() {
        int saved = DeepTemplates.sleepSeconds;
        DeepTemplates.sleepSeconds = 2;
        try {
            DeepTemplates.Probe num = DeepTemplates.BOOL_PAIRS[0];
            DeepTemplates.Rendered t = DeepTemplates.render(num.template, "1", DeepTemplates.TRUE);
            check("模板 布尔数值真包: " + t.text, t.text.matches("1/\\*\\*/and\\+(\\d)=\\1"));
            DeepTemplates.Rendered f = DeepTemplates.render(num.template, "1", DeepTemplates.FALSE);
            check("模板 布尔数值假包: " + f.text, f.text.matches("1/\\*\\*/and\\+(\\d)=(?:(?!\\1)\\d)"));
            check("模板 appended 是追加在原值后的部分", t.appended.equals(t.text.substring(1)));

            t = DeepTemplates.render(DeepTemplates.BOOL_PAIRS[1].template, "admin", DeepTemplates.TRUE);
            check("模板 布尔单引号真包: " + t.text, t.text.matches("admin'and'([a-z])'='\\1"));
            f = DeepTemplates.render(DeepTemplates.BOOL_PAIRS[1].template, "admin", DeepTemplates.FALSE);
            check("模板 布尔单引号假包: " + f.text, f.text.matches("admin'and'([a-z])'='(?:(?!\\1)[a-z])"));

            t = DeepTemplates.render(DeepTemplates.BOOL_PAIRS[2].template, "1", DeepTemplates.TRUE);
            check("模板 布尔双引号真包: " + t.text, t.text.matches("1\"and\"([a-z])\"=\"\\1"));

            DeepTemplates.Rendered e1 = DeepTemplates.render(DeepTemplates.ERROR[0].template, "1", DeepTemplates.PLAIN);
            check("模板 extractvalue 单引号: " + e1.text,
                    e1.text.matches("1'and/\\*\\*/extractvalue\\(1,concat\\(md5\\((\\d+)\\),char\\(126\\)\\)\\)and'")
                            && e1.text.contains("md5(" + e1.customInt + ")"));
            DeepTemplates.Rendered e3 = DeepTemplates.render(DeepTemplates.ERROR[2].template, "1", DeepTemplates.PLAIN);
            check("模板 extractvalue 无前缀整体替换原值: " + e3.text,
                    DeepTemplates.ERROR[2].replacesValue()
                            && e3.text.equals("extractvalue(1,concat(md5(" + e3.customInt + "),char(126)))")
                            && e3.appended.equals(e3.text));
            DeepTemplates.Rendered e4 = DeepTemplates.render(DeepTemplates.ERROR[3].template, "1", DeepTemplates.PLAIN);
            check("模板 MSSQL HashBytes: " + e4.text,
                    e4.text.equals("1'and/**/convert(int,sys.fn_sqlvarbasetostr(HashBytes('MD5','" + e4.customInt + "')))>'0"));

            DeepTemplates.Rendered z = DeepTemplates.render(DeepTemplates.TIME[0].template, "1", DeepTemplates.SLEEP_ZERO);
            check("模板 MySQL sleep 对照包: " + z.text, z.text.equals("(select*from(select+sleep(0)union/**/select+1)a)"));
            DeepTemplates.Rendered n = DeepTemplates.render(DeepTemplates.TIME[0].template, "1", DeepTemplates.SLEEP_N);
            check("模板 MySQL sleep 睡眠包: " + n.text, n.text.equals("(select*from(select+sleep(2)union/**/select+1)a)"));
            DeepTemplates.Rendered w = DeepTemplates.render(DeepTemplates.TIME[8].template, "2", DeepTemplates.SLEEP_N);
            check("模板 MSSQL waitfor: " + w.text,
                    w.text.matches("2/\\*\\*/and\\(select\\+1\\)>0waitfor/\\*\\*/delay'0:0:2'/\\*\\*/"));
            DeepTemplates.Rendered o = DeepTemplates.render(DeepTemplates.TIME[13].template, "2", DeepTemplates.PLAIN);
            check("模板 Oracle DBMS_PIPE: " + o.text,
                    o.text.matches("2/\\*\\*/and/\\*\\*/(\\d)=DBMS_PIPE\\.RECEIVE_MESSAGE\\('([a-z])',(0|2)\\)"));

            boolean clean = true;
            for (String text : allPayloadTexts()) {
                if (text.contains("[") && text.matches(".*\\[(Origin|Space|SleepTime|LoopN|RandStr|RandInt|CustomInt[^\\]]*)\\].*")) {
                    clean = false;
                    System.out.println("       留下了占位符: " + text);
                }
            }
            check("模板 全部占位符都被替换", clean);
            check("模板 时间判定阈值 = 睡眠秒数 - 0.5 秒", DeepTemplates.timeThresholdMs() == 1500L);

            // 占位符取值固定：反复扫描发出的 payload 完全一致，结果才可直接对比
            DeepTemplates.Rendered d1 = DeepTemplates.render(DeepTemplates.ERROR[0].template, "1", DeepTemplates.PLAIN);
            DeepTemplates.Rendered d2 = DeepTemplates.render(DeepTemplates.ERROR[0].template, "1", DeepTemplates.PLAIN);
            check("模板 渲染可复现：同一模板两次渲染完全一致",
                    d1.text.equals(d2.text) && d1.customInt.equals(d2.customInt) && d1.appended.equals(d2.appended));
            check("模板 报错标记各模板固定且互不相同",
                    !d1.customInt.equals(DeepTemplates.render(DeepTemplates.ERROR[1].template, "1", DeepTemplates.PLAIN).customInt)
                            && !d1.customInt.equals(DeepTemplates.render(DeepTemplates.ERROR[4].template, "1", DeepTemplates.PLAIN).customInt));
            check("基准探针是固定串", DeepTemplates.randomString(20).equals("xzhsqlbaselineprobex"));

            // 01-sqli.md 第一节的实测渲染（按 md 里的 2 秒对照，逐条核对）
            check("md 实测渲染 布尔对",
                    DeepTemplates.render("[Origin][Space]and+[RandInt]=[RandInt]", "1", DeepTemplates.TRUE).text.matches("1/\\*\\*/and\\+(\\d)=\\1")
                            && DeepTemplates.render("[Origin][Space]and+[RandInt]=[RandInt]", "1", DeepTemplates.FALSE).text.matches("1/\\*\\*/and\\+(\\d)=(?:(?!\\1)\\d)")
                            && DeepTemplates.render("[Origin]'and'[RandStr]'='[RandStr]", "1", DeepTemplates.TRUE).text.matches("1'and'[a-z]'='[a-z]")
                            && DeepTemplates.render("[Origin]\"and\"[RandStr]\"=\"[RandStr]", "1", DeepTemplates.TRUE).text.matches("1\"and\"[a-z]\"=\"[a-z]"));
            check("md 实测渲染 报错回显",
                    DeepTemplates.render(DeepTemplates.ERROR[0].template, "1", DeepTemplates.PLAIN).text.matches("1'and/\\*\\*/extractvalue\\(1,concat\\(md5\\(\\d+\\),char\\(126\\)\\)\\)and'")
                            && DeepTemplates.render(DeepTemplates.ERROR[1].template, "1", DeepTemplates.PLAIN).text.matches("1'and\\(select\\+1\\+from\\(select\\+count\\(\\*\\),concat\\(md5\\(\\d+\\),0x7e,floor\\(rand\\(0\\)\\*2\\)\\)x\\+from\\+information_schema\\.tables\\+group\\+by\\+x\\)a\\)and'")
                            && DeepTemplates.render(DeepTemplates.ERROR[4].template, "1", DeepTemplates.PLAIN).text.matches("convert\\(int,sys\\.fn_sqlvarbasetostr\\(HashBytes\\('MD5','\\d+'\\)\\)\\)"));
            check("md 实测渲染 时间盲注（四种库各一条）",
                    DeepTemplates.render(DeepTemplates.TIME[0].template, "1", DeepTemplates.SLEEP_N).text.equals("(select*from(select+sleep(2)union/**/select+1)a)")
                            && DeepTemplates.render(DeepTemplates.TIME[1].template, "1", DeepTemplates.SLEEP_N).text.equals("1'and(select*from(select+sleep(2))a/**/union/**/select+1)='")
                            && DeepTemplates.render(DeepTemplates.TIME[5].template, "1", DeepTemplates.SLEEP_N).text.equals("1'/**/and(select'1'from/**/pg_sleep(2))::text>'0")
                            && DeepTemplates.render(DeepTemplates.TIME[8].template, "1", DeepTemplates.SLEEP_N).text.equals("1/**/and(select+1)>0waitfor/**/delay'0:0:2'/**/")
                            && DeepTemplates.render(DeepTemplates.TIME[14].template, "2", DeepTemplates.SLEEP_N).text.matches("2'/\\*\\*/and/\\*\\*/DBMS_PIPE\\.RECEIVE_MESSAGE\\('([a-z])',2\\)='\\1")
                            && DeepTemplates.render(DeepTemplates.TIME[13].template, "2", DeepTemplates.SLEEP_ZERO).text.matches("2/\\*\\*/and/\\*\\*/\\d=DBMS_PIPE\\.RECEIVE_MESSAGE\\('[a-z]',0\\)")
                            && DeepTemplates.render(DeepTemplates.TIME[9].template, "2", DeepTemplates.SLEEP_N).text.equals("2'and(select+1)>0waitfor/**/delay'0:0:2")
                            && DeepTemplates.render(DeepTemplates.TIME[2].template, "1", DeepTemplates.SLEEP_N).text.equals("1\"and(select*from(select+sleep(2))a/**/union/**/select+1)=\"")
                            && DeepTemplates.render(DeepTemplates.TIME[3].template, "1", DeepTemplates.SLEEP_N).text.equals("1`and(select*from(select+sleep(2))a/**/union/**/select+1)#"));
        } finally {
            DeepTemplates.sleepSeconds = saved;
        }

        check("模板数量 布尔对 3 / 单发 4 / 报错 5 / 时间 16（含 SQLite）",
                DeepTemplates.BOOL_PAIRS.length == 3 && DeepTemplates.BOOL_SINGLES.length == 4
                        && DeepTemplates.ERROR.length == 5 && DeepTemplates.TIME.length == 16);
        DeepTemplates.Probe or = DeepTemplates.BOOL_SINGLES[3];
        DeepTemplates.Rendered r = DeepTemplates.render(or.template, "1", or.variant);
        check("模板 or 型用 N=N 渲染: " + r.text, r.text.matches("1/\\*\\*/or/\\*\\*/(\\d)=\\1--/\\*\\*/a"));
        check("md5Hex", DeepTemplates.md5Hex("123").equals("202cb962ac59075b964b07152d234b70"));
        check("随机串 20 位小写字母", DeepTemplates.randomString(20).matches("[a-z]{20}"));
        check("深度默认睡眠 5 秒（判定阈值 4.5 秒）", saved == 5 && DeepTemplates.timeThresholdMs() == 4500L);
    }

    // ---------------- sqlmap 启动器 ----------------

    private static void testSqlmap() throws Exception {
        check("os 识别", SqlmapLauncher.os("Mac OS X").equals(SqlmapLauncher.MAC)
                && SqlmapLauncher.os("Windows 10").equals(SqlmapLauncher.WIN)
                && SqlmapLauncher.os("Linux").equals(SqlmapLauncher.LINUX));
        check("render 替换 %R", SqlmapLauncher.render("python3 sqlmap.py -r %R --batch", "/tmp/a.raw", SqlmapLauncher.MAC)
                .equals("python3 sqlmap.py -r /tmp/a.raw --batch"));
        check("render 路径带空格时加引号",
                SqlmapLauncher.render("sqlmap -r %R", "/Users/a b/.xzh_sql/requests/x.raw", SqlmapLauncher.MAC)
                        .equals("sqlmap -r \"/Users/a b/.xzh_sql/requests/x.raw\""));
        check("render 路径里的 $ ` \\ \" 被转义",
                SqlmapLauncher.render("sqlmap -r %R", "/a$b`c\\d\"e.raw", SqlmapLauncher.MAC)
                        .equals("sqlmap -r \"/a\\$b\\`c\\\\d\\\"e.raw\""));
        check("render Windows 路径只加引号",
                SqlmapLauncher.render("sqlmap -r %R", "C:\\a b\\x.raw", SqlmapLauncher.WIN).equals("sqlmap -r \"C:\\a b\\x.raw\""));
        check("render 没有 %R 时原样返回", SqlmapLauncher.render("sqlmap -u http://x", "/tmp/a.raw", SqlmapLauncher.MAC).equals("sqlmap -u http://x"));
        check("默认命令（用户指定的完整参数）", SqlmapLauncher.defaultCommand(SqlmapLauncher.MAC).equals(SqlmapLauncher.DEFAULT_TEMPLATE)
                && SqlmapLauncher.defaultCommand(SqlmapLauncher.WIN).equals(SqlmapLauncher.DEFAULT_TEMPLATE));
        check("找不到 sqlmap 时也用默认模板", SqlmapLauncher.detectCommand(SqlmapLauncher.MAC, "/nonexistent").equals(SqlmapLauncher.DEFAULT_TEMPLATE));

        File tmp = Files.createTempDirectory("xzh-sql-selftest").toFile();
        try {
            // PATH 里放一个可执行的 sqlmap 和 gnome-terminal
            File bin = new File(tmp, "bin");
            File sqlmap = new File(bin, "sqlmap");
            File gnome = new File(bin, "gnome-terminal");
            boolean setup = bin.mkdirs();
            try {
                setup &= sqlmap.createNewFile() && sqlmap.setExecutable(true);
                setup &= gnome.createNewFile() && gnome.setExecutable(true);
            } catch (java.io.IOException e) {
                setup = false;
            }
            check("测试用的假 sqlmap / gnome-terminal 准备好", setup);

            check("PATH 里有没有 sqlmap 都是同一份默认模板",
                    SqlmapLauncher.detectCommand(SqlmapLauncher.LINUX, bin.getAbsolutePath()).equals(SqlmapLauncher.DEFAULT_TEMPLATE)
                            && SqlmapLauncher.detectCommand(SqlmapLauncher.LINUX, "/nonexistent").equals(SqlmapLauncher.DEFAULT_TEMPLATE));
            check("terminalCommand macOS", SqlmapLauncher.terminalCommand(SqlmapLauncher.MAC, new File("/a/s.command"), null)
                    .equals(Arrays.asList("open", "-a", "Terminal", "/a/s.command")));
            File winScript = new File("win", "s.bat");
            List<String> win = SqlmapLauncher.terminalCommand(SqlmapLauncher.WIN, winScript, null);
            check("terminalCommand Windows：start 带标题，/k 保留窗口", win.size() == 7 && win.get(0).equals("cmd.exe")
                    && win.get(1).equals("/c") && win.get(2).equals("start") && win.get(3).equals("\"sqlmap\"")
                    && win.get(4).equals("cmd.exe") && win.get(5).equals("/k")
                    && win.get(6).equals(winScript.getAbsolutePath()));
            check("terminalCommand Linux 找到 gnome-terminal",
                    SqlmapLauncher.terminalCommand(SqlmapLauncher.LINUX, new File("/a/s.command"), bin.getAbsolutePath())
                            .equals(Arrays.asList("gnome-terminal", "--", "/a/s.command")));
            check("terminalCommand Linux 没有终端返回 null",
                    SqlmapLauncher.terminalCommand(SqlmapLauncher.LINUX, new File("/a/s.command"), "/nonexistent") == null);

            // prepare：两条请求 → 两个请求文件 + 一个脚本
            File base = new File(tmp, "base");
            byte[] r1 = bytes("GET /a?id=1 HTTP/1.1\r\nHost: example.com\r\n\r\n");
            byte[] r2 = bytes("POST /b HTTP/1.1\r\nHost: x.com:8443\r\nContent-Length: 2\r\n\r\nx");
            SqlmapLauncher.Plan plan = SqlmapLauncher.prepare("cd /opt/sqlmap && python3 sqlmap.py -r %R --batch",
                    Arrays.asList(r1, r2), Arrays.asList("example.com", "例 如.com:8443"), base);
            check("prepare 写了两个请求文件，内容与请求字节完全一致", plan.requestFiles.size() == 2
                    && Arrays.equals(Files.readAllBytes(plan.requestFiles.get(0).toPath()), r1)
                    && Arrays.equals(Files.readAllBytes(plan.requestFiles.get(1).toPath()), r2)
                    && plan.requestFiles.get(0).getParentFile().getName().equals("requests"));
            String n0 = plan.requestFiles.get(0).getName();
            String n1 = plan.requestFiles.get(1).getName();
            check("请求文件名：安全字符 + 同一批共用时间戳（" + n0 + " / " + n1 + "）",
                    n0.matches("example\\.com-\\d{8}-\\d{6}-0\\.raw")
                            && n1.equals("___.com_8443" + n0.substring("example.com".length()).replace("-0.raw", "-1.raw")));
            check("每条请求对应一条命令，%R 已替换", plan.commands.size() == 2
                    && plan.commands.get(0).equals("cd /opt/sqlmap && python3 sqlmap.py -r "
                            + plan.requestFiles.get(0).getAbsolutePath() + " --batch")
                    && plan.commands.get(1).endsWith(plan.requestFiles.get(1).getAbsolutePath() + " --batch"));
            check("脚本已生成且有执行权限", plan.script.exists() && plan.script.canExecute()
                    && plan.script.getParentFile().equals(base.getAbsoluteFile())
                    && plan.script.getName().startsWith("sqlmap-") && plan.script.getName().endsWith(".command"));
            String script = new String(Files.readAllBytes(plan.script.toPath()), StandardCharsets.UTF_8);
            check("脚本内容：shebang + 每条命令一行 + 收尾提示",
                    script.startsWith("#!/bin/bash\n") && script.contains(plan.commands.get(0) + "\n")
                            && script.contains(plan.commands.get(1) + "\n") && script.contains("[xzh SQL] sqlmap 已结束"));
            File winDir = new File(tmp, "win");
            check("Windows 脚本目录创建成功", winDir.mkdirs());
            check("Windows 脚本内容", winScriptOk(winDir));

            // 真跑一遍脚本（命令换成 cat/echo，不碰 sqlmap）
            List<String> lines = java.util.Collections.synchronizedList(new ArrayList<String>());
            SqlmapLauncher.Plan echoPlan = SqlmapLauncher.prepare("cat %R && echo done", Arrays.asList(r1),
                    Arrays.asList("example.com"), base);
            SqlmapLauncher.runScript(echoPlan.script, SqlmapLauncher.os(System.getProperty("os.name", "")), lines::add, false);
            check("脚本可以被 bash 实际执行（命令里的路径引用正确）：共 " + lines.size() + " 行",
                    lines.size() == 7 && lines.get(0).startsWith("[sqlmap] GET /a?id=1 HTTP/1.1")
                            && lines.get(1).startsWith("[sqlmap] Host: example.com")
                            && lines.get(2).trim().equals("[sqlmap]")
                            && lines.get(3).equals("[sqlmap] done")
                            && lines.get(4).trim().equals("[sqlmap]")
                            && lines.get(5).startsWith("[sqlmap] [xzh SQL] sqlmap 已结束，请求文件: " + echoPlan.requestFiles.get(0).getAbsolutePath())
                            && lines.get(6).equals("[xzh SQL] sqlmap 已结束，退出码 0"));

            // 目录名里有空格、$、反引号、双引号：命令里的路径引用和收尾提示都不能出错
            File odd = new File(tmp, "a b$c`d\"e");
            List<String> oddLines = java.util.Collections.synchronizedList(new ArrayList<String>());
            SqlmapLauncher.Plan oddPlan = SqlmapLauncher.prepare("echo %R", Arrays.asList(r1),
                    Arrays.asList("example.com"), odd);
            SqlmapLauncher.runScript(oddPlan.script, SqlmapLauncher.os(System.getProperty("os.name", "")), oddLines::add, false);
            String oddPath = oddPlan.requestFiles.get(0).getAbsolutePath();
            check("目录名带 空格 / $ / 反引号 / 双引号 时路径引用正确（实际输出 " + oddLines + "）",
                    oddLines.size() == 4 && oddLines.get(0).equals("[sqlmap] " + oddPath)
                            && oddLines.get(2).equals("[sqlmap] [xzh SQL] sqlmap 已结束，请求文件: " + oddPath));

            // 选路径自动填命令：.py 用 python3 跑；选目录时找里面的 sqlmap.py；找不到返回 null
            File pathDir = new File(tmp, "sqlmapdir");
            check("commandForPath 测试目录创建成功", pathDir.mkdirs());
            File sqlmapPy = new File(pathDir, "sqlmap.py");
            Files.write(sqlmapPy.toPath(), bytes("# sqlmap"));
            String filled = SqlmapLauncher.commandForPath(SqlmapLauncher.MAC, sqlmapPy.getAbsolutePath());
            check("commandForPath: .py 文件填出 python3 命令（" + filled + "）",
                    filled != null && filled.startsWith("python3 ") && filled.contains(sqlmapPy.getAbsolutePath())
                            && filled.endsWith(" -r %R"));
            check("commandForPath: 选目录时找里面的 sqlmap.py，和直接选文件填出来的一样",
                    filled.equals(SqlmapLauncher.commandForPath(SqlmapLauncher.MAC, pathDir.getAbsolutePath())));
            check("commandForPath: 空路径 / 不存在的路径 / 没有 sqlmap 的目录都返回 null",
                    SqlmapLauncher.commandForPath(SqlmapLauncher.MAC, "  ") == null
                            && SqlmapLauncher.commandForPath(SqlmapLauncher.MAC, new File(tmp, "nope").getAbsolutePath()) == null
                            && SqlmapLauncher.commandForPath(SqlmapLauncher.MAC, tmp.getAbsolutePath()) == null);

            // 清理：7 天前的请求文件和脚本删掉，别的文件不动
            long old = System.currentTimeMillis() - 30L * 24 * 3600 * 1000;
            File reqDir = new File(base, "requests");
            File oldReq = new File(reqDir, "old-1.raw");
            File oldScript = new File(base, "sqlmap-20000101-000000.command");
            File keepOther = new File(reqDir, "notes.txt");
            File baseOther = new File(base, "README.txt");
            boolean aged = true;
            for (File f : new File[]{oldReq, oldScript, keepOther, baseOther}) {
                try {
                    aged &= f.createNewFile() && f.setLastModified(old);
                } catch (java.io.IOException e) {
                    aged = false;
                }
            }
            check("准备 30 天前的旧文件", aged);
            SqlmapLauncher.prepare("sqlmap -r %R", Arrays.asList(r1), Arrays.asList("example.com"), base);
            check("7 天前的请求文件和脚本被清掉", !oldReq.exists() && !oldScript.exists());
            check("其它文件不动，新的请求文件保留", keepOther.exists() && baseOther.exists()
                    && plan.requestFiles.get(0).exists());
            check("safeName", SqlmapLauncher.safeName("例 如.com:8443/path").equals("___.com_8443_path")
                    && SqlmapLauncher.safeName(null).equals("request") && SqlmapLauncher.safeName("").equals("request")
                    && SqlmapLauncher.safeName(repeat("a", 100)).length() == 80);
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static boolean winScriptOk(File dir) throws Exception {
        File script = SqlmapLauncher.writeScript(dir, Arrays.asList("python sqlmap.py -r C:\\a b\\x.raw --batch"),
                Arrays.asList(new File("C:\\a b\\x.raw")), SqlmapLauncher.WIN, "20260101-000000");
        String text = new String(Files.readAllBytes(script.toPath()), StandardCharsets.UTF_8);
        return script.getName().equals("sqlmap-20260101-000000.bat")
                && text.equals("@echo off\r\nchcp 65001 >nul\r\npython sqlmap.py -r C:\\a b\\x.raw --batch\r\n"
                        + "echo.\r\necho [xzh SQL] sqlmap 已结束，请求文件: " + new File("C:\\a b\\x.raw").getAbsolutePath() + "\r\n");
    }

    private static void deleteRecursively(File f) {
        File[] kids = f.listFiles();
        if (kids != null) {
            for (File k : kids) {
                deleteRecursively(k);
            }
        }
        if (!f.delete()) {
            System.out.println("       临时文件没删掉: " + f);
        }
    }

    // ---------------- 参数黑名单 ----------------

    private static void testParamBlacklist() {
        PluginState s = new PluginState();
        check("黑名单为空：都测", !s.isParamBlacklisted("token") && !s.isParamBlacklisted(""));
        s.blackParams = "token, csrf_token";
        check("黑名单 等于参数名就算（忽略大小写）", s.isParamBlacklisted("token") && s.isParamBlacklisted("TOKEN")
                && s.isParamBlacklisted("csrf_token") && !s.isParamBlacklisted("csrftoken")
                && !s.isParamBlacklisted("tokens") && !s.isParamBlacklisted("id"));
        s.blackParams = "a，b\nc";
        check("黑名单 支持中文逗号和换行分隔", s.isParamBlacklisted("a") && s.isParamBlacklisted("b")
                && s.isParamBlacklisted("c") && !s.isParamBlacklisted("d"));
        s.blackParams = "user.name";
        check("黑名单 JSON 完整路径只匹配那一个", s.isParamBlacklisted("user.name")
                && !s.isParamBlacklisted("name") && !s.isParamBlacklisted("other.name"));
        s.blackParams = "token";
        check("黑名单 JSON 按末段名也算", s.isParamBlacklisted("user.token") && s.isParamBlacklisted("list[0].token"));
        s.blackParams = null;
        check("黑名单 null 安全", !s.isParamBlacklisted("a") && !s.isParamBlacklisted(null));
    }

    private static void testRemoveClean() {
        SourceTableModel m = new SourceTableModel();
        m.add(new LogEntry(1, "Repeater", null, "http://t/a", "", "", "", "", "", "k1", 0, 0, "轻度 end!"));
        m.add(new LogEntry(2, "Repeater", null, "http://t/b", "", "", "", "", "", "k2", 0, 0, "中度 end! char-error"));
        m.add(new LogEntry(3, "Repeater", null, "http://t/c", "", "", "", "", "", "k3", 0, 0, "深度 end! time_mysql"));
        m.add(new LogEntry(4, "Repeater", null, "http://t/d", "", "", "", "", "", "k4", 0, 0, "轻度 手动停止"));
        int n = m.removeClean();
        check("删除无漏洞历史: 只删扫描完无命中的行，带类型/手动停止的保留", n == 1 && m.getRowCount() == 3
                && m.get(0).state.equals("中度 end! char-error") && m.get(1).state.equals("深度 end! time_mysql")
                && m.get(2).state.equals("轻度 手动停止"));
    }

    // ---------------- 配置保存 ----------------

    @SuppressWarnings("unchecked")
    private static Preferences fakePreferences(final Map<String, String> store) {
        return (Preferences) Proxy.newProxyInstance(SelfTest.class.getClassLoader(), new Class<?>[]{Preferences.class},
                new InvocationHandler() {
                    @Override
                    public Object invoke(Object p, Method m, Object[] a) {
                        String n = m.getName();
                        if (n.equals("toString")) {
                            return "fakePreferences";
                        }
                        if (n.equals("hashCode")) {
                            return System.identityHashCode(p);
                        }
                        if (n.equals("equals")) {
                            return p == a[0];
                        }
                        String type = n.startsWith("get") ? m.getReturnType().getSimpleName() : a[1].getClass().getSimpleName();
                        String key = type + ":" + a[0];
                        if (n.startsWith("get")) {
                            return store.containsKey(key) ? parse(type, store.get(key)) : null;
                        }
                        if (n.startsWith("set")) {
                            store.put(key, String.valueOf(a[1]));
                            return null;
                        }
                        if (n.startsWith("delete")) {
                            store.remove(key);
                            return null;
                        }
                        throw new AssertionError("未预期调用 Preferences." + n);
                    }
                });
    }

    private static Object parse(String type, String v) {
        switch (type) {
            case "String": return v;
            case "Integer": return Integer.valueOf(v);
            case "Boolean": return Boolean.valueOf(v);
            case "Long": return Long.valueOf(v);
            case "Short": return Short.valueOf(v);
            case "Byte": return Byte.valueOf(v);
            default: throw new AssertionError("未预期的类型 " + type);
        }
    }

    private static void testConfig() {
        Map<String, String> store = new HashMap<String, String>();
        PluginState s = new PluginState();
        s.threshold = 0.85;
        s.detectMode = PluginState.MODE_DEEP;
        s.whiteOn = true;
        s.whiteDomains = "a.com,b.com";
        s.blackParams = "token,csrf";
        s.sqlmapCommand = "cd /opt/sqlmap && python3 sqlmap.py -r %R --batch";
        s.rateLimitOn = true;
        s.rateDelayMs = 500;
        s.stopOnHit = true;
        PluginConfig.save(s, fakePreferences(store));

        PluginState loaded = new PluginState();
        PluginConfig.load(loaded, fakePreferences(store));
        check("配置保存后重新载入：各字段一致",
                loaded.threshold == 0.85 && loaded.detectMode == PluginState.MODE_DEEP && loaded.whiteOn
                        && loaded.whiteDomains.equals("a.com,b.com") && loaded.blackParams.equals("token,csrf")
                        && loaded.sqlmapCommand.equals("cd /opt/sqlmap && python3 sqlmap.py -r %R --batch")
                        && loaded.rateLimitOn && loaded.rateDelayMs == 500 && loaded.stopOnHit);
        check("会话开关不写入配置（每次启动都是默认值）", loaded.pluginOn && !loaded.listenProxy && !loaded.listenRepeater
                && store.size() == 9);

        PluginState fresh = new PluginState();
        String defaultCmd = fresh.sqlmapCommand;
        PluginConfig.load(fresh, fakePreferences(new HashMap<String, String>()));
        check("没有存过配置时保持默认值", fresh.threshold == 0.9 && fresh.detectMode == PluginState.MODE_LIGHT
                && !fresh.whiteOn && fresh.whiteDomains.isEmpty() && fresh.blackParams.isEmpty()
                && fresh.sqlmapCommand.equals(defaultCmd)
                && !fresh.rateLimitOn && fresh.rateDelayMs == 1000);

        Map<String, String> bad = new HashMap<String, String>();
        bad.put("String:xzhSql.threshold", "abc");
        bad.put("Integer:xzhSql.detectMode", "9");
        bad.put("String:xzhSql.sqlmapCommand", "   ");
        bad.put("Integer:xzhSql.rateDelayMs", "3"); // 小于 50ms 的间隔按无效丢弃
        PluginState s2 = new PluginState();
        PluginConfig.load(s2, fakePreferences(bad));
        check("存坏的值被忽略", s2.threshold == 0.9 && s2.detectMode == PluginState.MODE_LIGHT
                && s2.sqlmapCommand.equals(defaultCmd) && !s2.rateLimitOn && s2.rateDelayMs == 1000);
        check("sqlmap 默认命令带 %R", defaultCmd.contains(SqlmapLauncher.PLACEHOLDER));
    }
}
