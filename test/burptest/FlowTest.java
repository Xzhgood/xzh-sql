package burptest;

import burp.AttackTableModel;
import burp.BurpExtender;
import burp.LogEntry;
import burp.PluginState;
import burp.SourceTableModel;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.core.DeepDetect;
import burp.core.DeepTemplates;
import burp.core.ParamLocator;
import burp.core.ParamSlot;
import burp.core.Scanner;

import javax.swing.AbstractButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 扫描流程自测：用伪造的 Montoya API（FakeMontoya）把插件完整跑一遍，统计每个参数实际发出的 payload。
 * 假服务端会核对每一次请求：除目标参数外其它内容必须原样（JSON 用独立解析器逐叶子比对），
 * Content-Length 必须正确；核对不上就记为错误。
 * 最后从入口类 BurpExtender 开始跑一遍：HTTP 处理器、右键菜单、配置记忆、卸载。
 * 运行：./test.sh（Burp jar 提供 burp.api.montoya.* 接口）
 */
public class FlowTest {

    private static int pass = 0;
    private static int fail = 0;

    /** 测试里把睡眠秒数降到 1，时间判定阈值随之变为 500ms */
    private static final int SLEEP = 1;

    /** 深度模板全集的请求数：基准 1 + 真假对 6 + 单发 4 + 报错 5 + 时间 32（含 SQLite）+ 宽字节 2 */
    private static final int DEEP_REQUESTS = 50;

    public static void main(String[] args) throws Exception {
        System.setProperty("java.awt.headless", "true");
        FakeMontoya.installFactory();
        DeepTemplates.sleepSeconds = SLEEP;

        neutralize();
        lightUrl();
        mediumSqli();
        mediumQuoteFails();
        mediumConcatOnly();
        mediumOrderSql();
        lightForm();
        lightJson();
        mediumJsonDuplicateKeys();
        jsonKitchenSink();
        jsonNotDeclared();
        jsonLenientBodies();
        jsonFallbackToBurpParams();
        jsonDeep();
        deepVulnerableMysql();
        deepNoBoolDiff("mysql", "err_mysql", "time_mysql");
        deepNoBoolDiff("mssql", "err_mssql", "time_mssql");
        deepTimeOnly("mysql", "time_mysql");
        deepTimeOnly("mssql", "time_mssql");
        deepTimeOnly("pg", "time_pg");
        deepTimeOnly("oracle", "time_oracle");
        deepCleanReflect();
        deepCleanEcho();
        deepJitter();
        deepWidebyte();
        cookiesNotTested();
        paramBlacklist();
        rateLimit();
        stopAllTest();
        clearListRescan();
        inTableForwardDeep();
        editorRightClickPair();
        deepStopOnHit();
        deepStopOnHitUi();
        manualParamSelection();
        rightClickOverride();
        entryPoint();
        configMemory();
        rateUiMemory();

        System.out.println();
        System.out.println("PASS=" + pass + " FAIL=" + fail);
        if (fail > 0) {
            System.exit(1);
        }
    }

    // ---------------- 回显中和 ----------------

    private static void neutralize() {
        check("neutralize 删掉回显的追加部分",
                DeepDetect.neutralize("<p>value=1'and'o'='o</p>", "'and'o'='o", "").equals("<p>value=1</p>"));
        check("neutralize 替换类换回原值",
                DeepDetect.neutralize("<p>value=jcfbtmtytlzllcoyysel</p>", "jcfbtmtytlzllcoyysel", "1").equals("<p>value=1</p>"));
        check("neutralize 回显的是 URL 解码后的形式",
                DeepDetect.neutralize("<p>1%27and%27o%27%3D%27o</p>", "'and'o'='o", "").equals("<p>1</p>"));
        check("neutralize + 被还原成空格",
                DeepDetect.neutralize("<p>1/**/and 0=0</p>", "/**/and 0=0", "").equals("<p>1</p>"));
        check("neutralize 空格被写成 + 或 %20",
                DeepDetect.neutralize("<p>1/**/and+0%3D0</p>", "/**/and 0=0", "").equals("<p>1</p>")
                        && DeepDetect.neutralize("<p>1/**/and%200%3D0</p>", "/**/and 0=0", "").equals("<p>1</p>"));
        check("neutralize 引号被 HTML 转义",
                DeepDetect.neutralize("<p>1&#039;and&#039;o&#039;=&#039;o</p>", "'and'o'='o", "").equals("<p>1</p>"));
        check("neutralize 回显的是部分编码的形式（保留 +）",
                DeepDetect.neutralize("<p>1%2F%2A%2A%2Fand+0%3D0</p>", "/**/and 0=0", "").equals("<p>1</p>"));
        check("neutralize 页面回显的是插件自己发出的编码形式（/ * 不编码，= 编码）",
                DeepDetect.neutralize("<p>Search: 1/**/and+0%3D0</p>", "/**/and 0=0", "").equals("<p>Search: 1</p>")
                        && DeepDetect.neutralize("<p>1/**/and%200%3D0</p>", "/**/and 0=0", "").equals("<p>1</p>"));
        check("neutralize 各种编码方式可以任意组合（JS 风格保留 *、只还原 /**/、HTML 与百分号混用）",
                DeepDetect.neutralize("<p>1%2F**%2Fand%200%3D0</p>", "/**/and 0=0", "").equals("<p>1</p>")
                        && DeepDetect.neutralize("<p>1 and 0=0</p>", "/**/and 0=0", "").equals("<p>1</p>")
                        && DeepDetect.neutralize("<p>1&#039;and%27o&#039;=&#039;o</p>", "'and'o'='o", "").equals("<p>1</p>")
                        && DeepDetect.neutralize("<p>1'and'o'='o</p>", "'and'o'='o", "").equals("<p>1</p>"));
        check("neutralize 非 ASCII 字符按原文或 UTF-8 百分号编码回显都能抹掉",
                DeepDetect.neutralize("<p>value=1鎈'\"\\(</p>", "鎈'\"\\(", "").equals("<p>value=1</p>")
                        && DeepDetect.neutralize("<p>value=1%E9%8E%88'%22%5C(</p>", "鎈'\"\\(", "").equals("<p>value=1</p>"));
        check("neutralize 百分号编码的十六进制是小写也能抹掉（ASP.NET 风格）",
                DeepDetect.neutralize("<p>1/**/and+0%3d0</p>", "/**/and 0=0", "").equals("<p>1</p>")
                        && DeepDetect.neutralize("<p>1%2f%2a%2a%2fand+0%3d0</p>", "/**/and 0=0", "").equals("<p>1</p>"));
        check("neutralize 不区分大小写以外的字符不会被误伤（大小写不同的回显不算探针）",
                DeepDetect.neutralize("<p>value=1/**/AND 0=0</p>", "/**/and 0=0", "").equals("<p>value=1/**/AND 0=0</p>"));
        check("neutralize 响应是 JSON 时双引号探针被转义后回显",
                DeepDetect.neutralize("{\"q\":\"1\\\"and\\\"o\\\"=\\\"o\"}", "1\"and\"o\"=\"o", "").equals("{\"q\":\"\"}"));
        check("neutralize 响应是 JSON 时引号被转义后回显",
                DeepDetect.neutralize("{\"q\":\"1\\\"and\\\"o\\\"=\\\"o\"}", "\"and\"o\"=\"o", "").equals("{\"q\":\"1\"}"));
        check("neutralize 响应是 JSON 时反斜杠被转义后回显",
                DeepDetect.neutralize("{\"q\":\"1'\\\"\\\\(\"}", "'\"\\(", "").equals("{\"q\":\"1\"}"));
        check("neutralize 没有回显时原样返回",
                DeepDetect.neutralize("<p>hello</p>", "'and'o'='o", "").equals("<p>hello</p>"));
    }

    // ---------------- 轻度 / 中度 ----------------

    /** 轻度检测：只发 ' 、''，纯数字追加 -1、-0 */
    private static void lightUrl() {
        Env env = new Env("GET /search?id=1&name=x HTTP/1.1\r\nHost: t\r\n\r\n");
        env.run(PluginState.MODE_LIGHT);
        check("轻度/URL: id 的 ' 一次", env.count("id", "1'") == 1);
        check("轻度/URL: id 的 '' 一次", env.count("id", "1''") == 1);
        check("轻度/URL: 纯数字 id 的 -1、-0 各一次", env.count("id", "1-1") == 1 && env.count("id", "1-0") == 1);
        check("轻度/URL: name 只发了 ' 与 ''", env.values("name").size() == 2);
        boolean allSim = !env.attackModel.rows().isEmpty();
        for (LogEntry e : env.attackModel.rows()) {
            allSim &= e.similarity != null && !e.similarity.isEmpty();
        }
        check("轻度/URL: 相似度列每行都有值（没命中的行也显示）", allSim);
        check("轻度/URL: 状态是 轻度 end!（实际 " + env.finalState() + "）", env.finalState().equals("轻度 end!"));
        check("轻度/URL: 无扫描异常", env.noError());
    }

    /** 中度检测，模拟存在字符型注入的接口 */
    private static void mediumSqli() {
        Env env = new Env("GET /search?id=1&name=x HTTP/1.1\r\nHost: t\r\n\r\n");
        env.sqli = true;
        env.run(PluginState.MODE_MEDIUM);

        String[][] pv = {{"id", "1"}, {"name", "x"}};
        for (String[] p : pv) {
            check("中度/URL: " + p[0] + " 的 ' 只发一次（实际 " + env.count(p[0], p[1] + "'") + "）",
                    env.count(p[0], p[1] + "'") == 1);
            check("中度/URL: " + p[0] + " 的 '' 只发一次（实际 " + env.count(p[0], p[1] + "''") + "）",
                    env.count(p[0], p[1] + "''") == 1);
        }
        check("中度/URL: 报错 PoC 集其余成员各发一次",
                env.count("name", "x\"") == 1 && env.count("name", "x\uFFFD'") == 1
                        && env.count("name", "x\uFFFD\"") == 1 && env.count("name", "x\\") == 1
                        && env.count("name", "x`") == 1);
        check("中度/URL: 字符链确认 payload '+' 发出一次并确认，确认后不再发备选的 '||'（name 实际发出 "
                        + env.values("name") + "）",
                env.count("name", "x'+'") == 1 && env.count("name", "x'||'") == 0);
        check("中度/URL: 最终状态确认出 stringsql（实际 " + env.finalState() + "）",
                env.finalState().contains("stringsql"));
        check("中度/URL: 每次发送只记一行，命中标记更新在原行（name 发送 " + env.values("name").size()
                        + " 次，表里 " + env.rows("name") + " 行）",
                env.rows("name") == env.values("name").size());
        check("中度/URL: 宽字节 %DF 在 payload 列显示 %DF 原样（不出现乱码）",
                rowOf(env, "name", "x%DF'") != null && rowOf(env, "name", "x%DF\"") != null);
        check("中度/URL: 变化列是短标记，命中类型记录在行内、汇总进左表状态",
                env.rules("stringsql") >= 1 && env.rules("MySQL server version for the right syntax to use") >= 1
                        && marksAreShort(env));
        check("中度/URL: 无扫描异常", env.noError());
    }

    /** 中度检测，单引号那次请求失败：不能借字符链把 ' 、'' 补发一遍 */
    private static void mediumQuoteFails() {
        Env env = new Env("GET /search?id=1&name=x HTTP/1.1\r\nHost: t\r\n\r\n");
        env.sqli = true;
        env.quoteFails = true;
        env.run(PluginState.MODE_MEDIUM);
        for (String p : new String[]{"id", "name"}) {
            String v = p.equals("id") ? "1" : "x";
            check("中度/单引号失败: " + p + " 的 ' 仍只发一次（实际 " + env.count(p, v + "'") + "）",
                    env.count(p, v + "'") == 1);
            check("中度/单引号失败: " + p + " 的 '' 不超过一次（实际 " + env.count(p, v + "''") + "）",
                    env.count(p, v + "''") <= 1);
        }
        check("中度/单引号失败: 无扫描异常", env.noError());
    }

    /** 中度检测，字符链的备选连接：'+' 不被当成连接符（仍是报错页），'||' 才让页面恢复正常 */
    private static void mediumConcatOnly() {
        Env env = new Env("GET /search?id=1&name=x HTTP/1.1\r\nHost: t\r\n\r\n");
        env.sqli = true;
        env.concatOnly = true;
        env.run(PluginState.MODE_MEDIUM);
        check("中度/回声备选: '+' 一次（没确认），'||' 一次（name 实际发出 " + env.values("name") + "）",
                env.count("name", "x'+'") == 1 && env.count("name", "x'||'") == 1);
        LogEntry plus = rowOf(env, "name", "x'+'");
        LogEntry bars = rowOf(env, "name", "x'||'");
        check("中度/回声备选: '||' 那行标 ✔ stringsql，'+' 那行不标（实际 " + plus.change + " / "
                        + bars.change + "）",
                plus != null && bars != null && plus.change.isEmpty()
                        && "✔ stringsql".equals(bars.change) && "stringsql".equals(bars.rule));
        check("中度/回声备选: 最终状态确认出 stringsql（实际 " + env.finalState() + "）",
                env.finalState().contains("stringsql"));
        check("中度/回声备选: 变化列是短标记", marksAreShort(env));
        check("中度/回声备选: 无扫描异常", env.noError());
    }

    /** 中度 order by 注入：,0 / ,XXXXXX 报错一致、,1 / ,2 恢复 → ✔ ordersql */
    private static void mediumOrderSql() {
        Env env = new Env("GET /list?sort=time HTTP/1.1\r\nHost: t\r\n\r\n");
        env.orderSql = true;
        env.run(PluginState.MODE_MEDIUM);
        check("中度/order: ,0 / ,XXXXXX / ,1 各发一次，,1 确认后短路不发 ,2（实际 " + env.values("sort") + "）",
                env.count("sort", "time,0") == 1 && env.count("sort", "time,XXXXXX") == 1
                        && env.count("sort", "time,1") == 1 && env.count("sort", "time,2") == 0);
        LogEntry order = rowOf(env, "sort", "time,1");
        check("中度/order: 恢复那行标 ✔ ordersql（实际 " + (order == null ? "无" : order.change) + "）",
                order != null && "✔ ordersql".equals(order.change) && "ordersql".equals(order.rule));
        check("中度/order: 状态确认 ordersql（实际 " + env.finalState() + "）", env.finalState().contains("ordersql"));
        check("中度/order: 变化列是短标记", marksAreShort(env));
        check("中度/order: 无扫描异常", env.noError());
    }

    /** 攻击表里某参数被改成某个值的那一行（第一行） */
    private static LogEntry rowOf(Env env, String name, String value) {
        for (LogEntry e : env.attackModel.rows()) {
            if (name.equals(e.parameter) && value.equals(e.value)) {
                return e;
            }
        }
        return null;
    }

    /** 表单提交：多个参数、原值带编码，Content-Length 随之同步 */
    private static void lightForm() {
        Env env = new Env("POST /login HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                + "Content-Length: 44\r\n\r\nuser=Tom+Hanks&q=a%20b&id=007&empty=&x=1&x=2");
        env.run(PluginState.MODE_LIGHT);
        check("表单: user、q、empty 各发 ' 与 ''（" + env.values("user").size() + "/" + env.values("q").size()
                + "/" + env.values("empty").size() + "）",
                env.values("user").size() == 2 && env.values("q").size() == 2 && env.values("empty").size() == 2);
        check("表单: 原值里的 + 和 %20 解码后作为原值", env.count("user", "Tom Hanks'") == 1 && env.count("q", "a b'") == 1);
        check("表单: 纯数字 id 追加 -1、-0（007 是纯数字）", env.count("id", "007-1") == 1 && env.count("id", "007-0") == 1
                && env.values("id").size() == 4);
        check("表单: 同名参数 x 两个各测各的", env.count("x", "1'") == 1 && env.count("x", "2'") == 1);
        check("表单: 无扫描异常", env.noError());
    }

    /** 轻度检测，JSON 多字段：每个字段都要测到 */
    private static void lightJson() {
        Env env = new Env("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n\r\n{\"a\":\"1\",\"b\":\"2\"}");
        env.run(PluginState.MODE_LIGHT);
        check("轻度/JSON: 第 1 个字段 a 的 ' 、'' 各一次",
                env.count("a", "1'") == 1 && env.count("a", "1''") == 1);
        check("轻度/JSON: 第 2 个字段 b 的 ' 、'' 各一次（实际 " + env.values("b").size() + " 条）",
                env.count("b", "2'") == 1 && env.count("b", "2''") == 1);
        check("轻度/JSON: 值是纯数字的字符串字段也追加 -1、-0（服务端常把 \"1\" 当数字用）",
                env.count("a", "1-1") == 1 && env.count("a", "1-0") == 1 && env.values("a").size() == 4);
        check("轻度/JSON: 无扫描异常", env.noError());
    }

    /** 中度检测，JSON 同名键：两个同名键各测各的，' 、'' 仍只发一次 */
    private static void mediumJsonDuplicateKeys() {
        Env env = new Env("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n\r\n"
                + "{\"id\":\"first\",\"inner\":{\"id\":\"second\"}}");
        env.run(PluginState.MODE_MEDIUM);
        check("中度/JSON 同名键: 第 1 个 id 的 ' 、'' 各一次",
                env.count("id", "first'") == 1 && env.count("id", "first''") == 1);
        check("中度/JSON 同名键: 第 2 个 id 的 ' 、'' 各一次（实际 " + env.values("inner.id") + "）",
                env.count("inner.id", "second'") == 1 && env.count("inner.id", "second''") == 1);
        check("中度/JSON 同名键: 无扫描异常", env.noError());
    }

    /** JSON 大杂烩：嵌套、数组、数组里的对象、同名键、转义、中文、布尔/null、美化排版 */
    private static void jsonKitchenSink() {
        String body = "{\n"
                + "  \"user\": { \"name\": \"tom\", \"age\": 20, \"ok\": true, \"none\": null, \"inner\": { \"deep\": \"d\" } },\n"
                + "  \"tags\": [\"a\", \"b\"],\n"
                + "  \"list\": [ { \"id\": 1, \"note\": \"n1\" }, { \"id\": 2, \"note\": \"n2\" } ],\n"
                + "  \"matrix\": [ [1, 2], [3, 4] ],\n"
                + "  \"id\": \"top\",\n"
                + "  \"q\": \"say \\\"hi\\\"\",\n"
                + "  \"cn\": \"中文值\",\n"
                + "  \"esc\": \"tab\\there\",\n"
                + "  \"uni\": \"\\u4e2d\\u6587\",\n"
                + "  \"n\": -1.5e3,\n"
                + "  \"id\": \"dup\",\n"
                + "  \"emptyObj\": {}, \"emptyArr\": [],\n"
                + "  \"id2\": \"last\"\n"
                + "}\n";
        Env env = new Env("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json; charset=utf-8\r\n\r\n" + body);
        env.run(PluginState.MODE_LIGHT);

        String[][] expect = {
                {"user.name", "tom'"}, {"user.age", "20'"}, {"user.inner.deep", "d'"},
                {"tags[0]", "a'"}, {"tags[1]", "b'"},
                {"list[0].id", "1'"}, {"list[0].note", "n1'"}, {"list[1].id", "2'"}, {"list[1].note", "n2'"},
                {"matrix[0][0]", "1'"}, {"matrix[0][1]", "2'"}, {"matrix[1][0]", "3'"}, {"matrix[1][1]", "4'"},
                {"id", "top'"}, {"id#1", "dup'"}, {"id2", "last'"},
                {"q", "say \"hi\"'"}, {"cn", "中文值'"}, {"esc", "tab\there'"}, {"uni", "中文'"}, {"n", "-1.5e3'"},
        };
        StringBuilder missing = new StringBuilder();
        for (String[] e : expect) {
            if (env.count(e[0], e[1]) != 1 || env.count(e[0], e[1] + "'") != 1) {
                missing.append(" ").append(e[0]).append("=").append(env.values(e[0]));
            }
        }
        check("JSON 大杂烩: 21 个字符串/数字叶子（嵌套、数组、二维数组、同名键、转义、中文）每个都测了 ' 与 ''"
                + (missing.length() == 0 ? "" : "；没测到：" + missing), missing.length() == 0);
        int total = 0;
        for (String[] e : expect) {
            total += env.values(e[0]).size();
        }
        check("JSON 大杂烩: 共 " + total + " 个请求（21 个叶子 × 2 + 7 个纯数字叶子 × 2）",
                total == 21 * 2 + 7 * 2);
        check("JSON 大杂烩: 布尔、null、空对象、空数组不测", env.values("user.ok").isEmpty()
                && env.values("user.none").isEmpty() && env.values("emptyObj").isEmpty() && env.values("emptyArr").isEmpty());
        check("JSON 大杂烩: 每个请求都是合法 JSON、只动了目标值、Content-Length 正确", env.noError());
    }

    /** 没声明 JSON（text/plain）但请求体就是 JSON */
    private static void jsonNotDeclared() {
        Env env = new Env("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: text/plain\r\n\r\n{\"a\":\"1\",\"b\":2}");
        env.run(PluginState.MODE_LIGHT);
        check("JSON/text/plain: 两个叶子都测了", env.count("a", "1'") == 1 && env.count("b", "2'") == 1
                && env.count("b", "2-1") == 1);
        check("JSON/text/plain: 无扫描异常", env.noError());
    }

    /** 服务端宽松写法：单引号字符串、尾逗号、BOM */
    private static void jsonLenientBodies() {
        Env single = new Env("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n\r\n{'a':'1','b':'x y',}");
        single.run(PluginState.MODE_LIGHT);
        check("JSON/单引号: 叶子都能定位，追加的 ' 被转义成 \\'，值不被截断（实际发出 " + single.values("a") + "）",
                single.count("a", "1\\'") == 1 && single.count("b", "x y\\'") == 1
                        && single.count("a", "1'") == 0 && single.count("a", "1''") == 0 && single.noError());

        Env trailing = new Env("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n\r\n{\"a\":\"1\",\"b\":\"2\",}");
        trailing.run(PluginState.MODE_LIGHT);
        check("JSON/尾逗号: 两个叶子都测了，请求体保持原样只动目标值",
                trailing.count("a", "1'") == 1 && trailing.count("b", "2'") == 1 && trailing.noError());
    }

    /** 自扫描认不出的 JSON（键没加引号）：退回用 Burp 报出的 JSON 参数 */
    private static void jsonFallbackToBurpParams() {
        FakeMontoya.FakeRequest.burpReportsJsonParams = true;
        try {
            Env env = new Env("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n\r\n{a:1,b:\"2\"}");
            env.run(PluginState.MODE_LIGHT);
            check("JSON/兜底: Burp 报出的数字参数与字符串参数都测了（a " + env.values("a").size() + " 个请求，b "
                            + env.values("b").size() + " 个）",
                    env.count("a", "1'") == 1 && env.count("b", "2'") == 1
                            && env.count("a", "1-1") == 1 && env.count("b", "2-1") == 1);
            check("JSON/兜底: Output 里说明了请求体不是严格 JSON",
                    env.api.out.toString().contains("JSON 请求体不是合法 JSON"));
            check("JSON/兜底: 无扫描异常", env.noError());
        } finally {
            FakeMontoya.FakeRequest.burpReportsJsonParams = false;
        }
    }

    /** 深度检测打在 JSON 上：字符串叶子与数字叶子，48 个请求全部是合法 JSON */
    private static void jsonDeep() {
        Env env = new Env("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: 19\r\n\r\n"
                + "{\"id\":1,\"name\":\"x\"}");
        env.db = "mysql";
        env.run(PluginState.MODE_DEEP);
        check("深度/JSON: 数字叶子和字符串叶子各发 48+2 个请求（" + env.values("id").size() + " / "
                + env.values("name").size() + "）",
                env.values("id").size() == DEEP_REQUESTS + 2 && env.values("name").size() == DEEP_REQUESTS + 2);
        check("深度/JSON: 数字叶子命中 bool_num / err_mysql / time_mysql（实际 " + env.finalState() + "）",
                env.finalState().contains("bool_num") && env.finalState().contains("err_mysql")
                        && env.finalState().contains("time_mysql"));
        check("深度/JSON: 两个叶子各有一次随机串整体替换（" + env.countMatching("[a-z]{20}") + " 次）",
                env.countMatching("[a-z]{20}") == 2);
        check("深度/JSON: 每个请求都是合法 JSON、只动了目标值、Content-Length 正确", env.noError());
        check("深度/JSON: 没有夹带轻度的 payload", env.count("id", "1'") == 0 && env.count("name", "x'") == 0);
        checkAllTemplatesSent(env, "id", "深度/JSON id", true);
    }

    // ---------------- 深度检测 ----------------

    /** 断言某个参数上模板全集每一条都发了，且没有夹带轻度/中度的 payload */
    private static void checkAllTemplatesSent(Env env, String param, String tag, boolean timeHit) {
        int pairs = env.countContaining(param, "/**/and ") + env.countContaining(param, "'and'")
                + env.countContaining(param, "\"and\"");
        int singles = env.countMatching(param, "^1/\\*\\*/and\\(select 1\\)>0$")
                + env.countContaining(param, "and/**/cast(md5('")
                + env.countContaining(param, "from/**/cast(md5(")
                + env.countContaining(param, "/**/or/**/");
        int errors = env.countContaining(param, "extractvalue") + env.countContaining(param, "sys.fn_sqlvarbasetostr")
                + env.countContaining(param, "floor(rand(0)");
        int times = env.countContaining(param, "select sleep(") + env.countContaining(param, "pg_sleep(")
                + env.countContaining(param, "waitfor") + env.countContaining(param, "DBMS_PIPE")
                + env.countContaining(param, "recursive");
        int wide = env.countContaining(param, "'\"\\(");
        int probe = env.countMatching(param, "[a-z]{20}");
        int extra = timeHit ? 2 : 0;
        int total = env.values(param).size();
        check(tag + ": 全部模板都发了——真假对 " + pairs + "/6，单发 " + singles + "/4，报错 " + errors
                        + "/5，时间 " + times + "/" + (timeHit ? 34 : 32) + "，宽字节 " + wide + "/2，基准探针 " + probe + "/1",
                pairs == 6 && singles == 4 && errors == 5 && times == (timeHit ? 34 : 32)
                        && wide == 2 && probe == 1);
        check(tag + ": 没有夹带轻度/中度的 payload（共 " + total + " 个请求，应为 " + (DEEP_REQUESTS + extra) + "）",
                total == DEEP_REQUESTS + extra
                        && env.count(param, "1'") == 0 && env.count(param, "1''") == 0
                        && env.count(param, "1-1") == 0 && env.count(param, "1-0") == 0
                        && env.count(param, "1\"") == 0 && env.count(param, "1`") == 0
                        && env.count(param, "1,0") == 0 && env.count(param, "1,XXXXXX") == 0
                        && env.count(param, "1,1") == 0 && env.count(param, "1,2") == 0
                        && env.countContaining(param, "-0-0-0") == 0 && env.countContaining(param, "EXP(") == 0
                        && env.countContaining(param, "\uFFFD") == 0);
        check(tag + ": 变化列只用短标记（✔ / ✔ ==> ? / ?）", marksAreShort(env));
        check(tag + ": 每次发送只记一行", env.rows(param) == total);
    }

    /** 数值型可注入（MySQL）：布尔、报错回显、时间盲注都命中，命中后其余模板照常发完 */
    private static void deepVulnerableMysql() {
        Env env = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        env.db = "mysql";
        env.run(PluginState.MODE_DEEP);
        check("深度/可注入: 布尔、报错回显、时间盲注都命中，报错规则命中也提示（实际 " + env.finalState() + "）",
                env.finalState().contains("bool_num") && env.finalState().contains("err_mysql")
                        && env.finalState().contains("time_mysql") && env.finalState().contains("error"));
        check("深度/可注入: 报错规则命中的行标 ✔ error", env.marks("✔ error") >= 1);
        checkAllTemplatesSent(env, "id", "深度/可注入", true);
        check("深度/可注入: 真包假包都标 ✔，命中类型记录在行内（" + env.rules("bool_num") + "/"
                        + env.rules("err_mysql") + "/" + env.rules("time_mysql") + "）",
                env.rules("bool_num") == 2 && env.rules("err_mysql") >= 1 && env.rules("time_mysql") == 2);
        check("深度/可注入: 单发探针不再标 ?（对照式：只有真假差分出问题才在变化列提示）",
                env.marksExact("?") == 0);
        check("深度/可注入: 布尔真假对差分标 ✔ ==> ? + 类型，单发探针用基准探针做对照也标 ✔ ==> ?（"
                        + env.marks("✔ ==> ?") + " 处）",
                env.marks("✔ ==> ?") == 3 && env.rules("对照基准差分") == 1 && env.rules("md5回显") == 1);
        boolean deepAllSim = !env.attackModel.rows().isEmpty();
        for (LogEntry e : env.attackModel.rows()) {
            deepAllSim &= e.similarity != null && !e.similarity.isEmpty();
        }
        check("深度/可注入: 相似度列每行都有值", deepAllSim);
        check("深度/可注入: 无扫描异常", env.noError());
    }

    /** 布尔真假包页面没有差异：布尔不命中，靠报错回显与时间盲注发现 */
    private static void deepNoBoolDiff(String db, String errType, String timeType) {
        Env env = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        env.db = db;
        env.noBoolDiff = true;
        env.run(PluginState.MODE_DEEP);
        check("深度/无布尔差异 " + db + ": 命中 " + errType + " 与 " + timeType + "，没有布尔误报（实际 "
                        + env.finalState() + "）",
                env.finalState().contains(errType) && env.finalState().contains(timeType)
                        && !env.finalState().contains("bool_"));
        checkAllTemplatesSent(env, "id", "深度/无布尔差异 " + db, true);
        check("深度/无布尔差异 " + db + ": 无扫描异常", env.noError());
    }

    /** 报错回显被关掉：只能靠时间盲注发现 */
    private static void deepTimeOnly(String db, String expectType) {
        Env env = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        env.db = db;
        env.noBoolDiff = true;
        env.errEcho = false;
        env.run(PluginState.MODE_DEEP);
        check("深度/仅时间盲注 " + db + ": 命中 " + expectType + "（实际 " + env.finalState() + "）",
                env.finalState().contains(expectType) && !env.finalState().contains("err_")
                        && !env.finalState().contains("bool_"));
        checkAllTemplatesSent(env, "id", "深度/仅时间盲注 " + db, true);
        check("深度/仅时间盲注 " + db + ": 无扫描异常", env.noError());
    }

    /** 干净接口，页面会把输入原样回显：布尔家族照样发，且不能误报 */
    private static void deepCleanReflect() {
        Env env = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        env.reflect = true;
        env.run(PluginState.MODE_DEEP);
        check("深度/干净回显接口: 没有任何类型命中（实际 " + env.finalState() + "）",
                env.finalState().equals("深度 end!"));
        check("深度/干净回显接口: 没有任何 ✔ 标记，布尔家族没有被跳过",
                env.marks("✔") == 0 && env.countContaining("/**/and ") == 2);
        checkAllTemplatesSent(env, "id", "深度/干净回显接口", false);
        check("深度/干净回显接口: 无扫描异常", env.noError());
    }

    /** 干净接口，页面把输入当内容显示、任何值都会让页面变：不能误报 */
    private static void deepCleanEcho() {
        Env env = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        env.run(PluginState.MODE_DEEP);
        check("深度/内容随输入变化的干净接口: 没有任何类型命中（实际 " + env.finalState() + "）",
                env.finalState().equals("深度 end!"));
        checkAllTemplatesSent(env, "id", "深度/内容随输入变化的干净接口", false);
        // 01-sqli.md 第一节的实测渲染，逐条在发送记录里找（随机数字/字母用通配）
        List<String> v = env.values("id");
        boolean[] got = {
                hasMatch(v, "^1/\\*\\*/and (\\d)=\\1$"),
                hasMatch(v, "^1'and'([a-z])'='\\1$"),
                hasMatch(v, "^1\"and\"([a-z])\"=\"\\1$"),
                hasMatch(v, "^1/\\*\\*/and/\\*\\*/cast\\(md5\\('(\\d+)'\\)as/\\*\\*/int\\)>0$"),
                hasMatch(v, "^1'and\\(select'1'from/\\*\\*/cast\\(md5\\((\\d+)\\)as/\\*\\*/int\\)\\)>'0$"),
        };
        check("深度: md 第一节的 5 条布尔 payload 都发了（" + got[0] + " " + got[1] + " " + got[2] + " " + got[3]
                + " " + got[4] + "）", got[0] && got[1] && got[2] && got[3] && got[4]);
        check("深度/内容随输入变化的干净接口: 无扫描异常", env.noError());
    }

    /** 一次纯网络抖动（假环境里没有真实睡眠在背后）：第一轮过了、复测没有复现 → 不算命中，标 ? 给人工看 */
    private static void deepJitter() {
        Env env = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        env.jitterOnce = true;
        env.run(PluginState.MODE_DEEP);
        check("深度/网络抖动: 不可复现的延迟不算命中（实际 " + env.finalState() + "）", env.finalState().equals("深度 end!"));
        check("深度/网络抖动: 通过但复测未复现的那一行标 ?（" + env.marksExact("?") + " 行）",
                env.marksExact("?") == 1 && env.rules("复测未复现") == 1);
        checkAllTemplatesSent(env, "id", "深度/网络抖动", true);
        check("深度/网络抖动: 无扫描异常", env.noError());
    }

    /** 宽字节：多一个 GBK 字节的那包把引号"放"了出来，响应不同 */
    private static void deepWidebyte() {
        Env env = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        env.widebyte = true;
        env.run(PluginState.MODE_DEEP);
        check("深度/宽字节: 命中 widebyte（实际 " + env.finalState() + "）", env.finalState().contains("widebyte"));
        check("深度/宽字节: 两包标 ✔ ==> ?（待人工确认），类型记录在行内",
                env.marks("✔ ==> ?") == 2 && env.rules("widebyte") == 2);
        checkAllTemplatesSent(env, "id", "深度/宽字节", false);
        check("深度/宽字节: 无扫描异常", env.noError());
    }

    // ---------------- 过滤 ----------------

    /** Cookie 参数不测 */
    private static void cookiesNotTested() {
        Env env = new Env("GET /s?id=1 HTTP/1.1\r\nHost: t\r\nCookie: sid=abc; theme=dark\r\n\r\n");
        env.run(PluginState.MODE_LIGHT);
        List<ParamSlot> slots = env.slots();
        boolean cookie = false;
        for (ParamSlot s : slots) {
            cookie |= s.kind == ParamSlot.BODY && s.name.equals("sid");
        }
        check("Cookie: 假 Burp 报出了 sid、theme 两个 Cookie 参数，插件不把它们当参数位", !cookie && slots.size() == 1
                && slots.get(0).name.equals("id"));
        check("Cookie: 只测了 id，Cookie 一个请求都不发", env.values("id").size() == 4 && env.values("sid").isEmpty()
                && env.values("theme").isEmpty());
    }

    /** 参数黑名单：列在里面的不测试（JSON 写完整路径或末段名都算）；右键手动勾选不受限制 */
    private static void paramBlacklist() {
        Env env = new Env("GET /s?id=1&token=abc&csrftoken=xyz&q=hi HTTP/1.1\r\nHost: t\r\n\r\n");
        env.configure = st -> st.blackParams = "token, csrftoken";
        env.run(PluginState.MODE_LIGHT);
        check("参数黑名单: token、csrftoken 不发请求，id、q 照常测（"
                        + env.values("token").size() + "/" + env.values("csrftoken").size() + "/"
                        + env.values("id").size() + "/" + env.values("q").size() + "）",
                env.values("token").isEmpty() && env.values("csrftoken").isEmpty()
                        && env.values("id").size() == 4 && env.values("q").size() == 2);
        check("参数黑名单: 无扫描异常", env.noError());

        Env json = new Env("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n\r\n"
                + "{\"user\":{\"name\":\"a\",\"token\":\"t\"},\"id\":1}");
        json.configure = st -> st.blackParams = "token";
        json.run(PluginState.MODE_LIGHT);
        check("参数黑名单/JSON: 末段名是 token 的不发请求，user.name、id 照常测",
                json.values("user.token").isEmpty() && json.values("user.name").size() == 2
                        && json.values("id").size() == 4);

        Env manual = new Env("GET /s?id=1&token=abc HTTP/1.1\r\nHost: t\r\n\r\n");
        manual.configure = st -> st.blackParams = "token";
        manual.run(PluginState.MODE_LIGHT, PluginState.MODE_DEEP, manual.keys("token", 0));
        check("参数黑名单: 右键手动勾选的参数不受黑名单限制", manual.values("token").size() == DEEP_REQUESTS
                && manual.values("id").isEmpty());
    }

    /** 全局「立刻停止」：停止中不发包、不留记录（也不登记去重，恢复后可直接重扫） */
    private static void stopAllTest() {
        Env env = new Env("GET /s?id=1&q=hi HTTP/1.1\r\nHost: t\r\n\r\n");
        env.configure = st -> st.stopAll = true;
        env.run(PluginState.MODE_LIGHT);
        check("立刻停止: 停止状态下不发包、不留记录", env.sentRaw.isEmpty() && env.sourceModel.get(0) == null);
    }

    /**
     * 清空列表后同一请求必须能重新进来（回归：清空列表要把去重集合清掉）；
     * 「立刻停止」卡住时清空列表，停止开关一并复位，新流量恢复进入（回归：停止状态下清空后包进不来）。
     */
    private static void clearListRescan() throws Exception {
        FakeMontoya.FakeApi api = new FakeMontoya.FakeApi();
        Env env = new Env(api, "GET /clearme?id=9 HTTP/1.1\r\nHost: t\r\n\r\n");
        BurpExtender ext = new BurpExtender();
        ext.initialize(api.montoya);
        Component tab = api.tab.component;
        final HttpHandler handler = api.handlers.get(0);
        final SourceTableModel source = sourceModel(tab);

        clickOnEdt(button(tab, "监控Proxy"));
        handler.handleHttpResponseReceived(FakeMontoya.responseReceived(
                env.origRequest, env.origResp, env.service, ToolType.PROXY));
        boolean done = waitFor(() -> source.get(0) != null && !source.get(0).state.endsWith("run……"), 8000);
        check("清空列表/重扫: 清空前扫描完成（" + (source.get(0) == null ? "无记录" : source.get(0).state) + "）",
                done && env.values("id").size() == 4);

        clickOnEdt(button(tab, "清空列表"));
        check("清空列表/重扫: 清空后左表为空", source.getRowCount() == 0);
        int sentBefore = env.sentRaw.size();

        // 同一条请求再来一遍：去重集合已随清空列表清掉，必须重新扫描
        handler.handleHttpResponseReceived(FakeMontoya.responseReceived(
                env.origRequest, env.origResp, env.service, ToolType.PROXY));
        boolean done2 = waitFor(() -> source.get(0) != null && !source.get(0).state.endsWith("run……"), 8000);
        check("清空列表/重扫: 清空后同一请求重新扫描（" + (source.get(0) == null ? "无记录" : source.get(0).state) + "）",
                done2 && env.values("id").size() == 8 && env.sentRaw.size() == sentBefore + 4);

        // 「立刻停止」状态下清空列表：停止开关复位，新流量恢复进入
        Env env2 = new Env(api, "GET /clearme2?id=10 HTTP/1.1\r\nHost: t\r\n\r\n");
        clickOnEdt(button(tab, "立刻停止"));
        handler.handleHttpResponseReceived(FakeMontoya.responseReceived(
                env2.origRequest, env2.origResp, env2.service, ToolType.PROXY));
        Thread.sleep(400);
        check("清空列表/重扫: 停止状态下新流量被跳过（左表仍是 " + source.getRowCount() + " 行）",
                source.getRowCount() == 1 && env2.sentRaw.isEmpty());
        clickOnEdt(button(tab, "清空列表"));
        check("清空列表/重扫: 清空时停止开关复位（按钮文字恢复，实际「" + button(tab, "立刻停止").getText() + "」）",
                "立刻停止".equals(button(tab, "立刻停止").getText()) && source.getRowCount() == 0);
        handler.handleHttpResponseReceived(FakeMontoya.responseReceived(
                env2.origRequest, env2.origResp, env2.service, ToolType.PROXY));
        boolean done3 = waitFor(() -> source.get(0) != null && !source.get(0).state.endsWith("run……"), 8000);
        check("清空列表/重扫: 停止状态下清空列表后流量恢复进入（"
                        + (source.get(0) == null ? "无记录" : source.get(0).source + " " + source.get(0).state) + "）",
                done3 && env2.values("id").size() == 4);
        check("清空列表/重扫: 无扫描异常", env.noError() && env2.noError());
        api.unloadHandlers.get(0).extensionUnloaded();
    }

    /** 插件左表右键：转发深度检测 / 选择参数深度检测 / 发送到 sqlmap（回归：插件表格里没有转发入口） */
    private static void inTableForwardDeep() throws Exception {
        FakeMontoya.FakeApi api = new FakeMontoya.FakeApi();
        Env env = new Env(api, "GET /rowmenu?id=5 HTTP/1.1\r\nHost: t\r\n\r\n");
        BurpExtender ext = new BurpExtender();
        ext.initialize(api.montoya);
        Component tab = api.tab.component;
        clickOnEdt(button(tab, "监控Proxy"));
        api.handlers.get(0).handleHttpResponseReceived(FakeMontoya.responseReceived(
                env.origRequest, env.origResp, env.service, ToolType.PROXY));
        final SourceTableModel source = sourceModel(tab);
        boolean done = waitFor(() -> source.get(0) != null && !source.get(0).state.endsWith("run……"), 8000);
        check("表内右键: 左表已有轻度记录（" + (source.get(0) == null ? "无记录" : source.get(0).state) + "）",
                done && env.values("id").size() == 4);

        javax.swing.JPopupMenu popup = ext.sourceRowPopup(source.get(0));
        int count = popup.getComponentCount();
        String[] texts = new String[count];
        for (int i = 0; i < count; i++) {
            java.awt.Component c = popup.getComponent(i);
            texts[i] = c instanceof JMenuItem ? ((JMenuItem) c).getText() : "-";
        }
        boolean menuOk = count == 7 && "发送到深度检测".equals(texts[0])
                && "发送到深度检测(完整流程)".equals(texts[1])
                && "选择参数发送到深度检测...".equals(texts[2]) && "发送到 sqlmap".equals(texts[3])
                && "-".equals(texts[4]) && "end this data(停止该请求)".equals(texts[5])
                && "删除该记录".equals(texts[6]);
        check("表内右键: 菜单是 深度检测 / 完整流程 / 选择参数深度检测 / 发送到 sqlmap / 分隔线 / 停止该请求 / 删除该记录（实际 "
                + String.join(" | ", texts) + "）", menuOk);

        // 点「发送到深度检测」：右键来源强制重扫，深度模板发出（不受去重限制）
        int extractBefore = env.countContaining("extractvalue");
        if (menuOk) {
            ((JMenuItem) popup.getComponent(0)).doClick();
            boolean deepDone = waitFor(() -> source.get(1) != null && !source.get(1).state.endsWith("run……"), 20000);
            check("表内右键: 点「发送到深度检测」后按深度重扫（"
                            + (source.get(1) == null ? "无记录" : source.get(1).source + " " + source.get(1).state) + "）",
                    deepDone && "右键".equals(source.get(1).source)
                            && source.get(1).state.startsWith("深度 end!")
                            && env.countContaining("extractvalue") == extractBefore + 2
                            && env.noError());
        } else {
            check("表内右键: （菜单结构不对，跳过点击测试）", false);
        }
        api.unloadHandlers.get(0).extensionUnloaded();
    }

    /** 深度扫到即停：命中布尔差分后停止（不再发剩余模板）；用户选"继续"则发完整模板；开关关闭不受影响 */
    private static void deepStopOnHit() {
        // 即停：基准探针 + 真假对 3 个请求后停下（第一个布尔差分命中）
        Env env = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        env.db = "mysql";
        env.configure = st -> st.stopOnHit = true; // 没有交互实现：直接停
        env.run(PluginState.MODE_DEEP);
        check("深度/扫到即停: 命中即停不再发剩余模板（发 " + env.sentRaw.size() + " 个请求，状态 "
                        + env.finalState() + "）",
                env.finalState().contains("即停!") && env.finalState().contains("bool_num")
                        && env.sentRaw.size() == 3 && env.marks("✔ ==> ?") == 2);

        // 用户在询问里选"继续完整流程"：把剩余模板全部发完
        Env env2 = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        env2.db = "mysql";
        env2.configure = st -> {
            st.stopOnHit = true;
            st.hitStopHandler = (hitType, source) -> true; // 模拟用户选"继续"
        };
        env2.run(PluginState.MODE_DEEP);
        check("深度/扫到即停: 用户选继续则发完完整模板（发 " + env2.sentRaw.size() + " 个请求，状态 "
                        + env2.finalState() + "）",
                env2.finalState().startsWith("深度 end!") && env2.sentRaw.size() == 52 && env2.noError());

        // 同一请求只问一次：决定记住后，后续命中不再触发
        Env env3 = new Env("GET /item?id=1&name=x HTTP/1.1\r\nHost: t\r\n\r\n");
        env3.db = "mysql";
        final AtomicInteger asks = new AtomicInteger(0);
        env3.configure = st -> {
            st.stopOnHit = true;
            st.hitStopHandler = (hitType, source) -> {
                asks.incrementAndGet();
                return false; // 第一次就选停
            };
        };
        env3.run(PluginState.MODE_DEEP);
        check("深度/扫到即停: 同一请求只问一次（问了 " + asks.get() + " 次，" + env3.values("id").size()
                        + "+" + env3.values("name").size() + " 个请求）",
                asks.get() == 1 && env3.values("id").size() < 52 && env3.values("name").size() == 0);

        // 开关关闭：完整跑完不受影响
        Env env4 = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        env4.db = "mysql";
        env4.run(PluginState.MODE_DEEP);
        check("深度/扫到即停: 开关关闭时完整跑完（52 个请求）",
                env4.sentRaw.size() == 52 && env4.finalState().startsWith("深度 end!") && env4.noError());
    }

    /** 扫到即停的界面链路：复选框持久化；普通深度入口即停；「完整流程」入口忽略即停发完 */
    private static void deepStopOnHitUi() throws Exception {
        FakeMontoya.FakeApi api = new FakeMontoya.FakeApi();
        Env env = new Env(api, "GET /stopui?id=8 HTTP/1.1\r\nHost: t\r\n\r\n");
        env.db = "mysql";
        BurpExtender ext = new BurpExtender();
        ext.initialize(api.montoya);
        Component tab = api.tab.component;
        clickOnEdt(button(tab, "监控Proxy"));
        javax.swing.JCheckBox stopChk = null;
        for (javax.swing.JCheckBox c : components(tab, javax.swing.JCheckBox.class)) {
            if ("深度扫到即停".equals(c.getText())) {
                stopChk = c;
            }
        }
        check("扫到即停/界面: 侧栏有「深度扫到即停」复选框", stopChk != null);
        if (stopChk == null) {
            api.unloadHandlers.get(0).extensionUnloaded();
            return;
        }
        clickOnEdt(stopChk);
        check("扫到即停/界面: 开关状态写入偏好存储",
                "true".equals(api.prefs.get("Boolean:xzhSql.stopOnHit")));

        api.handlers.get(0).handleHttpResponseReceived(FakeMontoya.responseReceived(
                env.origRequest, env.origResp, env.service, ToolType.PROXY));
        final SourceTableModel source = sourceModel(tab);
        boolean lightDone = waitFor(() -> source.get(0) != null && !source.get(0).state.endsWith("run……"), 8000);
        check("扫到即停/界面: 左表已有轻度记录（" + (source.get(0) == null ? "无记录" : source.get(0).state) + "）",
                lightDone && env.values("id").size() == 4);

        // 右键 → 普通「发送到深度检测」：err_mysql md5 回显确证后即停（无头环境按"停下"处理，不弹窗）
        javax.swing.JPopupMenu popup = ext.sourceRowPopup(source.get(0));
        int before = env.sentRaw.size();
        ((JMenuItem) popup.getComponent(0)).doClick();
        boolean stopDone = waitFor(() -> source.get(1) != null && !source.get(1).state.endsWith("run……"), 20000);
        check("扫到即停/界面: 普通深度入口命中即停（" + (source.get(1) == null ? "无记录" : source.get(1).state)
                        + "，深度发 " + (env.sentRaw.size() - before) + " 个请求）",
                stopDone && source.get(1).state.contains("即停!") && source.get(1).state.contains("err_mysql")
                        && env.sentRaw.size() - before == 12 && api.out.toString().contains("扫到即停"));

        // 右键 → 「发送到深度检测(完整流程)」：忽略即停，发完 52 个
        int before2 = env.sentRaw.size();
        javax.swing.JPopupMenu popup2 = ext.sourceRowPopup(source.get(1));
        ((JMenuItem) popup2.getComponent(1)).doClick();
        boolean fullDone = waitFor(() -> source.get(2) != null && !source.get(2).state.endsWith("run……"), 30000);
        check("扫到即停/界面: 完整流程入口忽略即停发完（" + (source.get(2) == null ? "无记录" : source.get(2).state)
                        + "，发 " + (env.sentRaw.size() - before2) + " 个请求）",
                fullDone && source.get(2).state.startsWith("深度 end!")
                        && env.sentRaw.size() - before2 == 52);
        api.unloadHandlers.get(0).extensionUnloaded();
    }

    /**
     * 在插件下方 Request/Response 编辑器里右键转发（回归：编辑器消息只带请求一半，响应校验静默跳过，
     * 表象是"查看数据包右键发送到深度检测发不出去"）。按请求字节配对表里的响应包后必须能正常发深度。
     */
    private static void editorRightClickPair() throws Exception {
        FakeMontoya.FakeApi api = new FakeMontoya.FakeApi();
        Env env = new Env(api, "GET /edmenu?id=6 HTTP/1.1\r\nHost: t\r\n\r\n");
        BurpExtender ext = new BurpExtender();
        ext.initialize(api.montoya);
        Component tab = api.tab.component;
        clickOnEdt(button(tab, "监控Proxy"));
        api.handlers.get(0).handleHttpResponseReceived(FakeMontoya.responseReceived(
                env.origRequest, env.origResp, env.service, ToolType.PROXY));
        final SourceTableModel source = sourceModel(tab);
        boolean done = waitFor(() -> source.get(0) != null && !source.get(0).state.endsWith("run……"), 8000);
        check("编辑器右键/配对: 左表已有轻度记录（" + (source.get(0) == null ? "无记录" : source.get(0).state) + "）",
                done && env.values("id").size() == 4);

        // 模拟在插件自己的编辑器里查看这条记录（changeSelection 会触发显示并记住当前条目）
        javax.swing.JTable leftTable = null;
        for (javax.swing.JTable t : components(tab, javax.swing.JTable.class)) {
            if (t.getModel() instanceof SourceTableModel) {
                leftTable = t;
            }
        }
        final javax.swing.JTable tableRef = leftTable;
        check("编辑器右键/配对: 左表表格已找到", tableRef != null);
        onEdt(() -> tableRef.changeSelection(0, 0, false, false));

        // 编辑器消息只带请求一半（hasResponse=false），与表里记录同一请求
        burp.api.montoya.http.message.requests.HttpRequest reqOnly =
                FakeMontoya.responseReceived(env.origRequest, env.origResp, env.service, ToolType.PROXY).initiatingRequest();
        HttpRequestResponse halfMessage = FakeMontoya.reqResp(reqOnly, null);
        ContextMenuItemsProvider provider = api.menuProviders.get(0);
        int extractBefore = env.countContaining("extractvalue");

        List<Component> items = provider.provideMenuItems(FakeMontoya.contextMenu(
                new ToolType[]{ToolType.REPEATER}, Collections.<HttpRequestResponse>emptyList(), halfMessage));
        check("编辑器右键/配对: 编辑器里右键能出菜单（" + (items == null ? "无" : items.size() + " 项）"),
                items != null && items.size() == 2 && items.get(0) instanceof JMenu);
        if (items != null && items.get(0) instanceof JMenu) {
            JMenu sub = (JMenu) items.get(0);
            // 点「深度检测(请求量大)」：配对补齐后按深度重扫，不受去重限制
            clickOnEdt((JMenuItem) sub.getMenuComponent(2));
            boolean deepDone = waitFor(() -> source.get(1) != null && !source.get(1).state.endsWith("run……"), 20000);
            check("编辑器右键/配对: 只有请求一半也能转发深度（"
                            + (source.get(1) == null ? "无记录" : source.get(1).source + " " + source.get(1).state) + "）",
                    deepDone && "右键".equals(source.get(1).source)
                            && source.get(1).state.startsWith("深度 end!")
                            && env.countContaining("extractvalue") == extractBefore + 2);

            // 请求字节对不上的（别的请求）：如实跳过，不发包、不进表
            int rowsBefore = source.getRowCount();
            byte[] other = "GET /edmenu?id=77 HTTP/1.1\r\nHost: t\r\n\r\n".getBytes(StandardCharsets.UTF_8);
            burp.api.montoya.http.message.requests.HttpRequest otherReq =
                    FakeMontoya.responseReceived(other, env.origResp, env.service, ToolType.PROXY).initiatingRequest();
            List<Component> items2 = provider.provideMenuItems(FakeMontoya.contextMenu(
                    new ToolType[]{ToolType.REPEATER}, Collections.<HttpRequestResponse>emptyList(),
                    FakeMontoya.reqResp(otherReq, null)));
            if (items2 != null && items2.get(0) instanceof JMenu) {
                clickOnEdt((JMenuItem) ((JMenu) items2.get(0)).getMenuComponent(2));
                Thread.sleep(500);
                check("编辑器右键/配对: 配对不上的请求如实跳过（行数 " + source.getRowCount() + "，有提示 "
                                + api.out.toString().contains("没有响应包") + "）",
                        source.getRowCount() == rowsBefore && api.out.toString().contains("没有响应包"));
            } else {
                check("编辑器右键/配对: （第二次菜单结构不对）", items2 != null && items2.size() == 2);
            }
        }
        api.unloadHandlers.get(0).extensionUnloaded();
    }

    // ---------------- 发包限速 ----------------

    /** 发包限速：开启后全局每隔设定的间隔才发下一条 payload */
    private static void rateLimit() {
        Env env = new Env("GET /s?id=1&q=hi HTTP/1.1\r\nHost: t\r\n\r\n");
        env.configure = st -> {
            st.rateLimitOn = true;
            st.rateDelayMs = 300;
        };
        env.run(PluginState.MODE_LIGHT);
        List<Long> times = env.sendTimes();
        boolean spaced = true;
        for (int i = 1; i < times.size(); i++) {
            spaced &= times.get(i) - times.get(i - 1) >= 250; // 留一点计时误差
        }
        check("发包限速: " + times.size() + " 条请求相邻间隔都不小于 ~0.3 秒", times.size() == 6 && spaced);
        check("发包限速: payload 照常全部发出（id " + env.values("id").size() + "，q "
                        + env.values("q").size() + "）",
                env.values("id").size() == 4 && env.values("q").size() == 2 && env.noError());

        // 默认不限速：同样的请求相邻间隔远小于 0.3 秒
        Env fast = new Env("GET /s?id=1&q=hi HTTP/1.1\r\nHost: t\r\n\r\n");
        fast.run(PluginState.MODE_LIGHT);
        List<Long> fastTimes = fast.sendTimes();
        boolean tight = fastTimes.size() == 6;
        for (int i = 1; i < fastTimes.size(); i++) {
            tight &= fastTimes.get(i) - fastTimes.get(i - 1) < 250;
        }
        check("发包限速: 默认关闭时不等待", tight && fast.noError());
    }

    /** 限速开关与间隔：保存配置 → 模拟重启 Burp → 开关状态和间隔都还在，新实例真的在限速 */
    private static void rateUiMemory() throws Exception {
        FakeMontoya.FakeApi first = new FakeMontoya.FakeApi();
        BurpExtender e1 = new BurpExtender();
        e1.initialize(first.montoya);
        Component tab = first.tab.component;
        JCheckBox rateChk = rateCheckbox(tab);
        JTextField rateField = components(tab, JTextField.class).get(2);
        check("发包限速/界面: 侧栏有开关和间隔输入框，默认关闭且输入框不可编辑（默认间隔 1 秒）",
                rateChk != null && !rateChk.isSelected() && !rateField.isEnabled() && "1".equals(rateField.getText()));
        onEdt(() -> {
            rateChk.doClick(); // 打开开关：即时生效并写入偏好存储
            rateField.setText("0.5");
        });
        onEdt(() -> button(tab, "保存配置").doClick());
        check("发包限速/界面: 打开开关保存后写入偏好存储（开关 true、间隔 500ms）",
                "true".equals(first.prefs.get("Boolean:xzhSql.rateLimitOn"))
                        && "500".equals(first.prefs.get("Integer:xzhSql.rateDelayMs")));

        // 模拟重启：同一份偏好存储 + 新的插件实例
        FakeMontoya.FakeApi second = new FakeMontoya.FakeApi();
        second.prefs.putAll(first.prefs);
        BurpExtender e2 = new BurpExtender();
        e2.initialize(second.montoya);
        Component tab2 = second.tab.component;
        JCheckBox chk2 = rateCheckbox(tab2);
        JTextField field2 = components(tab2, JTextField.class).get(2);
        check("发包限速/界面: 重启后开关还开着、间隔还是 0.5 秒、输入框可编辑",
                chk2 != null && chk2.isSelected() && field2.isEnabled() && "0.5".equals(field2.getText()));

        // 重启后的实例扫描照常，限速按保存的 0.5 秒生效
        Env env = new Env(second, "GET /s?id=1&q=hi HTTP/1.1\r\nHost: t\r\n\r\n");
        clickOnEdt(button(tab2, "监控Proxy"));
        second.handlers.get(0).handleHttpResponseReceived(
                FakeMontoya.responseReceived(env.origRequest, env.origResp, env.service, ToolType.PROXY));
        SourceTableModel source = sourceModel(tab2);
        boolean done = waitFor(() -> source.get(0) != null && !source.get(0).state.endsWith("run……"), 15000);
        List<Long> times = env.sendTimes();
        boolean spaced = true;
        for (int i = 1; i < times.size(); i++) {
            spaced &= times.get(i) - times.get(i - 1) >= 450; // 0.5 秒间隔留一点计时误差
        }
        check("发包限速/界面: 重启后的实例扫描照常且按 0.5 秒限速（" + times.size() + " 条）",
                done && times.size() == 6 && spaced && env.values("id").size() == 4 && env.noError());
    }

    /** 侧栏里的「发包限速」复选框 */
    private static JCheckBox rateCheckbox(Component tab) {
        for (JCheckBox c : components(tab, JCheckBox.class)) {
            if (c.getText() != null && c.getText().startsWith("发包限速")) {
                return c;
            }
        }
        return null;
    }

    // ---------------- 右键：手动选择参数 ----------------

    private static void manualParamSelection() {
        // 只选 name：id、token 一个请求都不发
        Env env = new Env("GET /search?id=1&name=x&token=abc HTTP/1.1\r\nHost: t\r\n\r\n");
        env.run(PluginState.MODE_LIGHT, PluginState.MODE_DEEP, env.keys("name", 0));
        check("选参数/URL: 只测了勾选的 name（name " + env.values("name").size() + " 个请求，id "
                        + env.values("id").size() + "，token " + env.values("token").size() + "）",
                env.values("name").size() == DEEP_REQUESTS && env.values("id").isEmpty() && env.values("token").isEmpty());
        check("选参数/URL: 勾选的参数按深度检测跑（状态 " + env.finalState() + "）",
                env.finalState().startsWith("深度 end!"));
        check("选参数/URL: 无扫描异常", env.noError());

        // JSON 同名键：只选第 2 个 id，请求里被改动的必须是第 2 个（原值 3），第 1 个（原值 1）不能动
        //（假服务端用独立解析器逐叶子比对，改到第 1 个 id 会记成参数 id）
        Env env2 = new Env("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n\r\n{\"id\":1,\"x\":2,\"id\":3}");
        env2.run(PluginState.MODE_LIGHT, PluginState.MODE_DEEP, env2.keys("id", 1));
        boolean onlySecond = !env2.values("id#1").isEmpty();
        for (String v : env2.values("id#1")) {
            // 追加类是 3 + payload；整体替换类（基准探针、无前缀模板）不能是 1 + payload
            if (!v.startsWith("3") && v.startsWith("1")) {
                onlySecond = false;
            }
        }
        check("选参数/JSON 同名键: 只测了第 2 个 id（" + env2.values("id#1").size() + " 个请求，第 1 个 id "
                        + env2.values("id").size() + " 个请求，改动的都是原值为 3 的那个: " + onlySecond + "，x "
                        + env2.values("x").size() + " 个请求）",
                env2.values("id#1").size() == DEEP_REQUESTS && onlySecond && env2.values("x").isEmpty()
                && env2.values("id").isEmpty());
        check("选参数/JSON 同名键: 无扫描异常", env2.noError());

        // 同名 URL 参数：只选第 2 个 id
        Env env3 = new Env("GET /s?id=1&id=2 HTTP/1.1\r\nHost: t\r\n\r\n");
        env3.run(PluginState.MODE_LIGHT, PluginState.MODE_LIGHT, env3.keys("id", 1));
        check("选参数/同名 URL 参数: 只测了第 2 个 id（原值 2）", env3.count("id", "2'") == 1 && env3.count("id", "1'") == 0
                && env3.values("id").size() == 4);
    }

    // ---------------- 右键：发送到指定模式 ----------------

    private static void rightClickOverride() {
        // 界面选的是深度，右键发送到轻度：只按轻度跑
        Env a = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        a.run(PluginState.MODE_DEEP, PluginState.MODE_LIGHT);
        check("右键→轻度(界面为深度): 只发了轻度的 4 个 payload（实际 " + a.values("id").size() + "）",
                a.values("id").size() == 4);
        check("右键→轻度(界面为深度): 没有中度/深度模板（extractvalue " + a.countContaining("extractvalue")
                        + "，EXP( " + a.countContaining("EXP(") + "）",
                a.countContaining("extractvalue") == 0 && a.countContaining("EXP(") == 0);
        check("右键→轻度: 来源列是 右键，状态标着轻度（实际 " + a.sourceModel.get(0).source + " / " + a.finalState() + "）",
                a.finalState().startsWith("轻度 end!") && "右键".equals(a.sourceModel.get(0).source));
        check("右键→轻度: 无扫描异常", a.noError());

        // 界面选的是轻度，右键发送到深度：按深度跑
        Env b = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        b.run(PluginState.MODE_LIGHT, PluginState.MODE_DEEP);
        check("右键→深度(界面为轻度): 深度模板已发（extractvalue " + b.countContaining("extractvalue")
                        + "/2，floor(rand(0) " + b.countContaining("floor(rand(0)") + "/1，waitfor "
                        + b.countContaining("waitfor") + "/10）",
                b.countContaining("extractvalue") == 2 && b.countContaining("floor(rand(0)") == 1
                        && b.countContaining("waitfor") == 10);
        check("右键→深度: 状态标着深度（实际 " + b.finalState() + "）", b.finalState().startsWith("深度 end!"));
        check("右键→深度: 不再夹带轻度的 ' 、'' 、-1、-0（' " + b.count("id", "1'") + "，'' " + b.count("id", "1''")
                        + "，-1 " + b.count("id", "1-1") + "，共 " + b.values("id").size() + " 个请求）",
                b.count("id", "1'") == 0 && b.count("id", "1''") == 0 && b.count("id", "1-1") == 0
                        && b.values("id").size() == DEEP_REQUESTS);
        check("右键→深度: 无扫描异常", b.noError());

        // 界面选的是轻度，右键发送到中度：有中度模板、无深度模板
        Env c = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        c.run(PluginState.MODE_LIGHT, PluginState.MODE_MEDIUM);
        check("右键→中度(界面为轻度): 有中度模板、无深度模板（%DF' " + c.count("id", "1\uFFFD'")
                        + "，extractvalue " + c.countContaining("extractvalue") + "）",
                c.count("id", "1\uFFFD'") == 1 && c.countContaining("extractvalue") == 0
                        && c.finalState().startsWith("中度 end!"));
        check("右键→中度: 无扫描异常", c.noError());

        // 右键发送不受去重限制：同一请求可以反复发
        Env d = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        d.run(PluginState.MODE_LIGHT, PluginState.MODE_LIGHT);
        d.run(PluginState.MODE_LIGHT, PluginState.MODE_LIGHT);
        check("右键: 同一请求可以反复发送（两次共 " + d.sentRaw.size() + " 个请求）", d.sentRaw.size() == 8);
        check("右键: 反复发送无扫描异常", d.noError());

        // 被动流量同一请求只扫一次
        Env e = new Env("GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        e.keepState = true;
        e.run(PluginState.MODE_LIGHT);
        e.run(PluginState.MODE_LIGHT);
        check("被动流量: 同一请求只扫一次（" + e.sentRaw.size() + " 个请求）", e.sentRaw.size() == 4 && e.noError());
    }

    // ---------------- 入口类：HTTP 处理器 / 右键菜单 / 卸载 ----------------

    private static void entryPoint() throws Exception {
        FakeMontoya.FakeApi api = new FakeMontoya.FakeApi();
        Env env = new Env(api, "GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        BurpExtender ext = new BurpExtender();
        ext.initialize(api.montoya);
        Component tab = api.tab == null ? null : api.tab.component;
        final SourceTableModel source = sourceModel(tab);
        final AttackTableModel attack = attackModel(tab);
        check("入口: 注册了页签「xzh SQL」", api.tab != null && "xzh SQL".equals(api.tab.title) && tab != null);
        check("入口: 扩展名是 " + api.extensionName, BurpExtender.NAME.equals(api.extensionName));
        check("入口: 注册了 HTTP 处理器、右键菜单、卸载回调各一个",
                api.handlers.size() == 1 && api.menuProviders.size() == 1 && api.unloadHandlers.size() == 1);
        check("入口: 界面组件已套用 Burp 主题（" + api.themed + " 次）", api.themed >= 20);
        check("入口: 侧栏没有 测试Cookie / 自定义payload / 自定义报错 相关控件",
                !hasText(tab, "测试Cookie") && !hasText(tab, "自定义payload") && !hasText(tab, "自定义报错"));
        check("入口: 侧栏有 参数黑名单 和 sqlmap命令，没有 参数白名单 / 测试Cookie / 自定义payload",
                hasText(tab, "参数黑名单") && hasText(tab, "sqlmap命令(")
                        && !hasText(tab, "参数白名单") && !hasText(tab, "测试Cookie") && !hasText(tab, "自定义payload"));
        check("入口: 侧栏有 报错注入payload 速查（payload下拉、格式下拉、可编辑框、复制按钮）、立刻停止 和 删除无漏洞历史 按钮",
                hasText(tab, "报错注入payload") && hasText(tab, "复制payload") && hasText(tab, "立刻停止")
                        && hasText(tab, "删除无漏洞历史")
                        && components(tab, JComboBox.class).size() == 2
                        && components(tab, JTextArea.class).size() == 1);
        check("入口: 下方编辑器左右并排（Request 左、Response 右，不再用 Tab 切换）",
                hasText(tab, "Request") && hasText(tab, "Response")
                        && components(tab, javax.swing.JTabbedPane.class).isEmpty());
        check("入口: 两张表都建好了", components(tab, JTable.class).size() == 2);

        final HttpHandler handler = api.handlers.get(0);
        // 默认不监听：Proxy 的响应不会触发扫描
        handler.handleHttpResponseReceived(FakeMontoya.responseReceived(env.origRequest, env.origResp, env.service, ToolType.PROXY));
        Thread.sleep(400);
        check("入口: 没开监控时收到 Proxy 响应不扫描", env.sentRaw.isEmpty() && source.get(0) == null);

        // 打开"监控Proxy"
        clickOnEdt(button(tab, "监控Proxy"));
        ResponseReceivedAction action = handler.handleHttpResponseReceived(
                FakeMontoya.responseReceived(env.origRequest, env.origResp, env.service, ToolType.PROXY));
        boolean done = waitFor(() -> source.get(0) != null && !source.get(0).state.endsWith("run……"), 8000);
        check("入口: 开启监控Proxy后，Proxy 的响应被扫描（" + (source.get(0) == null ? "无记录" : source.get(0).state) + "）",
                done && "轻度 end!".equals(source.get(0).state) && "Proxy".equals(source.get(0).source)
                        && env.values("id").size() == 4 && attackModel(tab).rowsFor("id") == 4);
        check("入口: 处理器返回放行动作，不改写流量", action != null && action.response() != null);
        check("入口: 每次发送都带了 20 秒读超时（" + api.timeouts.size() + " 次）",
                api.timeouts.size() == 4 && allTimeouts(api));

        // 插件自己发出的请求经过处理器时不能再触发扫描（否则死循环）
        int before = env.sentRaw.size();
        handler.handleHttpResponseReceived(FakeMontoya.responseReceived(env.sentRaw.get(0), env.origResp, env.service, ToolType.EXTENSIONS));
        Thread.sleep(400);
        check("入口: 自己发出的请求不会再次触发扫描", env.sentRaw.size() == before && source.get(1) == null);

        // 同一请求不重复扫；静态资源不扫
        handler.handleHttpResponseReceived(FakeMontoya.responseReceived(env.origRequest, env.origResp, env.service, ToolType.PROXY));
        byte[] js = "GET /static/app.js HTTP/1.1\r\nHost: t\r\n\r\n".getBytes(StandardCharsets.UTF_8);
        handler.handleHttpResponseReceived(FakeMontoya.responseReceived(js, env.origResp, env.service, ToolType.PROXY));
        Thread.sleep(400);
        check("入口: 被动流量里同一请求只扫一次、静态资源不扫", env.sentRaw.size() == before && source.get(1) == null);

        // 请求即将发送的回调：原样放行
        check("入口: 请求回调返回放行动作",
                handler.handleHttpRequestToBeSent(FakeMontoya.requestToBeSent(env.origRequest, env.service, ToolType.REPEATER)) != null);

        // 关 Proxy、开 Repeater（换一个接口：同一个接口只换了参数值的，按去重规则不重复扫）
        clickOnEdt(button(tab, "监控Proxy"));
        clickOnEdt(button(tab, "监控Repeater"));
        // 假服务端按"原始请求"核对每一个请求，换接口后要换一套原始请求
        final Env repeaterEnv = new Env(api, "GET /item2?id=2 HTTP/1.1\r\nHost: t\r\n\r\n");
        handler.handleHttpResponseReceived(FakeMontoya.responseReceived(
                repeaterEnv.origRequest, repeaterEnv.origResp, repeaterEnv.service, ToolType.REPEATER));
        boolean done2 = waitFor(() -> source.get(1) != null && !source.get(1).state.endsWith("run……"), 8000);
        check("入口: 监控Repeater 扫 Repeater 的流量（" + (source.get(1) == null ? "无记录" : source.get(1).source + " " + source.get(1).state)
                        + "，" + repeaterEnv.values("id").size() + " 个请求）",
                done2 && "Repeater".equals(source.get(1).source) && repeaterEnv.count("id", "2'") == 1
                        && repeaterEnv.noError());

        // 去重按 URL(无参) + 参数名 + 方法：同接口只改了参数值不再扫；Proxy 开关已关，也不扫
        byte[] sameApi = "GET /item2?id=3 HTTP/1.1\r\nHost: t\r\n\r\n".getBytes(StandardCharsets.UTF_8);
        handler.handleHttpResponseReceived(FakeMontoya.responseReceived(sameApi, repeaterEnv.origResp, repeaterEnv.service, ToolType.REPEATER));
        handler.handleHttpResponseReceived(FakeMontoya.responseReceived(
                repeaterEnv.origRequest, repeaterEnv.origResp, repeaterEnv.service, ToolType.PROXY));
        Thread.sleep(400);
        check("入口: 同一接口只改参数值不重复扫，关掉的 Proxy 不再扫",
                source.get(2) == null && repeaterEnv.count("id", "3'") == 0 && repeaterEnv.values("id").size() == 4);
        // 换回第一套原始请求，后面右键发送的还是它
        api.sink = (request, options) -> env.respond(request.toByteArray().getBytes());

        // 右键菜单
        ContextMenuItemsProvider provider = api.menuProviders.get(0);
        final HttpRequestResponse msg = env.base();
        List<Component> items = provider.provideMenuItems(
                FakeMontoya.contextMenu(new ToolType[]{ToolType.PROXY}, Collections.singletonList(msg)));
        boolean menuOk = items != null && items.size() == 2 && items.get(0) instanceof JMenu && items.get(1) instanceof JMenuItem;
        check("右键: Proxy 里有「Send to xzh SQL」子菜单和「发送到 sqlmap」" + (menuOk ? "" : "（实际 " + items + "）"),
                menuOk && "Send to xzh SQL".equals(((JMenu) items.get(0)).getText())
                        && "发送到 sqlmap".equals(((JMenuItem) items.get(1)).getText()));
        JMenu sub = menuOk ? (JMenu) items.get(0) : null;
        boolean subOk = sub != null && sub.getMenuComponentCount() == 5 && sub.getMenuComponent(3) instanceof javax.swing.JSeparator
                && "轻度检测".equals(text(sub, 0)) && "中度检测".equals(text(sub, 1))
                && "深度检测(请求量大)".equals(text(sub, 2)) && "选择参数发送到深度检测...".equals(text(sub, 4));
        check("右键: 子菜单是 轻度 / 中度 / 深度 / 分隔线 / 选择参数" + (subOk ? "" : "（实际 " + describe(sub) + "）"), subOk);
        check("右键: Repeater 里也有菜单",
                provider.provideMenuItems(FakeMontoya.contextMenu(new ToolType[]{ToolType.REPEATER}, Collections.singletonList(msg))).size() == 2);
        // Repeater 等消息编辑器里右键时 selectedRequestResponses 是空的，选中项要从消息编辑器拿
        List<Component> editorItems = provider.provideMenuItems(FakeMontoya.contextMenu(
                new ToolType[]{ToolType.REPEATER}, Collections.<HttpRequestResponse>emptyList(), msg));
        check("右键: Repeater 消息编辑器里（selectedRequestResponses 为空）也能出菜单"
                        + (editorItems == null ? "（返回 null）" : "（实际 " + editorItems.size() + " 项）"),
                editorItems != null && editorItems.size() == 2);
        // 不按工具过滤：只要右键带着请求消息就出菜单（Burp 2025 里 HTTP 历史等位置不再是 PROXY 工具名）
        check("右键: 其它工具（如 Intruder）里选中请求也能出菜单",
                provider.provideMenuItems(FakeMontoya.contextMenu(new ToolType[]{ToolType.INTRUDER}, Collections.singletonList(msg))).size() == 2);
        check("右键: 没选中请求时不出现菜单",
                provider.provideMenuItems(FakeMontoya.contextMenu(new ToolType[]{ToolType.PROXY}, Collections.<HttpRequestResponse>emptyList())).isEmpty());

        // 点"轻度检测"：以右键来源扫描选中的请求
        if (subOk) {
            clickOnEdt((JMenuItem) sub.getMenuComponent(0));
            boolean done3 = waitFor(() -> source.get(2) != null && !source.get(2).state.endsWith("run……"), 8000);
            check("入口: 点右键「轻度检测」→ 以右键来源扫描（"
                            + (source.get(2) == null ? "无记录" : source.get(2).source + " " + source.get(2).state) + "）",
                    done3 && "右键".equals(source.get(2).source) && "轻度 end!".equals(source.get(2).state));

            // 关掉"启动插件"后右键不再扫描
            clickOnEdt(button(tab, "启动插件"));
            int rowsBefore = source.getRowCount();
            clickOnEdt((JMenuItem) sub.getMenuComponent(0));
            Thread.sleep(400);
            check("入口: 关闭插件后右键发送不扫描，并有提示",
                    source.getRowCount() == rowsBefore && api.out.toString().contains("插件xzh SQL关闭状态"));

            // 立刻停止 / 恢复扫描（此刻监控 Repeater 还开着）
            clickOnEdt(button(tab, "启动插件")); // 上面用例把它关了，这里重新打开
            Env stopEnv = new Env(api, "GET /stopme?id=7 HTTP/1.1\r\nHost: t\r\n\r\n");
            clickOnEdt(button(tab, "立刻停止"));
            handler.handleHttpResponseReceived(FakeMontoya.responseReceived(
                    stopEnv.origRequest, stopEnv.origResp, stopEnv.service, ToolType.REPEATER));
            Thread.sleep(400);
            check("入口: 立刻停止后收到响应不扫描（" + stopEnv.sentRaw.size() + " 个请求）",
                    source.get(3) == null && stopEnv.sentRaw.isEmpty());
            clickOnEdt(button(tab, "恢复扫描"));
            handler.handleHttpResponseReceived(FakeMontoya.responseReceived(
                    stopEnv.origRequest, stopEnv.origResp, stopEnv.service, ToolType.REPEATER));
            boolean doneStop = waitFor(() -> source.get(3) != null && !source.get(3).state.endsWith("run……"), 8000);
            check("入口: 点「恢复扫描」后照常扫描（" + (source.get(3) == null ? "无记录" : source.get(3).state) + "）",
                    doneStop && stopEnv.values("id").size() == 4);
            api.sink = (request, options) -> env.respond(request.toByteArray().getBytes());
        } else {
            check("入口: （子菜单结构不对，跳过点击测试）", false);
        }

        // 删除无漏洞历史：到这里所有扫描都没命中（状态是不带类型的 xx end!），应全部删掉
        clickOnEdt(button(tab, "删除无漏洞历史"));
        check("入口: 删除无漏洞历史 清掉无命中的行（剩 " + sourceModel(tab).getRowCount() + " 行）",
                sourceModel(tab).getRowCount() == 0);

        // 卸载
        api.unloadHandlers.get(0).extensionUnloaded();
        int stillOn = 0;
        for (FakeMontoya.FakeRegistration r : api.registrations) {
            if (r.registered) {
                stillOn++;
            }
        }
        check("入口: 卸载时插件持有的注册（页签、右键菜单、处理器）全部注销，只剩卸载回调自己的那一个（共 "
                        + api.registrations.size() + " 个）", api.registrations.size() == 4 && stillOn == 1);
        check("入口: 全程没有未预料的 API 调用和异常（" + api.errors + "）", api.errors.isEmpty()
                && !api.out.toString().contains("未预期") && !api.out.toString().contains("扫描异常")
                && !api.out.toString().contains("处理响应失败"));
    }

    // ---------------- 入口类：sqlmap 命令与参数黑名单的记忆 ----------------

    private static void configMemory() throws Exception {
        FakeMontoya.FakeApi first = new FakeMontoya.FakeApi();
        BurpExtender e1 = new BurpExtender();
        e1.initialize(first.montoya);
        Component tab = first.tab.component;
        List<JTextField> fields = components(tab, JTextField.class);
        check("界面: 侧栏有四个输入框（域名白名单、参数黑名单、发包间隔、sqlmap 命令）（实际 " + fields.size() + "）",
                fields.size() == 4);
        String custom = "cd /opt/sqlmap && python3 sqlmap.py -r %R --batch";
        final JTextField sqlmap = fields.size() == 4 ? fields.get(3) : null;
        check("界面: sqlmap 命令默认值带 %R", sqlmap != null && sqlmap.getText().contains(SqlmapPlaceholder.RET));
        onEdt(() -> {
            sqlmap.setText(custom);
            sqlmap.postActionEvent(); // 回车
        });
        check("sqlmap 命令: 回车后立即保存到 Burp 偏好存储", first.prefs.containsValue(custom));

        // 没回车、没失焦，点「保存配置」：黑名单和 sqlmap 命令一起保存
        final AbstractButton save = button(tab, "保存配置");
        onEdt(() -> {
            fields.get(1).setText("token, csrf");
            save.doClick();
        });
        check("参数黑名单: 点「保存配置」后写入偏好存储", first.prefs.containsValue("token, csrf"));

        // 模拟重启 Burp：同一份偏好存储 + 新的插件实例
        FakeMontoya.FakeApi second = new FakeMontoya.FakeApi();
        second.prefs.putAll(first.prefs);
        Env env = new Env(second, "GET /item?id=1&token=abc&name=y HTTP/1.1\r\nHost: t\r\n\r\n");
        BurpExtender e2 = new BurpExtender();
        e2.initialize(second.montoya);
        List<JTextField> fields2 = components(second.tab.component, JTextField.class);
        check("sqlmap 命令: Burp 重启后还在（" + fields2.get(3).getText() + "）", custom.equals(fields2.get(3).getText()));
        check("参数黑名单: 重启后还在（" + fields2.get(1).getText() + "）", "token, csrf".equals(fields2.get(1).getText()));

        clickOnEdt(button(second.tab.component, "监控Proxy"));
        second.handlers.get(0).handleHttpResponseReceived(
                FakeMontoya.responseReceived(env.origRequest, env.origResp, env.service, ToolType.PROXY));
        SourceTableModel source = sourceModel(second.tab.component);
        waitFor(() -> source.get(0) != null && !source.get(0).state.endsWith("run……"), 8000);
        check("参数黑名单: 新实例扫描时 token 不测，id、name 照常测（"
                        + env.values("token").size() + "/" + env.values("id").size() + "/" + env.values("name").size() + "）",
                env.values("token").isEmpty() && env.values("id").size() == 4 && env.values("name").size() == 2
                        && env.noError());

        // 改了 sqlmap 命令又改回去：不会被旧值覆盖
        onEdt(() -> {
            fields2.get(3).setText("sqlmap -r %R");
            fields2.get(3).postActionEvent();
        });
        FakeMontoya.FakeApi third = new FakeMontoya.FakeApi();
        third.prefs.putAll(second.prefs);
        BurpExtender e3 = new BurpExtender();
        e3.initialize(third.montoya);
        check("sqlmap 命令: 改一次记一次（" + components(third.tab.component, JTextField.class).get(3).getText() + "）",
                "sqlmap -r %R".equals(components(third.tab.component, JTextField.class).get(3).getText()));

        // 卸载后重新加载（Burp 不重启）：配置还在，发送线程重新建得起来，照常发包
        third.unloadHandlers.get(0).extensionUnloaded();
        FakeMontoya.FakeApi fourth = new FakeMontoya.FakeApi();
        fourth.prefs.putAll(third.prefs);
        Env env4 = new Env(fourth, "GET /item2?id=1 HTTP/1.1\r\nHost: t\r\n\r\n");
        BurpExtender e4 = new BurpExtender();
        e4.initialize(fourth.montoya);
        check("卸载后重新加载: sqlmap 命令还在",
                "sqlmap -r %R".equals(components(fourth.tab.component, JTextField.class).get(3).getText()));
        clickOnEdt(button(fourth.tab.component, "监控Proxy"));
        fourth.handlers.get(0).handleHttpResponseReceived(
                FakeMontoya.responseReceived(env4.origRequest, env4.origResp, env4.service, ToolType.PROXY));
        SourceTableModel source4 = sourceModel(fourth.tab.component);
        waitFor(() -> source4.get(0) != null && !source4.get(0).state.endsWith("run……"), 8000);
        check("卸载后重新加载: 照常扫描、照常发包（" + env4.values("id").size() + " 个请求）",
                env4.values("id").size() == 4 && env4.noError());
    }

    /** sqlmap 占位符常量在这里引用一次，避免测试依赖具体字符串写法 */
    private static final class SqlmapPlaceholder {
        static final String RET = "%R";
    }

    // ---------------- 断言与界面小工具 ----------------

    private static boolean hasMatch(List<String> values, String regex) {
        for (String v : values) {
            if (v != null && v.matches(regex)) {
                return true;
            }
        }
        return false;
    }

    private static boolean marksAreShort(Env env) {
        for (LogEntry e : env.attackModel.rows()) {
            String c = e.change == null ? "" : e.change;
            if (c.isEmpty()) {
                continue;
            }
            // 标记 + 可选类型。✔ char / ✔ error / ✔ time_mysql / ✔ ==> ? bool_num / ?
            if (!c.matches("(✔ ==> \\?|✔|\\?)( [a-z_0-9]+)?")) {
                return false;
            }
        }
        return true;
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

    private static boolean waitFor(BooleanSupplier cond, long timeoutMs) throws InterruptedException {
        long end = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < end) {
            if (cond.getAsBoolean()) {
                return true;
            }
            Thread.sleep(50);
        }
        return cond.getAsBoolean();
    }

    private static boolean allTimeouts(FakeMontoya.FakeApi api) {
        synchronized (api.timeouts) {
            for (Long t : api.timeouts) {
                if (t == null || t != 20000L) {
                    return false;
                }
            }
        }
        return true;
    }

    private static <T extends Component> List<T> components(Component root, Class<T> type) {
        List<T> out = new ArrayList<T>();
        collect(root, type, out);
        return out;
    }

    private static <T extends Component> void collect(Component c, Class<T> type, List<T> out) {
        if (c == null) {
            return;
        }
        if (type.isInstance(c)) {
            out.add(type.cast(c));
        }
        if (c instanceof Container) {
            for (Component k : ((Container) c).getComponents()) {
                collect(k, type, out);
            }
        }
    }

    private static SourceTableModel sourceModel(Component tab) {
        for (JTable t : components(tab, JTable.class)) {
            if (t.getModel() instanceof SourceTableModel) {
                return (SourceTableModel) t.getModel();
            }
        }
        return null;
    }

    private static AttackTableModel attackModel(Component tab) {
        for (JTable t : components(tab, JTable.class)) {
            if (t.getModel() instanceof AttackTableModel) {
                return (AttackTableModel) t.getModel();
            }
        }
        return null;
    }

    private static AbstractButton button(Component tab, String text) {
        for (AbstractButton b : components(tab, AbstractButton.class)) {
            if (text.equals(b.getText())) {
                return b;
            }
        }
        throw new AssertionError("界面上没有按钮「" + text + "」");
    }

    private static boolean hasText(Component tab, String text) {
        for (javax.swing.JLabel l : components(tab, javax.swing.JLabel.class)) {
            if (l.getText() != null && l.getText().contains(text)) {
                return true;
            }
        }
        for (AbstractButton b : components(tab, AbstractButton.class)) {
            if (b.getText() != null && b.getText().contains(text)) {
                return true;
            }
        }
        return false;
    }

    private static String text(JMenu menu, int index) {
        Component c = menu.getMenuComponent(index);
        return c instanceof JMenuItem ? ((JMenuItem) c).getText() : null;
    }

    private static String describe(JMenu menu) {
        if (menu == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder();
        for (Component c : menu.getMenuComponents()) {
            sb.append(c instanceof JMenuItem ? ((JMenuItem) c).getText() : "-").append(" | ");
        }
        return sb.toString();
    }

    private static void onEdt(final Runnable r) throws Exception {
        SwingUtilities.invokeAndWait(r);
    }

    private static void clickOnEdt(final AbstractButton b) throws Exception {
        SwingUtilities.invokeAndWait(() -> b.doClick());
    }

    // ---------------- 假的 Burp 环境 + 模拟服务端 ----------------

    static final class Env {
        static final java.nio.charset.Charset UTF8 = StandardCharsets.UTF_8;

        final byte[] origRequest;
        final byte[] origResp;
        final HttpService service = FakeMontoya.service("t", 80, false);
        final FakeMontoya.FakeApi api;
        /** 逻辑发送记录：[参数名/JSON 路径, 服务器收到的新值]；归属失败时为 [null, null] */
        final List<String[]> sent = Collections.synchronizedList(new ArrayList<String[]>());
        final List<byte[]> sentRaw = Collections.synchronizedList(new ArrayList<byte[]>());
        /** 每次请求到达服务端的时刻（发包限速用例看相邻间隔） */
        final List<Long> sendAt = Collections.synchronizedList(new ArrayList<Long>());
        final List<Throwable> errors = Collections.synchronizedList(new ArrayList<Throwable>());
        volatile SourceTableModel sourceModel = new SourceTableModel();
        volatile AttackTableModel attackModel = new AttackTableModel();

        /** 单引号 payload 的请求返回空响应 */
        boolean quoteFails;
        /** 模拟存在字符型注入（值里单引号个数为奇数 → 报错页） */
        boolean sqli;
        /** 字符串连接只认 ||：'+' 仍是报错页，'||' 恢复正常 */
        boolean concatOnly;
        /** order by 注入：,0 / ,XXXXXX 报错页，,1 / ,2 恢复正常 */
        boolean orderSql;
        /** 模拟数值型可注入，并指定数据库：mysql / mssql / pg / oracle */
        String db;
        /** 布尔真假包页面没有差异 */
        boolean noBoolDiff;
        /** 报错回显是否出现在响应里 */
        boolean errEcho = true;
        /** 页面把输入原样回显（并不可注入） */
        boolean reflect;
        /** 某一次睡眠包额外慢 1.6 秒（模拟网络抖动），只发生一次 */
        boolean jitterOnce;
        private boolean jitterUsed;
        /** 模拟宽字节：多一个 GBK 字节的那包会触发报错 */
        boolean widebyte;
        /** 扫描前对状态做额外设置（如参数黑名单） */
        Consumer<PluginState> configure;
        /** 多次 run 共用同一个状态（去重集合在里面） */
        boolean keepState;
        private PluginState keptState;

        // ---- 原始请求的形态 ----
        final String requestLine;
        final boolean origHasLength;
        final List<String> origHeaders;     // 除请求行和 Content-Length 外的头部行
        final boolean json;
        final MiniJson.Node origJson;       // 请求体是严格 JSON 时的解析树
        final List<String[]> origFlat;      // 请求体不是严格 JSON 时的宽松扁平键值
        final List<String[]> origPairs;     // URL / 表单参数 [名, 解码值]
        final String firstName;
        final String firstValue;

        Env(String requestText) {
            this(new FakeMontoya.FakeApi(), requestText);
        }

        Env(FakeMontoya.FakeApi api, String requestText) {
            this.api = api;
            origRequest = requestText.getBytes(UTF8);
            FakeMontoya.FakeRequest r = new FakeMontoya.FakeRequest(origRequest, service);
            requestLine = r.method + " " + r.target + " " + r.version;
            origHeaders = headerLines(origRequest);
            origHasLength = r.headerValue("Content-Length") != null;
            origPairs = r.formPairs();
            String body = r.bodyText();
            String t = body.trim();
            MiniJson.Node node = null;
            if (t.startsWith("{") || t.startsWith("[")) {
                json = true;
                try {
                    node = MiniJson.parse(body);
                } catch (MiniJson.Bad e) {
                    node = null;
                }
            } else {
                json = false;
            }
            origJson = node;
            origFlat = json && node == null ? FakeMontoya.FakeRequest.flatPairs(body) : null;
            if (json && node != null) {
                String p = MiniJson.firstLeafPath(node);
                firstName = p;
                firstValue = MiniJson.valueAt(node, p);
            } else if (json) {
                firstName = origFlat.isEmpty() ? null : origFlat.get(0)[0];
                firstValue = origFlat.isEmpty() ? null : FakeMontoya.FakeRequest.stripQuotes(origFlat.get(0)[1]);
            } else if (!origPairs.isEmpty()) {
                firstName = origPairs.get(0)[0];
                firstValue = origPairs.get(0)[1];
            } else {
                firstName = null;
                firstValue = null;
            }
            origResp = response(serve(null, null).body);
            this.api.sink = (request, options) -> respond(request.toByteArray().getBytes());
        }

        static byte[] response(String body) {
            return ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + body.getBytes(UTF8).length
                    + "\r\n\r\n" + body).getBytes(UTF8);
        }

        static byte[] bytes(String s) {
            return s.getBytes(UTF8);
        }

        static String page(String v) {
            StringBuilder filler = new StringBuilder();
            for (int i = 0; i < 12; i++) {
                filler.append("<p>normal page content line</p>");
            }
            return "<html><body><div id='r'>" + v + "</div>" + filler + "</body></html>";
        }

        /** 头部行（不含请求行、Content-Length 和空行），用来核对"除 Content-Length 外头部没动" */
        static List<String> headerLines(byte[] request) {
            List<String> out = new ArrayList<String>();
            String[] lines = FakeMontoya.iso(request).split("\n", -1);
            for (int i = 1; i < lines.length; i++) {
                String l = lines[i].replace("\r", "");
                if (l.isEmpty()) {
                    break;
                }
                if (!l.toLowerCase(Locale.ROOT).startsWith("content-length:")) {
                    out.add(l);
                }
            }
            return out;
        }

        HttpRequestResponse base() {
            return FakeMontoya.reqResp(new FakeMontoya.FakeRequest(origRequest, service).proxy,
                    new FakeMontoya.FakeResponse(origResp).proxy);
        }

        /** 原始请求里的全部参数位 */
        List<ParamSlot> slots() {
            return ParamLocator.locate(new FakeMontoya.FakeRequest(origRequest, service).proxy).slots;
        }

        /** 某个名字（JSON 用路径）第 occurrence 个参数的标识 */
        Set<String> keys(String name, int occurrence) {
            for (ParamSlot s : slots()) {
                if (s.name.equals(name) && s.occurrence() == occurrence) {
                    return new HashSet<String>(Collections.singletonList(s.uid()));
                }
            }
            throw new AssertionError("原始请求里没有参数 " + name + "#" + occurrence);
        }

        // ---- 模拟服务端：核对请求 + 出响应 ----

        HttpRequestResponse respond(byte[] raw) {
            sentRaw.add(raw);
            sendAt.add(System.currentTimeMillis());
            FakeMontoya.FakeRequest r = new FakeMontoya.FakeRequest(raw, service);
            String name = null;
            String value = null;
            try {
                String[] attributed = attribute(r, raw);
                name = attributed[0];
                value = attributed[1];
            } catch (RuntimeException e) {
                errors.add(e);
                name = null;
            }
            sent.add(new String[]{name, value});
            if (name == null) {
                return FakeMontoya.reqResp(r.proxy, new FakeMontoya.FakeResponse(
                        bytes("HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n")).proxy);
            }
            // 单引号那一次失败（返回空响应），插件会重试一次
            if (quoteFails && name.equals(firstName) && value.equals(firstValue + "'")) {
                return FakeMontoya.reqResp(r.proxy, new FakeMontoya.FakeResponse(new byte[0]).proxy);
            }
            Served s = serve(name, value);
            if (jitterOnce && !jitterUsed && value != null && value.contains("sleep(" + SLEEP + ")")) {
                jitterUsed = true;
                s.delayMs += 1600;
            }
            try {
                Thread.sleep(s.delayMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return FakeMontoya.reqResp(r.proxy, new FakeMontoya.FakeResponse(response(s.body)).proxy);
        }

        /** 找出这次请求改动了哪个参数、改成了什么；请求结构对不上就抛异常 */
        private String[] attribute(FakeMontoya.FakeRequest r, byte[] raw) {
            List<String> nowHeaders = headerLines(raw);
            if (!nowHeaders.equals(origHeaders)) {
                throw new MiniJson.Bad("除 Content-Length 外的头部被改动了: " + nowHeaders);
            }
            int bodyLen = raw.length - r.bodyOffset;
            String cl = r.headerValue("Content-Length");
            if (origHasLength && cl == null) {
                throw new MiniJson.Bad("Content-Length 丢了");
            }
            if (cl != null && !cl.trim().equals(String.valueOf(bodyLen))) {
                throw new MiniJson.Bad("Content-Length 是 " + cl + "，实际请求体 " + bodyLen + " 字节");
            }
            String line = r.method + " " + r.target + " " + r.version;
            if (!line.equals(requestLine)) {
                int q = requestLine.indexOf('?');
                if (q < 0 || !line.startsWith(requestLine.substring(0, q + 1))
                        || !line.endsWith(" " + r.version)) {
                    throw new MiniJson.Bad("请求行被改坏了: " + line);
                }
            }
            if (json) {
                if (origJson != null) {
                    MiniJson.Node now = MiniJson.parse(r.bodyText());
                    String changed = MiniJson.changedLeaf(origJson, now);
                    if (changed == null) {
                        throw new MiniJson.Bad("发出的请求体和原请求一样");
                    }
                    return new String[]{changed, MiniJson.valueAt(now, changed)};
                }
                List<String[]> now = FakeMontoya.FakeRequest.flatPairs(r.bodyText());
                if (now.size() != origFlat.size()) {
                    throw new MiniJson.Bad("键值对数量变了: " + now);
                }
                int changed = -1;
                for (int i = 0; i < now.size(); i++) {
                    if (!now.get(i)[0].equals(origFlat.get(i)[0])) {
                        throw new MiniJson.Bad("第 " + i + " 个键变了: " + now);
                    }
                    if (!now.get(i)[1].equals(origFlat.get(i)[1])) {
                        if (changed >= 0) {
                            throw new MiniJson.Bad("一次请求改动了多个值: " + now);
                        }
                        changed = i;
                    }
                }
                if (changed < 0) {
                    throw new MiniJson.Bad("发出的请求体和原请求一样");
                }
                return new String[]{now.get(changed)[0], FakeMontoya.FakeRequest.stripQuotes(now.get(changed)[1])};
            }
            List<String[]> now = r.formPairs();
            if (now.size() != origPairs.size()) {
                throw new MiniJson.Bad("参数个数变了: " + now);
            }
            int changed = -1;
            for (int i = 0; i < now.size(); i++) {
                if (!now.get(i)[0].equals(origPairs.get(i)[0])) {
                    throw new MiniJson.Bad("第 " + i + " 个参数的名字变了: " + now);
                }
                if (!now.get(i)[1].equals(origPairs.get(i)[1])) {
                    if (changed >= 0) {
                        throw new MiniJson.Bad("一次请求改动了多个参数: " + now);
                    }
                    changed = i;
                }
            }
            if (changed < 0) {
                throw new MiniJson.Bad("发出的请求和原请求一样");
            }
            return now.get(changed);
        }

        static class Served {
            String body;
            long delayMs;
        }

        static final String NORMAL = page("ORIG");
        static final String EMPTY = "<html><body><div id='r'></div>nothing found</body></html>";
        static final String SYNTAX_ERROR = "<html><body><h1>500</h1><p>You have an error in your SQL syntax; "
                + "check the manual that corresponds to your MySQL server version for the right syntax to use</p></body></html>";

        private static final Pattern NUM_BOOL = Pattern.compile("^1/\\*\\*/and (\\d)=(\\d)$");
        private static final Pattern CAST_MD5 = Pattern.compile("^1/\\*\\*/and/\\*\\*/cast\\(md5\\('(\\d+)'\\)as/\\*\\*/int\\)>0$");
        private static final Pattern EXTRACTVALUE = Pattern.compile(
                "extractvalue\\(1,concat\\(md5\\((\\d+)\\),char\\(126\\)\\)\\)");
        private static final Pattern FLOOR = Pattern.compile(
                "concat\\(md5\\((\\d+)\\),0x7e,floor\\(rand\\(0\\)\\*2\\)\\)");
        private static final Pattern HASHBYTES = Pattern.compile("HashBytes\\('MD5','(\\d+)'\\)");
        // 数值上下文（id 未加引号）下真正会睡眠的，只有各库那一条不带引号的模板；其余模板引号会先弄坏语句
        private static final Pattern MYSQL_SLEEP = Pattern.compile("^\\(select\\*from\\(select sleep\\((\\d+)\\)union.*$");
        private static final Pattern PG_SLEEP = Pattern.compile("^1/\\*\\*/and\\(select 1/\\*\\*/from/\\*\\*/pg_sleep\\((\\d+)\\)\\)>0/\\*\\*/$");
        private static final Pattern MSSQL_DELAY = Pattern.compile("^1/\\*\\*/and\\(select 1\\)>0waitfor/\\*\\*/delay'0:0:(\\d+)'/\\*\\*/$");
        private static final Pattern ORACLE_PIPE = Pattern.compile("^1/\\*\\*/and/\\*\\*/\\d=DBMS_PIPE\\.RECEIVE_MESSAGE\\('[a-z]',(\\d+)\\)$");

        /** 给定参数被改成的值（服务器解码后的文本），返回模拟服务端的响应；v 为 null 表示原始请求 */
        Served serve(String name, String v) {
            Served s = new Served();
            if (v == null) {
                s.body = reflect ? page("value=" + firstValue) : NORMAL;
                return s;
            }
            // 1) 字符型注入：单引号把语句弄坏
            if (sqli && countChar(v, '\'') % 2 == 1) {
                s.body = SYNTAX_ERROR;
                return s;
            }
            if (concatOnly) {
                s.body = v.endsWith("'+'") ? SYNTAX_ERROR : NORMAL;
                return s;
            }
            if (orderSql) {
                s.body = v.endsWith(",0") || v.endsWith(",XXXXXX") ? SYNTAX_ERROR : NORMAL;
                return s;
            }
            // 2) 宽字节：多一个 GBK 字节的那包把引号放了出来
            if (widebyte) {
                s.body = v.endsWith("鎈'\"\\(") ? SYNTAX_ERROR : NORMAL;
                return s;
            }
            // 3) 数值型可注入接口（未加引号的数值上下文）
            if (db != null) {
                Matcher nb = NUM_BOOL.matcher(v);
                if (v.equals("1") || v.equals("1-0")
                        || (nb.matches() && (nb.group(1).equals(nb.group(2)) || noBoolDiff))) {
                    s.body = NORMAL;
                    return s;
                }
                if (v.equals("1-1") || nb.matches()) {
                    s.body = EMPTY;
                    return s;
                }
                Matcher ev = EXTRACTVALUE.matcher(v);
                if (ev.find()) {
                    // 模拟真库行为：XPATH 报错回显最多 32 字符，md5 放前面恰好完整显示，尾巴的 ~ 被截掉
                    s.body = "mysql".equals(db) && errEcho
                            ? "XPATH syntax error: '" + DeepTemplates.md5Hex(ev.group(1)) + "'"
                            : SYNTAX_ERROR;
                    return s;
                }
                Matcher fl = FLOOR.matcher(v);
                if (fl.find()) {
                    s.body = "mysql".equals(db) && errEcho
                            ? "Duplicate entry '" + DeepTemplates.md5Hex(fl.group(1)) + "~1' for key 'group_key'"
                            : SYNTAX_ERROR;
                    return s;
                }
                Matcher hb = HASHBYTES.matcher(v);
                if (hb.find()) {
                    s.body = "mssql".equals(db) && errEcho
                            ? "Conversion failed when converting the varchar value '"
                            + DeepTemplates.md5Hex(hb.group(1)).toUpperCase(Locale.ROOT) + "' to data type int."
                            : SYNTAX_ERROR;
                    return s;
                }
                Matcher tm = timeMatcher(v);
                if (tm.find()) {
                    s.body = NORMAL;
                    s.delayMs = Long.parseLong(tm.group(1)) * 1000L;
                    return s;
                }
                if (v.startsWith("1/**/and(select 1)>0")) {
                    s.body = NORMAL; // 合法的"真"表达式
                    return s;
                }
                if (v.startsWith("1/**/and/**/cast(md5('")) {
                    // cast(md5) 型在 xray 里是报错向量：cast 十六进制串必报错，报错文本带回 md5 标记
                    Matcher cm = CAST_MD5.matcher(v);
                    s.body = "mysql".equals(db) && errEcho && cm.matches()
                            ? "Truncated incorrect INTEGER value: '" + DeepTemplates.md5Hex(cm.group(1)) + "'"
                            : SYNTAX_ERROR;
                    return s;
                }
                s.body = SYNTAX_ERROR; // 随机串、引号类 payload 等
                return s;
            }
            // 4) 只回显输入 / 把输入当内容显示
            s.body = reflect ? page("value=" + v) : page(v);
            return s;
        }

        private Matcher timeMatcher(String v) {
            if ("mysql".equals(db)) {
                return MYSQL_SLEEP.matcher(v);
            }
            if ("mssql".equals(db)) {
                return MSSQL_DELAY.matcher(v);
            }
            if ("pg".equals(db)) {
                return PG_SLEEP.matcher(v);
            }
            return ORACLE_PIPE.matcher(v);
        }

        static int countChar(String s, char c) {
            int n = 0;
            for (int i = 0; i < s.length(); i++) {
                if (s.charAt(i) == c) {
                    n++;
                }
            }
            return n;
        }

        void run(int globalMode) {
            run(globalMode, -1, null);
        }

        void run(int globalMode, int override) {
            run(globalMode, override, null);
        }

        void run(int globalMode, int override, Set<String> onlyParams) {
            PluginState state;
            if (keepState && keptState != null) {
                state = keptState;
            } else {
                state = new PluginState();
                if (configure != null) {
                    configure.accept(state);
                }
                keptState = state;
            }
            state.detectMode = globalMode;
            sourceModel = new SourceTableModel();
            attackModel = new AttackTableModel();
            new Scanner(api.montoya, state, sourceModel, attackModel)
                    .scan(base(), override >= 0 ? Scanner.RIGHT_CLICK : "Repeater", override, onlyParams);
        }

        /** 每次请求到达服务端的时刻快照（发包限速用例看相邻间隔） */
        List<Long> sendTimes() {
            synchronized (sendAt) {
                return new ArrayList<Long>(sendAt);
            }
        }

        // ---- 统计 ----

        /** 逻辑发送记录（同一次发送的重试不重复计）：[参数名, 值] */
        List<String[]> logical() {
            List<String[]> out = new ArrayList<String[]>();
            synchronized (sent) {
                String[] prev = null;
                for (String[] s : sent) {
                    boolean retry = prev != null && prev[0] != null && prev[0].equals(s[0])
                            && prev[1] != null && prev[1].equals(s[1]);
                    if (!retry) {
                        out.add(s);
                    }
                    prev = s;
                }
            }
            return out;
        }

        int count(String name, String value) {
            int c = 0;
            for (String[] s : logical()) {
                if (name.equals(s[0]) && value.equals(s[1])) {
                    c++;
                }
            }
            return c;
        }

        /** 某参数（null 表示不限）发出的值里包含 needle 的次数 */
        int countContaining(String name, String needle) {
            int c = 0;
            for (String[] s : logical()) {
                if ((name == null || name.equals(s[0])) && s[1] != null && s[1].contains(needle)) {
                    c++;
                }
            }
            return c;
        }

        int countContaining(String needle) {
            return countContaining(null, needle);
        }

        /** 发出的值完整匹配正则的次数 */
        int countMatching(String regex) {
            return countMatching(null, regex);
        }

        /** 某参数（null 表示不限）发出的值完整匹配正则的次数 */
        int countMatching(String name, String regex) {
            int c = 0;
            for (String[] s : logical()) {
                if ((name == null || name.equals(s[0])) && s[1] != null && s[1].matches(regex)) {
                    c++;
                }
            }
            return c;
        }

        /** 某参数（JSON 用路径）的逻辑发送值列表（已去掉重试） */
        List<String> values(String name) {
            List<String> out = new ArrayList<String>();
            for (String[] s : logical()) {
                if (name.equals(s[0])) {
                    out.add(s[1]);
                }
            }
            return out;
        }

        int rows(String name) {
            return attackModel.rowsFor(name);
        }

        /** 攻击表里变化列包含 text 的行数 */
        int marks(String text) {
            int c = 0;
            for (LogEntry e : attackModel.rows()) {
                if (e.change != null && e.change.contains(text)) {
                    c++;
                }
            }
            return c;
        }

        /** 攻击表里变化列精确等于 text 的行数（区分 ✔ 和 ✔ ==> ?） */
        int marksExact(String text) {
            int c = 0;
            for (LogEntry e : attackModel.rows()) {
                if (text.equals(e.change)) {
                    c++;
                }
            }
            return c;
        }

        /** 攻击表里命中规则列包含 text 的行数 */
        int rules(String text) {
            int c = 0;
            for (LogEntry e : attackModel.rows()) {
                if (e.rule != null && e.rule.contains(text)) {
                    c++;
                }
            }
            return c;
        }

        String finalState() {
            if (!errors.isEmpty()) {
                return "假环境异常: " + errors.get(0);
            }
            if (!api.errors.isEmpty()) {
                return "插件报错: " + api.errors.get(0);
            }
            LogEntry e = sourceModel.get(0);
            String st = e == null ? "(无记录)" : e.state;
            return api.out.length() == 0 ? st : st + " | stdout: " + api.out.toString().replace('\n', ' ');
        }

        boolean noError() {
            String out = api.out.toString();
            return errors.isEmpty() && api.errors.isEmpty() && !out.contains("扫描异常")
                    && !out.contains("构造请求失败") && !out.contains("未预期");
        }
    }
}
