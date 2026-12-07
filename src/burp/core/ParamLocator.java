package burp.core;

import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.ContentType;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.util.JsonScanner;
import burp.util.Payloads;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 找出请求里所有可注入的参数位
 *
 *  - JSON 请求体：自己扫描（JsonScanner），嵌套、数组、同名键全部覆盖，
 *    不依赖 Burp 报出来的 JSON 参数名；自扫描失败时才退回用 Burp 的参数 + 偏移
 *  - URL / 表单参数：用 Burp 解析出的参数，按它给的值偏移定位
 *  - 偏移不合法的参数跳过，并写进 notes 输出到 Output 面板，不悄悄吞掉
 *  - Cookie 不测
 */
public final class ParamLocator {

    private ParamLocator() {
    }

    public static final class Result {
        public final List<ParamSlot> slots;
        /** 定位过程中跳过了什么 */
        public final List<String> notes;

        Result(List<ParamSlot> slots, List<String> notes) {
            this.slots = slots;
            this.notes = notes;
        }
    }

    public static Result locate(HttpRequest request) {
        List<String> notes = new ArrayList<String>();
        List<ParamSlot> out = new ArrayList<ParamSlot>();

        byte[] all;
        int bodyOffset;
        String contentType;
        boolean chunked;
        try {
            all = request.toByteArray().getBytes();
            bodyOffset = request.bodyOffset();
            contentType = lower(headerValue(request, "Content-Type"));
            chunked = lower(headerValue(request, "Transfer-Encoding")).contains("chunked");
        } catch (Exception e) {
            notes.add("读取请求失败，未测试: " + e);
            return new Result(out, notes);
        }
        if (bodyOffset < 0 || bodyOffset > all.length) {
            bodyOffset = all.length;
        }
        boolean hasBody = bodyOffset < all.length;
        boolean multipart = contentType.contains("multipart/");
        boolean formish = multipart || contentType.contains("x-www-form-urlencoded");

        List<ParsedHttpParameter> params = new ArrayList<ParsedHttpParameter>();
        try {
            List<ParsedHttpParameter> parsed = request.parameters();
            if (parsed != null) {
                params = parsed;
            }
        } catch (Exception e) {
            notes.add("Burp 解析参数失败: " + e);
        }

        // 1. URL 参数
        for (ParsedHttpParameter p : params) {
            if (type(p) == HttpParameterType.URL) {
                add(out, fromBurp(p, ParamSlot.URL, all, notes, false));
            }
        }

        // 2. JSON 请求体：自己扫描
        boolean jsonBySelf = false;
        if (hasBody && !chunked) {
            byte[] body = Arrays.copyOfRange(all, bodyOffset, all.length);
            boolean declared = contentType.contains("json") || declaresJson(request);
            // 没声明 JSON 但整个 body 就是一个合法 JSON 的（如 text/plain 传 JSON），也按 JSON 处理
            if ((declared || (!formish && looksJson(body)))) {
                List<JsonScanner.Leaf> leaves = JsonScanner.scan(body);
                if (leaves != null) {
                    for (JsonScanner.Leaf leaf : leaves) {
                        out.add(new ParamSlot(ParamSlot.JSON, leaf.path, leaf.text,
                                leaf.start + bodyOffset, leaf.end + bodyOffset, leaf.string, !leaf.string, false));
                    }
                    jsonBySelf = true;
                } else if (declared) {
                    notes.add("JSON 请求体不是合法 JSON，改用 Burp 识别出的 JSON 参数");
                }
            }
        } else if (hasBody) {
            notes.add("Transfer-Encoding: chunked 的请求体不做拼接，只测 URL 参数");
        }

        // 3. 表单参数；JSON 没能自扫描时用 Burp 的 JSON 参数兜底
        for (ParsedHttpParameter p : params) {
            HttpParameterType t = type(p);
            if (t == HttpParameterType.BODY) {
                if (!chunked) {
                    add(out, fromBurp(p, ParamSlot.BODY, all, notes, multipart));
                }
            } else if (t == HttpParameterType.JSON && !jsonBySelf && !chunked) {
                add(out, fromBurpJson(p, all, notes));
            }
        }

        // 4. 同类型同名参数按出现顺序编号
        Map<String, Integer> seen = new HashMap<String, Integer>();
        for (ParamSlot s : out) {
            String k = s.kind + "\u0000" + s.name;
            int n = seen.containsKey(k) ? seen.get(k) : 0;
            s.occurrence = n;
            seen.put(k, n + 1);
        }
        return new Result(out, notes);
    }

    private static void add(List<ParamSlot> out, ParamSlot slot) {
        if (slot != null) {
            out.add(slot);
        }
    }

    /** Burp 解析出的 URL / 表单参数 → 参数位 */
    private static ParamSlot fromBurp(ParsedHttpParameter p, int kind, byte[] all,
                                      List<String> notes, boolean raw) {
        String name = "?";
        try {
            name = p.name();
            int[] r = range(p, all, notes, name);
            if (r == null) {
                return null;
            }
            String value = raw
                    ? Payloads.utf8(Arrays.copyOfRange(all, r[0], r[1]))
                    : Payloads.utf8(Payloads.formDecode(all, r[0], r[1]));
            return new ParamSlot(kind, name, value, r[0], r[1], false, false, raw);
        } catch (Exception e) {
            notes.add("参数 " + name + " 定位失败，已跳过: " + e);
            return null;
        }
    }

    /** Burp 报出的 JSON 参数兜底：按值区间两端的字节判断是字符串还是数字 */
    private static ParamSlot fromBurpJson(ParsedHttpParameter p, byte[] all, List<String> notes) {
        String name = "?";
        try {
            name = p.name();
            int[] r = range(p, all, notes, name);
            if (r == null) {
                return null;
            }
            int s = r[0];
            int e = r[1];
            if (e - s >= 2 && (all[s] == '"' || all[s] == '\'') && all[e - 1] == all[s]) {
                // 区间含两侧引号：包成一个对象再扫一次，借用 JsonScanner 的解码
                ByteArrayOutputStream wrap = new ByteArrayOutputStream(e - s + 8);
                wrap.write('{');
                wrap.write('"');
                wrap.write('k');
                wrap.write('"');
                wrap.write(':');
                wrap.write(all, s, e - s);
                wrap.write('}');
                List<JsonScanner.Leaf> leaves = JsonScanner.scan(wrap.toByteArray());
                String text = leaves == null || leaves.isEmpty() ? "" : leaves.get(0).text;
                return new ParamSlot(ParamSlot.JSON, name, text, s, e, true, false, false);
            }
            boolean number = e > s;
            for (int k = s; k < e; k++) {
                char c = (char) (all[k] & 0xff);
                if (!(c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E' || (c >= '0' && c <= '9'))) {
                    number = false;
                    break;
                }
            }
            if (!number) {
                return null; // true/false/null、对象、数组：不可注入
            }
            return new ParamSlot(ParamSlot.JSON, name, new String(all, s, e - s, StandardCharsets.ISO_8859_1),
                    s, e, false, true, false);
        } catch (Exception e) {
            notes.add("JSON 参数 " + name + " 定位失败，已跳过: " + e);
            return null;
        }
    }

    /** 取值区间并校验；不合法返回 null 并记一条 note */
    private static int[] range(ParsedHttpParameter p, byte[] all, List<String> notes, String name) {
        Range r = p.valueOffsets();
        if (r == null) {
            notes.add("参数 " + name + " 没有值偏移，已跳过");
            return null;
        }
        int s = r.startIndexInclusive();
        int e = r.endIndexExclusive();
        if (s < 0 || e < s || e > all.length) {
            notes.add("参数 " + name + " 的值偏移超出请求范围，已跳过");
            return null;
        }
        return new int[]{s, e};
    }

    private static HttpParameterType type(ParsedHttpParameter p) {
        try {
            HttpParameterType t = p.type();
            return t == null ? HttpParameterType.XML : t;
        } catch (Exception e) {
            return HttpParameterType.XML;
        }
    }

    private static boolean declaresJson(HttpRequest request) {
        try {
            return request.contentType() == ContentType.JSON;
        } catch (Exception e) {
            return false;
        }
    }

    private static String headerValue(HttpRequest request, String name) {
        try {
            String v = request.headerValue(name);
            return v == null ? "" : v;
        } catch (Exception e) {
            return "";
        }
    }

    private static boolean looksJson(byte[] body) {
        for (byte x : body) {
            int c = x & 0xff;
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                continue;
            }
            return c == '{' || c == '[';
        }
        return false;
    }

    private static String lower(String s) {
        return s == null ? "" : s.toLowerCase(Locale.ROOT);
    }
}
