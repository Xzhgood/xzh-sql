package burp.util;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * JSON 叶子值扫描（按字节递归下降，不依赖任何 JSON 库，也不依赖 Burp 的参数解析）
 *
 * Burp 对嵌套 JSON 的参数解析不可靠、命名规则也没有文档，所以 JSON 请求由这里自己扫：
 * 找出每一个字符串值和数字值在字节里的精确位置，调用方直接在原字节上拼接。
 *  - 对象、数组、true/false/null 不是可注入的叶子，只往下钻
 *  - 同名键各算一个叶子，按出现顺序编号
 *  - 路径作为显示名：user.name、list[0].id；根数组元素是 [0]、[1]
 *  - 兼容常见的服务端宽松写法：单引号字符串、尾逗号、开头的 BOM（Newtonsoft、Gson 默认都接受）
 *
 * 本类不依赖 Burp 接口，可单独自测。
 */
public final class JsonScanner {

    private static final int MAX_DEPTH = 128;
    private static final int MAX_BODY = 5 * 1024 * 1024;

    /** 一个可注入的叶子值 */
    public static final class Leaf {
        /** 显示名，如 user.name、list[0].id */
        public final String path;
        /** 解码后的值（字符串值已去引号并解转义；数字为原文） */
        public final String text;
        /** 值在 JSON 字节里的区间 [start, end)；字符串值含两侧引号 */
        public final int start;
        public final int end;
        /** true：字符串值；false：数字 */
        public final boolean string;
        /** 字符串值的引号字符（" 或 '）；数字为 0 */
        public final char quote;

        Leaf(String path, String text, int start, int end, boolean string, char quote) {
            this.path = path;
            this.text = text;
            this.start = start;
            this.end = end;
            this.string = string;
            this.quote = quote;
        }
    }

    private final byte[] b;
    private int i;
    private final List<Leaf> leaves = new ArrayList<Leaf>();

    private JsonScanner(byte[] b) {
        this.b = b;
    }

    /**
     * 扫描一段 JSON
     * @return 全部叶子值，按出现顺序；不是合法 JSON（或根不是对象/数组）返回 null
     */
    public static List<Leaf> scan(byte[] json) {
        if (json == null || json.length == 0 || json.length > MAX_BODY) {
            return null;
        }
        JsonScanner s = new JsonScanner(json);
        s.ws();
        if (s.i + 2 < json.length && (json[s.i] & 0xff) == 0xEF && (json[s.i + 1] & 0xff) == 0xBB
                && (json[s.i + 2] & 0xff) == 0xBF) {
            s.i += 3; // 开头的 UTF-8 BOM
            s.ws();
        }
        if (s.i >= json.length || (s.peek() != '{' && s.peek() != '[')) {
            return null; // 根必须是对象或数组
        }
        if (!s.value(0, "")) {
            return null;
        }
        s.ws();
        return s.i == json.length ? s.leaves : null;
    }

    // ------------------------------------------------------------------
    // 递归下降
    // ------------------------------------------------------------------

    private boolean value(int depth, String path) {
        if (depth > MAX_DEPTH) {
            return false;
        }
        char c = peek();
        if (c == '{') {
            return object(depth, path);
        }
        if (c == '[') {
            return array(depth, path);
        }
        if (c == '"' || c == '\'') {
            int s = i;
            if (!string()) {
                return false;
            }
            leaves.add(new Leaf(path, decode(s + 1, i - 1), s, i, true, c));
            return true;
        }
        return literal(path);
    }

    private boolean object(int depth, String path) {
        i++; // {
        ws();
        if (peek() == '}') {
            i++;
            return true;
        }
        while (true) {
            ws();
            if (peek() != '"' && peek() != '\'') {
                return false; // 键必须是字符串
            }
            int keyStart = i;
            if (!string()) {
                return false;
            }
            String key = decode(keyStart + 1, i - 1);
            ws();
            if (peek() != ':') {
                return false;
            }
            i++;
            ws();
            if (!value(depth + 1, path.isEmpty() ? key : path + "." + key)) {
                return false;
            }
            ws();
            char c = peek();
            if (c == ',') {
                i++;
                ws();
                if (peek() == '}') { // 尾逗号
                    i++;
                    return true;
                }
                continue;
            }
            if (c == '}') {
                i++;
                return true;
            }
            return false;
        }
    }

    private boolean array(int depth, String path) {
        i++; // [
        ws();
        if (peek() == ']') {
            i++;
            return true;
        }
        int n = 0;
        while (true) {
            ws();
            if (!value(depth + 1, path + "[" + n + "]")) {
                return false;
            }
            n++;
            ws();
            char c = peek();
            if (c == ',') {
                i++;
                ws();
                if (peek() == ']') { // 尾逗号
                    i++;
                    return true;
                }
                continue;
            }
            if (c == ']') {
                i++;
                return true;
            }
            return false;
        }
    }

    /** 数字或 true/false/null：数字记为叶子，其余只跳过 */
    private boolean literal(String path) {
        int s = i;
        char c = peek();
        if (c == 't' || c == 'f' || c == 'n') {
            while (i < b.length && isIdent(b[i])) {
                i++;
            }
            String w = new String(b, s, i - s, StandardCharsets.ISO_8859_1);
            return w.equals("true") || w.equals("false") || w.equals("null");
        }
        if (c == '-') {
            i++;
        }
        if (!digit(peek())) {
            return false;
        }
        while (digit(peek())) {
            i++;
        }
        if (peek() == '.') {
            i++;
            if (!digit(peek())) {
                return false;
            }
            while (digit(peek())) {
                i++;
            }
        }
        if (peek() == 'e' || peek() == 'E') {
            i++;
            if (peek() == '+' || peek() == '-') {
                i++;
            }
            if (!digit(peek())) {
                return false;
            }
            while (digit(peek())) {
                i++;
            }
        }
        leaves.add(new Leaf(path, new String(b, s, i - s, StandardCharsets.ISO_8859_1), s, i, false, (char) 0));
        return true;
    }

    /** 从开引号扫到同一个引号字符的闭引号 */
    private boolean string() {
        int quote = b[i] & 0xff; // 开引号：" 或 '
        i++;
        while (i < b.length) {
            int c = b[i] & 0xff;
            if (c == '\\') {
                if (i + 1 >= b.length) {
                    return false;
                }
                int e = b[i + 1] & 0xff;
                if (e == 'u') {
                    if (i + 5 >= b.length || !hex(b[i + 2]) || !hex(b[i + 3]) || !hex(b[i + 4]) || !hex(b[i + 5])) {
                        return false;
                    }
                    i += 6;
                } else if (e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't'
                        || e == '\'') {
                    i += 2;
                } else {
                    return false;
                }
                continue;
            }
            if (c == quote) {
                i++;
                return true;
            }
            i++; // 其它字节（含非 ASCII、控制字符）原样接受
        }
        return false;
    }

    // ------------------------------------------------------------------
    // 工具
    // ------------------------------------------------------------------

    private char peek() {
        return i < b.length ? (char) (b[i] & 0xff) : '\0';
    }

    private void ws() {
        while (i < b.length) {
            int c = b[i] & 0xff;
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                i++;
            } else {
                return;
            }
        }
    }

    private static boolean digit(char c) {
        return c >= '0' && c <= '9';
    }

    private static boolean hex(int c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static boolean isIdent(byte c) {
        return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    /** 解码字符串内容：转义还原，非转义部分按 UTF-8 解码 */
    private String decode(int from, int to) {
        if (to <= from) {
            return "";
        }
        StringBuilder sb = new StringBuilder(to - from);
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        for (int k = from; k < to; k++) {
            int c = b[k] & 0xff;
            if (c != '\\') {
                raw.write(c);
                continue;
            }
            flush(raw, sb);
            k++;
            if (k >= to) {
                break;
            }
            int e = b[k] & 0xff;
            switch (e) {
                case 'b': sb.append('\b'); break;
                case 'f': sb.append('\f'); break;
                case 'n': sb.append('\n'); break;
                case 'r': sb.append('\r'); break;
                case 't': sb.append('\t'); break;
                case 'u':
                    if (k + 4 < to && hex(b[k + 1]) && hex(b[k + 2]) && hex(b[k + 3]) && hex(b[k + 4])) {
                        sb.append((char) (Integer.parseInt(new String(b, k + 1, 4, StandardCharsets.ISO_8859_1), 16)));
                        k += 4;
                    } else {
                        sb.append('u');
                    }
                    break;
                default: sb.append((char) e); break; // \" \\ \/ 及其它
            }
        }
        flush(raw, sb);
        return sb.toString();
    }

    private static void flush(ByteArrayOutputStream raw, StringBuilder sb) {
        if (raw.size() > 0) {
            sb.append(new String(raw.toByteArray(), StandardCharsets.UTF_8));
            raw.reset();
        }
    }
}
