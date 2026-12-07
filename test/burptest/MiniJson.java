package burptest;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 测试用的独立 JSON 解析器（标准 JSON，严格：不接受尾逗号、单引号、未加引号的键）
 * 用来核对插件发出去的请求体仍是合法 JSON、且只改动了目标值——不借用插件自己的 JsonScanner。
 *
 * 叶子路径写法：a.b / list[0].id / [0].id / m[1][0]；同名键重复出现时，第 2 个起路径后面加 #序号（id、id#1）。
 */
final class MiniJson {

    static final class Bad extends RuntimeException {
        Bad(String msg) {
            super(msg);
        }
    }

    /** 类型：obj / arr / str / num / lit */
    static final class Node {
        final String type;
        /** str：解码后的文本；num / lit：原文 */
        final String text;
        final List<String> keys = new ArrayList<String>();
        final List<Node> items = new ArrayList<Node>();

        Node(String type, String text) {
            this.type = type;
            this.text = text;
        }

        boolean isLeaf() {
            return type.equals("str") || type.equals("num");
        }
    }

    private final String s;
    private int i;

    private MiniJson(String s) {
        this.s = s;
    }

    static Node parse(String json) {
        MiniJson p = new MiniJson(json);
        p.ws();
        Node n = p.value(0);
        p.ws();
        if (p.i != json.length()) {
            throw new Bad("末尾有多余内容，位置 " + p.i);
        }
        return n;
    }

    private Node value(int depth) {
        if (depth > 200) {
            throw new Bad("嵌套过深");
        }
        char c = peek();
        if (c == '{') {
            return object(depth);
        }
        if (c == '[') {
            return array(depth);
        }
        if (c == '"') {
            return new Node("str", string());
        }
        int start = i;
        while (i < s.length() && " \t\r\n,}]".indexOf(s.charAt(i)) < 0) {
            i++;
        }
        String raw = s.substring(start, i);
        if (raw.equals("true") || raw.equals("false") || raw.equals("null")) {
            return new Node("lit", raw);
        }
        if (!raw.isEmpty() && raw.matches("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?")) {
            return new Node("num", raw);
        }
        throw new Bad("非法的值 '" + raw + "'，位置 " + start);
    }

    private Node object(int depth) {
        Node n = new Node("obj", null);
        i++;
        ws();
        if (peek() == '}') {
            i++;
            return n;
        }
        while (true) {
            ws();
            if (peek() != '"') {
                throw new Bad("键必须是字符串，位置 " + i);
            }
            String key = string();
            ws();
            if (peek() != ':') {
                throw new Bad("缺少冒号，位置 " + i);
            }
            i++;
            ws();
            n.keys.add(key);
            n.items.add(value(depth + 1));
            ws();
            char c = peek();
            if (c == ',') {
                i++;
                continue;
            }
            if (c == '}') {
                i++;
                return n;
            }
            throw new Bad("缺少逗号或右花括号，位置 " + i);
        }
    }

    private Node array(int depth) {
        Node n = new Node("arr", null);
        i++;
        ws();
        if (peek() == ']') {
            i++;
            return n;
        }
        while (true) {
            ws();
            n.items.add(value(depth + 1));
            ws();
            char c = peek();
            if (c == ',') {
                i++;
                continue;
            }
            if (c == ']') {
                i++;
                return n;
            }
            throw new Bad("缺少逗号或右方括号，位置 " + i);
        }
    }

    private String string() {
        i++; // 开引号
        StringBuilder sb = new StringBuilder();
        while (true) {
            if (i >= s.length()) {
                throw new Bad("字符串没有闭合");
            }
            char c = s.charAt(i++);
            if (c == '"') {
                return sb.toString();
            }
            if (c < 0x20) {
                throw new Bad("字符串里有未转义的控制字符");
            }
            if (c != '\\') {
                sb.append(c);
                continue;
            }
            if (i >= s.length()) {
                throw new Bad("转义不完整");
            }
            char e = s.charAt(i++);
            switch (e) {
                case '"': sb.append('"'); break;
                case '\\': sb.append('\\'); break;
                case '/': sb.append('/'); break;
                case 'b': sb.append('\b'); break;
                case 'f': sb.append('\f'); break;
                case 'n': sb.append('\n'); break;
                case 'r': sb.append('\r'); break;
                case 't': sb.append('\t'); break;
                case 'u':
                    if (i + 4 > s.length() || !s.substring(i, i + 4).matches("[0-9a-fA-F]{4}")) {
                        throw new Bad("非法的 \\u 转义");
                    }
                    sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                    i += 4;
                    break;
                default: throw new Bad("非法转义 \\" + e);
            }
        }
    }

    private char peek() {
        if (i >= s.length()) {
            throw new Bad("意外结束");
        }
        return s.charAt(i);
    }

    private void ws() {
        while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) {
            i++;
        }
    }

    // ------------------------------------------------------------------
    // 叶子：路径与值
    // ------------------------------------------------------------------

    /** 按文档顺序列出全部叶子路径 */
    static List<String> leafPaths(Node n) {
        List<String> paths = new ArrayList<String>();
        walk(n, "", paths, new ArrayList<String>());
        return paths;
    }

    /** 按文档顺序列出全部叶子的值，顺序与 leafPaths 一致 */
    static List<String> leafTexts(Node n) {
        List<String> texts = new ArrayList<String>();
        walk(n, "", new ArrayList<String>(), texts);
        return texts;
    }

    /** 按路径取叶子的值；路径不存在抛 Bad */
    static String valueAt(Node root, String path) {
        int index = leafPaths(root).indexOf(path);
        if (index < 0) {
            throw new Bad("没有叶子 " + path);
        }
        return leafTexts(root).get(index);
    }

    /** 按文档顺序的第一个叶子路径；没有叶子返回 null */
    static String firstLeafPath(Node n) {
        List<String> all = leafPaths(n);
        return all.isEmpty() ? null : all.get(0);
    }

    private static void walk(Node n, String path, List<String> paths, List<String> texts) {
        if (n.isLeaf()) {
            paths.add(path);
            texts.add(n.text);
            return;
        }
        if (n.type.equals("obj")) {
            Map<String, Integer> seen = new HashMap<String, Integer>();
            for (int k = 0; k < n.items.size(); k++) {
                String p = path.isEmpty() ? n.keys.get(k) : path + "." + n.keys.get(k);
                int occ = seen.containsKey(p) ? seen.get(p) : 0;
                seen.put(p, occ + 1);
                walk(n.items.get(k), occ == 0 ? p : p + "#" + occ, paths, texts);
            }
        } else if (n.type.equals("arr")) {
            for (int k = 0; k < n.items.size(); k++) {
                walk(n.items.get(k), path + "[" + k + "]", paths, texts);
            }
        }
    }

    // ------------------------------------------------------------------
    // 比较两棵树
    // ------------------------------------------------------------------

    /**
     * 找出 a、b 之间唯一不同的叶子路径；没有差异返回 null。
     * 不是恰好一个差异、或结构变了（键、数组长度）时抛 Bad。
     */
    static String changedLeaf(Node a, Node b) {
        List<String> changed = new ArrayList<String>();
        diff(a, b, "", changed);
        if (changed.size() > 1) {
            throw new Bad("改动了多处: " + changed);
        }
        return changed.isEmpty() ? null : changed.get(0);
    }

    private static void diff(Node a, Node b, String path, List<String> changed) {
        if (!a.type.equals(b.type)) {
            changed.add(path);
            return;
        }
        if (a.type.equals("obj")) {
            if (a.keys.size() != b.keys.size()) {
                throw new Bad(path + "：对象的键数量变了");
            }
            Map<String, Integer> seen = new HashMap<String, Integer>();
            for (int k = 0; k < a.keys.size(); k++) {
                if (!a.keys.get(k).equals(b.keys.get(k))) {
                    throw new Bad(path + "：对象的键变了");
                }
                String p = path.isEmpty() ? a.keys.get(k) : path + "." + a.keys.get(k);
                int occ = seen.containsKey(p) ? seen.get(p) : 0;
                seen.put(p, occ + 1);
                diff(a.items.get(k), b.items.get(k), occ == 0 ? p : p + "#" + occ, changed);
            }
        } else if (a.type.equals("arr")) {
            if (a.items.size() != b.items.size()) {
                throw new Bad(path + "：数组长度变了");
            }
            for (int k = 0; k < a.items.size(); k++) {
                diff(a.items.get(k), b.items.get(k), path + "[" + k + "]", changed);
            }
        } else if (!a.text.equals(b.text)) {
            changed.add(path);
        }
    }
}
