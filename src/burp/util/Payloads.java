package burp.util;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * payload 的文本写法与实际发出字节之间的转换
 *
 * payload 统一按 URL 表单的写法书写：
 *  - + 表示空格
 *  - %XX 表示一个原始字节（如宽字节探针 %DF' 里的 0xDF）
 *  - 其余字符就是它本身
 * 发往不同位置时再各自编码，保证服务器最终拿到的都是同一个 payload：
 *  - URL / 表单参数：百分号编码，只保留值里安全出现的字符
 *  - JSON 字符串值：JSON 转义（引号、反斜杠、控制字符）
 *  - multipart 表单字段：原始字节
 *
 * 本类不依赖 Burp 接口，可单独自测。
 */
public final class Payloads {

    private Payloads() {
    }

    private static final char[] HEX = "0123456789ABCDEF".toCharArray();

    /** URL / 表单参数值里可以不编码的字节：未保留字符 + 值里安全出现的子分隔符 */
    private static final boolean[] SAFE = new boolean[128];

    static {
        // 不含 & = + % # ? 空格：这些会破坏参数结构；也不含分号，部分解析器把 ; 当分隔符
        for (char c : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~!$'()*/,:@".toCharArray()) {
            SAFE[c] = true;
        }
    }

    /** payload 文本 → 服务器实际收到的字节（+ 为空格，%XX 为原始字节，其余按 UTF-8） */
    public static byte[] toBytes(String text) {
        int n = text.length();
        ByteArrayOutputStream out = new ByteArrayOutputStream(n + 16);
        StringBuilder plain = new StringBuilder();
        for (int i = 0; i < n; i++) {
            char c = text.charAt(i);
            if (c == '+') {
                flushPlain(plain, out);
                out.write(' ');
            } else if (c == '%' && i + 2 < n && hexDigit(text.charAt(i + 1)) >= 0 && hexDigit(text.charAt(i + 2)) >= 0) {
                flushPlain(plain, out);
                out.write((hexDigit(text.charAt(i + 1)) << 4) | hexDigit(text.charAt(i + 2)));
                i += 2;
            } else {
                plain.append(c);
            }
        }
        flushPlain(plain, out);
        return out.toByteArray();
    }

    /** payload 文本 → 服务器实际收到的文本（用于抹掉页面回显） */
    public static String toText(String text) {
        return new String(toBytes(text), StandardCharsets.UTF_8);
    }

    /**
     * payload 文本 → 列表显示用的文本：+ 为空格、%XX 还原成字节；
     * 正文照常按 UTF-8 解码，无法解码的落单高位字节（如宽字节探针 %DF）保持 %DF 原样，不显示成乱码
     */
    public static String toDisplayText(String text) {
        byte[] raw = toBytes(text);
        StringBuilder sb = new StringBuilder(raw.length + 8);
        int i = 0;
        while (i < raw.length) {
            int len = utf8Len(raw, i);
            if (len > 0) {
                sb.append(new String(raw, i, len, StandardCharsets.UTF_8));
                i += len;
            } else if (raw[i] >= 0x20 && raw[i] < 0x7F) {
                sb.append((char) raw[i]);
                i++;
            } else {
                sb.append('%').append(HEX[(raw[i] & 0xff) >>> 4]).append(HEX[raw[i] & 15]);
                i++;
            }
        }
        return sb.toString();
    }

    /** 百分号编码：URL / 表单参数值 */
    public static byte[] formEncode(byte[] logical) {
        StringBuilder sb = new StringBuilder(logical.length + 16);
        for (byte x : logical) {
            int c = x & 0xff;
            if (c == ' ') {
                sb.append('+');
            } else if (c < 128 && SAFE[c]) {
                sb.append((char) c);
            } else {
                sb.append('%').append(HEX[c >>> 4]).append(HEX[c & 15]);
            }
        }
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    /**
     * JSON 字符串内部转义：引号、反斜杠、控制字符。
     * 合法的 UTF-8 多字节序列（如宽字节探针里的汉字）原样写入；落单的高位字节（如 %DF 还原出的 0xDF）
     * 写成 u00XX 形式的 JSON 转义——否则整个请求体不是合法 UTF-8，严格的服务端会拒掉整个请求。
     */
    public static byte[] jsonEncode(byte[] logical) {
        return jsonEncode(logical, '"');
    }

    /**
     * 同上，引号字符由调用方指定：值是单引号字符串（宽松写法）时，要转义的是 ' 而不是 "
     * @param quote 值两侧的引号字符
     */
    public static byte[] jsonEncode(byte[] logical, char quote) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(logical.length + 8);
        for (int i = 0; i < logical.length; i++) {
            int c = logical[i] & 0xff;
            if (c == quote) {
                out.write('\\');
                out.write(quote);
                continue;
            }
            switch (c) {
                case '\\': out.write('\\'); out.write('\\'); break;
                case '\b': out.write('\\'); out.write('b'); break;
                case '\f': out.write('\\'); out.write('f'); break;
                case '\n': out.write('\\'); out.write('n'); break;
                case '\r': out.write('\\'); out.write('r'); break;
                case '\t': out.write('\\'); out.write('t'); break;
                default:
                    if (c < 0x20 || c >= 0x80 && utf8Len(logical, i) == 0) {
                        out.write('\\'); out.write('u'); out.write('0'); out.write('0');
                        out.write(HEX[c >>> 4]); out.write(HEX[c & 15]);
                    } else if (c >= 0x80) {
                        int len = utf8Len(logical, i);
                        out.write(logical, i, len);
                        i += len - 1;
                    } else {
                        out.write(c);
                    }
            }
        }
        return out.toByteArray();
    }

    /** 从 from 开始是否是一个合法的 UTF-8 多字节序列，是则返回长度，否则 0 */
    private static int utf8Len(byte[] b, int from) {
        int n = b.length;
        int c0 = b[from] & 0xff;
        int len;
        int minCp;
        if ((c0 & 0xE0) == 0xC0) {
            len = 2;
            minCp = 0x80;
        } else if ((c0 & 0xF0) == 0xE0) {
            len = 3;
            minCp = 0x800;
        } else if ((c0 & 0xF8) == 0xF0) {
            len = 4;
            minCp = 0x10000;
        } else {
            return 0;
        }
        if (from + len > n) {
            return 0;
        }
        for (int k = 1; k < len; k++) {
            if ((b[from + k] & 0xC0) != 0x80) {
                return 0;
            }
        }
        int cp = c0 & (0xFF >> (len + 1));
        for (int k = 1; k < len; k++) {
            cp = (cp << 6) | (b[from + k] & 0x3F);
        }
        return cp >= minCp && cp <= 0x10FFFF ? len : 0;
    }

    /** 百分号解码 + 加号还原成空格 */
    public static byte[] formDecode(byte[] raw, int from, int to) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(to - from);
        for (int i = from; i < to; i++) {
            int c = raw[i] & 0xff;
            if (c == '+') {
                out.write(' ');
            } else if (c == '%' && i + 2 < to && hexDigit((char) (raw[i + 1] & 0xff)) >= 0
                    && hexDigit((char) (raw[i + 2] & 0xff)) >= 0) {
                out.write((hexDigit((char) (raw[i + 1] & 0xff)) << 4) | hexDigit((char) (raw[i + 2] & 0xff)));
                i += 2;
            } else {
                out.write(c);
            }
        }
        return out.toByteArray();
    }

    /** 按 UTF-8 解码，非法序列替换成 U+FFFD */
    public static String utf8(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static void flushPlain(StringBuilder plain, ByteArrayOutputStream out) {
        if (plain.length() > 0) {
            byte[] b = plain.toString().getBytes(StandardCharsets.UTF_8);
            out.write(b, 0, b.length);
            plain.setLength(0);
        }
    }

    private static int hexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }
}
