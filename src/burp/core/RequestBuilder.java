package burp.core;

import burp.util.Payloads;

import java.nio.charset.StandardCharsets;

/**
 * 在原始请求字节上对某个参数位做单点追加 / 整体替换
 *
 * 只动值所在的那几个字节，其余内容（其它参数、顺序、空格、编码）原样保留。
 * 改动落在请求体里时顺手把 Content-Length 改成新的长度。
 *
 * 本类不依赖 Burp 接口，可单独自测。
 */
public final class RequestBuilder {

    private RequestBuilder() {
    }

    private static final byte[] CONTENT_LENGTH = "content-length:".getBytes(StandardCharsets.ISO_8859_1);

    /**
     * 在参数值后面追加 payload
     * @param bodyOffset 请求体在 request 里的起始位置
     */
    public static byte[] append(byte[] request, int bodyOffset, ParamSlot slot, String payloadText) {
        byte[] wire = wire(slot, payloadText, quoteOf(request, slot));
        boolean inBody = slot.start >= bodyOffset;
        if (slot.isJson() && slot.quoted) {
            // 字符串值：插到闭引号之前
            return splice(request, slot.end - 1, slot.end - 1, wire, inBody);
        }
        if (slot.isJson() && slot.numeric) {
            // 数字值：先改成带引号的字符串再追加，保证仍是合法 JSON
            byte[] out = new byte[wire.length + (slot.end - slot.start) + 2];
            int n = 0;
            out[n++] = '"';
            System.arraycopy(request, slot.start, out, n, slot.end - slot.start);
            n += slot.end - slot.start;
            System.arraycopy(wire, 0, out, n, wire.length);
            out[out.length - 1] = '"';
            return splice(request, slot.start, slot.end, out, inBody);
        }
        return splice(request, slot.end, slot.end, wire, inBody);
    }

    /** 把参数值整体换成 newValue */
    public static byte[] replace(byte[] request, int bodyOffset, ParamSlot slot, String newValue) {
        byte[] wire = wire(slot, newValue, quoteOf(request, slot));
        boolean inBody = slot.start >= bodyOffset;
        if (slot.isJson() && slot.quoted) {
            // 字符串值：只换引号内部
            return splice(request, slot.start + 1, slot.end - 1, wire, inBody);
        }
        if (slot.isJson() && slot.numeric) {
            byte[] out = new byte[wire.length + 2];
            out[0] = '"';
            System.arraycopy(wire, 0, out, 1, wire.length);
            out[out.length - 1] = '"';
            return splice(request, slot.start, slot.end, out, inBody);
        }
        return splice(request, slot.start, slot.end, wire, inBody);
    }

    /** JSON 字符串值两侧的引号字符（闭引号就在区间末尾）；其余情况按双引号算 */
    private static char quoteOf(byte[] request, ParamSlot slot) {
        return slot.isJson() && slot.quoted ? (char) (request[slot.end - 1] & 0xff) : '"';
    }

    /** payload 文本按参数所在位置编码成要写进请求的字节 */
    private static byte[] wire(ParamSlot slot, String text, char quote) {
        byte[] logical = Payloads.toBytes(text);
        if (slot.isJson()) {
            return Payloads.jsonEncode(logical, quote);
        }
        if (slot.raw) {
            return logical;
        }
        return Payloads.formEncode(logical);
    }

    /** 把 request[from, to) 换成 insert */
    private static byte[] splice(byte[] request, int from, int to, byte[] insert, boolean inBody) {
        byte[] out = new byte[request.length - (to - from) + insert.length];
        System.arraycopy(request, 0, out, 0, from);
        System.arraycopy(insert, 0, out, from, insert.length);
        System.arraycopy(request, to, out, from + insert.length, request.length - to);
        return inBody ? fixContentLength(out) : out;
    }

    // ------------------------------------------------------------------
    // Content-Length
    // ------------------------------------------------------------------

    /** 请求体在整条请求里的起始位置（空行之后）；找不到空行返回 -1 */
    public static int headerEnd(byte[] request) {
        for (int i = 0; i < request.length; i++) {
            if (request[i] != '\n') {
                continue;
            }
            if (i + 1 < request.length && request[i + 1] == '\n') {
                return i + 2; // LF LF
            }
            if (i + 2 < request.length && request[i + 1] == '\r' && request[i + 2] == '\n') {
                return i + 3; // (CR)LF CR LF
            }
        }
        return -1;
    }

    /**
     * 把 Content-Length 改成当前请求体长度；原来没有这一行就补一行。
     * 找不到头部结束位置时原样返回。
     */
    public static byte[] fixContentLength(byte[] request) {
        int headerEnd = headerEnd(request);
        if (headerEnd < 0) {
            return request;
        }
        int bodyLen = request.length - headerEnd;
        byte[] digits = String.valueOf(bodyLen).getBytes(StandardCharsets.ISO_8859_1);

        int lineStart = 0;
        while (lineStart < headerEnd) {
            int nl = -1;
            for (int i = lineStart; i < headerEnd; i++) {
                if (request[i] == '\n') {
                    nl = i;
                    break;
                }
            }
            int lineEnd = nl < 0 ? headerEnd : nl;
            int contentEnd = lineEnd > lineStart && request[lineEnd - 1] == '\r' ? lineEnd - 1 : lineEnd;
            if (startsWithIgnoreCase(request, lineStart, contentEnd, CONTENT_LENGTH)) {
                int v = lineStart + CONTENT_LENGTH.length;
                while (v < contentEnd && request[v] == ' ') {
                    v++;
                }
                int digitsEnd = v;
                while (digitsEnd < contentEnd && request[digitsEnd] >= '0' && request[digitsEnd] <= '9') {
                    digitsEnd++;
                }
                byte[] out = new byte[request.length - (digitsEnd - v) + digits.length];
                System.arraycopy(request, 0, out, 0, v);
                System.arraycopy(digits, 0, out, v, digits.length);
                System.arraycopy(request, digitsEnd, out, v + digits.length, request.length - digitsEnd);
                return out;
            }
            if (nl < 0) {
                break;
            }
            lineStart = nl + 1;
        }

        // 没有 Content-Length：在头部末尾（空行之前）补一行
        boolean crlf = request[headerEnd - 1] == '\n' && request[headerEnd - 2] == '\r';
        int insertAt = headerEnd - (crlf ? 2 : 1);
        byte[] line = ("Content-Length: " + bodyLen + (crlf ? "\r\n" : "\n")).getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = new byte[request.length + line.length];
        System.arraycopy(request, 0, out, 0, insertAt);
        System.arraycopy(line, 0, out, insertAt, line.length);
        System.arraycopy(request, insertAt, out, insertAt + line.length, request.length - insertAt);
        return out;
    }

    private static boolean startsWithIgnoreCase(byte[] b, int from, int to, byte[] prefix) {
        if (to - from < prefix.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            char c = (char) (b[from + i] & 0xff);
            if (c >= 'A' && c <= 'Z') {
                c = (char) (c + 32);
            }
            if (c != (char) prefix[i]) {
                return false;
            }
        }
        return true;
    }
}
