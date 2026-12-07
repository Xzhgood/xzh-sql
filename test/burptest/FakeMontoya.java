package burptest;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.Range;
import burp.api.montoya.core.Registration;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.ContentType;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.Preferences;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.InvocationType;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.JPanel;
import java.io.OutputStream;
import java.io.PrintStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 伪造的 Montoya API（测试用）
 *
 * Montoya 的数据类型全是接口，静态工厂（HttpRequest.httpRequest 等）都走 ObjectFactoryLocator.FACTORY，
 * 所以只要装上一个假的工厂 + 假的 MontoyaApi，插件代码就能原样跑起来。
 *
 * 这里对"Burp 会怎么解析请求"做的是保守模拟：
 *  - URL / 表单参数按 & = 切分，带精确的值偏移；Cookie 也报出来（插件应该不测）
 *  - JSON 参数默认不报（模拟 Burp 对嵌套 JSON 不报参数的情况）；需要时可以打开，只报扁平对象的键
 *  - 任何没预料到的调用都会抛 AssertionError，避免假环境悄悄返回 null 把问题盖住
 */
final class FakeMontoya {

    private FakeMontoya() {
    }

    static final java.nio.charset.Charset UTF8 = StandardCharsets.UTF_8;

    interface H {
        Object invoke(Method m, Object[] a) throws Throwable;
    }

    @SuppressWarnings("unchecked")
    static <T> T proxy(Class<?>[] ifaces, H h) {
        InvocationHandler handler = (p, m, a) -> {
            if (m.getDeclaringClass() == Object.class) {
                switch (m.getName()) {
                    case "equals":
                        return p == a[0];
                    case "hashCode":
                        return System.identityHashCode(p);
                    default:
                        return "fake-" + m.getDeclaringClass().getSimpleName();
                }
            }
            return h.invoke(m, a);
        };
        return (T) Proxy.newProxyInstance(FakeMontoya.class.getClassLoader(), ifaces, handler);
    }

    static <T> T proxy(Class<T> iface, H h) {
        return proxy(new Class<?>[]{iface}, h);
    }

    static AssertionError unexpected(String where, String what) {
        return new AssertionError("未预期调用 " + what);
    }

    static AssertionError unexpected(String where, Method m) {
        return new AssertionError("未预期调用 " + where + "." + m.getName());
    }

    static String iso(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    // ------------------------------------------------------------------
    // 基础对象
    // ------------------------------------------------------------------

    static ByteArray byteArray(byte[] b) {
        return proxy(ByteArray.class, (m, a) -> {
            switch (m.getName()) {
                case "getBytes":
                    return b.clone();
                case "length":
                    return b.length;
                case "toString":
                    return new String(b, UTF8);
                default:
                    throw unexpected("ByteArray", m);
            }
        });
    }

    static Range range(final int s, final int e) {
        return proxy(Range.class, (m, a) -> {
            switch (m.getName()) {
                case "startIndexInclusive":
                    return s;
                case "endIndexExclusive":
                    return e;
                case "contains":
                    int i = (Integer) a[0];
                    return i >= s && i < e;
                default:
                    throw unexpected("Range", m);
            }
        });
    }

    static Annotations annotations() {
        return proxy(Annotations.class, (m, a) -> {
            switch (m.getName()) {
                case "hasNotes":
                case "hasHighlightColor":
                    return false;
                case "notes":
                    return "";
                case "highlightColor":
                    return HighlightColor.NONE;
                default:
                    throw unexpected("Annotations", m);
            }
        });
    }

    static HttpService service(final String host, final int port, final boolean secure) {
        return proxy(HttpService.class, (m, a) -> {
            switch (m.getName()) {
                case "host":
                    return host;
                case "port":
                    return port;
                case "secure":
                    return secure;
                case "ipAddress":
                    return null;
                default:
                    throw unexpected("HttpService", m);
            }
        });
    }

    static HttpHeader header(final String name, final String value) {
        return proxy(HttpHeader.class, (m, a) -> {
            switch (m.getName()) {
                case "name":
                    return name;
                case "value":
                    return value;
                default:
                    throw unexpected("HttpHeader", m);
            }
        });
    }

    static ParsedHttpParameter param(final HttpParameterType type, final String name, final String value,
                                     final int ns, final int ne, final int vs, final int ve) {
        return proxy(ParsedHttpParameter.class, (m, a) -> {
            switch (m.getName()) {
                case "type":
                    return type;
                case "name":
                    return name;
                case "value":
                    return value;
                case "nameOffsets":
                    return range(ns, ne);
                case "valueOffsets":
                    return range(vs, ve);
                default:
                    throw unexpected("ParsedHttpParameter", m);
            }
        });
    }

    /** RequestOptions 只关心超时值；每个代理对象对应的超时记在 OPTION_TIMEOUT 里 */
    static final Map<RequestOptions, Long> OPTION_TIMEOUT = new IdentityHashMap<RequestOptions, Long>();

    static RequestOptions requestOptions(Long timeoutMs) {
        RequestOptions[] holder = new RequestOptions[1];
        holder[0] = proxy(RequestOptions.class, (m, a) -> {
            if (m.getName().equals("withResponseTimeout")) {
                return requestOptions((Long) a[0]);
            }
            throw unexpected("RequestOptions", m);
        });
        if (timeoutMs != null) {
            OPTION_TIMEOUT.put(holder[0], timeoutMs);
        }
        return holder[0];
    }

    // ------------------------------------------------------------------
    // 对象工厂
    // ------------------------------------------------------------------

    static void installFactory() {
        ObjectFactoryLocator.FACTORY = proxy(MontoyaObjectFactory.class, (m, a) -> {
            String n = m.getName();
            switch (n) {
                case "byteArray":
                    return byteArray((byte[]) a[0]);
                case "httpRequest":
                    if (a.length == 2 && a[1] instanceof ByteArray) {
                        return new FakeRequest(((ByteArray) a[1]).getBytes(), (HttpService) a[0]).proxy;
                    }
                    if (a.length == 1 && a[0] instanceof ByteArray) {
                        return new FakeRequest(((ByteArray) a[0]).getBytes(), null).proxy;
                    }
                    if (a.length == 2) {
                        return new FakeRequest(((String) a[1]).getBytes(UTF8), (HttpService) a[0]).proxy;
                    }
                    throw unexpected("factory", m);
                case "httpResponse":
                    if (a.length == 1 && a[0] instanceof ByteArray) {
                        return new FakeResponse(((ByteArray) a[0]).getBytes()).proxy;
                    }
                    if (a.length == 1) {
                        return new FakeResponse(((String) a[0]).getBytes(UTF8)).proxy;
                    }
                    throw unexpected("factory", m);
                case "httpRequestResponse":
                    return reqResp((HttpRequest) a[0], (HttpResponse) a[1]);
                case "requestOptions":
                    return requestOptions(null);
                case "requestResult":
                    return action(RequestToBeSentAction.class, a[0]);
                case "responseResult":
                    return action(ResponseReceivedAction.class, a[0]);
                case "range":
                    return range((Integer) a[0], (Integer) a[1]);
                case "annotations":
                    return annotations();
                case "httpService":
                    if (a.length == 3) {
                        return service((String) a[0], (Integer) a[1], (Boolean) a[2]);
                    }
                    if (a.length == 2) {
                        return service((String) a[0], (Boolean) a[1] ? 443 : 80, (Boolean) a[1]);
                    }
                    return service((String) a[0], 80, false);
                default:
                    throw unexpected("factory", m);
            }
        });
    }

    @SuppressWarnings("unchecked")
    private static <T> T action(Class<T> iface, final Object message) {
        return (T) proxy(new Class<?>[]{iface}, (m, a) -> {
            switch (m.getName()) {
                case "request":
                case "response":
                    return message;
                case "annotations":
                    return annotations();
                default:
                    throw unexpected(iface.getSimpleName(), m);
            }
        });
    }

    // ------------------------------------------------------------------
    // 请求 / 响应
    // ------------------------------------------------------------------

    static int headerEnd(byte[] b) {
        String s = iso(b);
        int crlf = s.indexOf("\r\n\r\n");
        int lf = s.indexOf("\n\n");
        if (crlf < 0 && lf < 0) {
            return b.length;
        }
        if (crlf < 0) {
            return lf + 2;
        }
        if (lf < 0) {
            return crlf + 4;
        }
        return Math.min(crlf + 4, lf + 2);
    }

    /** 百分号解码 + 加号还原成空格 */
    static String decode(byte[] b, int from, int to) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (int i = from; i < to; i++) {
            int c = b[i] & 0xff;
            if (c == '+') {
                out.write(' ');
            } else if (c == '%' && i + 2 < to && hex(b[i + 1]) >= 0 && hex(b[i + 2]) >= 0) {
                out.write((hex(b[i + 1]) << 4) | hex(b[i + 2]));
                i += 2;
            } else {
                out.write(c);
            }
        }
        return new String(out.toByteArray(), UTF8);
    }

    private static int hex(int c) {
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

    static final class FakeRequest {
        final byte[] bytes;
        final HttpService service;
        final String method;
        final String target;
        final String version;
        /** 每行头部：{名称, 值, 值的起始字节, 值的结束字节} */
        final List<Object[]> headers = new ArrayList<Object[]>();
        final int bodyOffset;
        final HttpRequest proxy;

        /** 假 Burp 是否报出 JSON 参数（只报扁平对象的键） */
        static boolean burpReportsJsonParams = false;

        FakeRequest(byte[] bytes, HttpService service) {
            this.bytes = bytes;
            this.service = service;
            String s = iso(bytes);
            int le = s.indexOf('\n');
            int lineEnd = le < 0 ? s.length() : le;
            String line = s.substring(0, lineEnd).replace("\r", "");
            String[] parts = line.split(" ");
            this.method = parts.length > 0 ? parts[0] : "";
            this.target = parts.length > 1 ? parts[1] : "";
            this.version = parts.length > 2 ? parts[2] : "HTTP/1.1";
            int i = le < 0 ? s.length() : le + 1;
            int end = i;
            while (i < s.length()) {
                int nl = s.indexOf('\n', i);
                int next = nl < 0 ? s.length() : nl + 1;
                boolean hasCr = nl > i && s.charAt(nl - 1) == '\r';
                int lineStop = nl < 0 ? s.length() : (hasCr ? nl - 1 : nl);
                if (lineStop == i) { // 空行
                    end = next;
                    break;
                }
                int colon = s.indexOf(':', i);
                if (colon >= 0 && colon < lineStop) {
                    int vs = colon + 1;
                    while (vs < lineStop && s.charAt(vs) == ' ') {
                        vs++;
                    }
                    headers.add(new Object[]{s.substring(i, colon), s.substring(vs, lineStop), vs, lineStop});
                }
                i = next;
                end = next;
            }
            this.bodyOffset = end;
            this.proxy = proxy(HttpRequest.class, this::invoke);
        }

        String bodyText() {
            return new String(bytes, bodyOffset, bytes.length - bodyOffset, UTF8);
        }

        String headerValue(String name) {
            for (Object[] h : headers) {
                if (((String) h[0]).equalsIgnoreCase(name)) {
                    return (String) h[1];
                }
            }
            return null;
        }

        String url() {
            if (target.startsWith("http://") || target.startsWith("https://")) {
                return target;
            }
            String host = headerValue("Host");
            if (host == null) {
                host = service == null ? "unknown" : service.host();
            }
            return (service != null && service.secure() ? "https://" : "http://") + host + target;
        }

        ContentType contentType() {
            String ct = String.valueOf(headerValue("Content-Type")).toLowerCase(Locale.ROOT);
            if (ct.contains("json")) {
                return ContentType.JSON;
            }
            if (ct.contains("x-www-form-urlencoded")) {
                return ContentType.URL_ENCODED;
            }
            if (ct.contains("multipart/")) {
                return ContentType.MULTIPART;
            }
            return ContentType.NONE;
        }

        /** URL + 表单参数（Cookie、JSON 不在内），用来比对"发了什么" */
        List<String[]> formPairs() {
            List<String[]> out = new ArrayList<String[]>();
            for (ParsedHttpParameter p : parameters(null)) {
                if (p.type() == HttpParameterType.URL || p.type() == HttpParameterType.BODY) {
                    out.add(new String[]{p.name(), p.value()});
                }
            }
            return out;
        }

        List<ParsedHttpParameter> parameters(HttpParameterType only) {
            List<ParsedHttpParameter> out = new ArrayList<ParsedHttpParameter>();
            int q = target.indexOf('?');
            if (q >= 0) {
                int from = method.length() + 1 + q + 1;
                splitPairs(bytes, from, from + target.length() - q - 1, HttpParameterType.URL, out);
            }
            ContentType ct = contentType();
            if (ct == ContentType.URL_ENCODED) {
                splitPairs(bytes, bodyOffset, bytes.length, HttpParameterType.BODY, out);
            } else if (ct == ContentType.JSON && burpReportsJsonParams) {
                flatJsonParams(out);
            }
            for (Object[] h : headers) {
                if (((String) h[0]).equalsIgnoreCase("Cookie")) {
                    splitPairs(bytes, (Integer) h[2], (Integer) h[3], HttpParameterType.COOKIE, out);
                }
            }
            if (only == null) {
                return out;
            }
            List<ParsedHttpParameter> filtered = new ArrayList<ParsedHttpParameter>();
            for (ParsedHttpParameter p : out) {
                if (p.type() == only) {
                    filtered.add(p);
                }
            }
            return filtered;
        }

        /** 按 & 和 = 切出参数，记下名称和值在字节里的位置 */
        static void splitPairs(byte[] b, int from, int to, HttpParameterType type, List<ParsedHttpParameter> out) {
            int seg = from;
            for (int i = from; i <= to; i++) {
                if (i == to || b[i] == '&' || type == HttpParameterType.COOKIE && b[i] == ';') {
                    if (i > seg) {
                        int eq = -1;
                        for (int k = seg; k < i; k++) {
                            if (b[k] == '=') {
                                eq = k;
                                break;
                            }
                        }
                        int ns = seg;
                        int ne = eq >= 0 ? eq : i;
                        int vs = eq >= 0 ? eq + 1 : i;
                        int ve = i;
                        String name = decode(b, ns, ne);
                        if (!name.trim().isEmpty()) {
                            out.add(param(type, name.trim(), decode(b, vs, ve), ns, ne, vs, ve));
                        }
                    }
                    seg = i + 1;
                }
            }
        }

        /** 宽松的扁平 JSON 键值（单双引号都认），值区间是原文记号（字符串含引号） */
        /** 宽松的扁平 JSON 键值：键可以是双引号、单引号或不加引号；值是原文记号（字符串含引号） */
        private static final Pattern FLAT = Pattern.compile(
                "(\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^'\\\\]|\\\\.)*'|[A-Za-z_][A-Za-z0-9_-]*)\\s*:\\s*"
                        + "('(?:[^'\\\\]|\\\\.)*'|\"(?:[^\"\\\\]|\\\\.)*\"|-?\\d+(?:\\.\\d+)?)");

        static String stripQuotes(String token) {
            return token.length() >= 2 && (token.charAt(0) == '"' || token.charAt(0) == '\'') ? token.substring(1, token.length() - 1) : token;
        }

        static List<String[]> flatPairs(String body) {
            List<String[]> out = new ArrayList<String[]>();
            Matcher m = FLAT.matcher(body);
            while (m.find()) {
                out.add(new String[]{stripQuotes(m.group(1)), m.group(2)});
            }
            return out;
        }

        private void flatJsonParams(List<ParsedHttpParameter> out) {
            String body = iso(bytes).substring(bodyOffset);
            Matcher m = FLAT.matcher(body);
            while (m.find()) {
                out.add(param(HttpParameterType.JSON, stripQuotes(m.group(1)), m.group(2), bodyOffset + m.start(1), bodyOffset + m.end(1),
                        bodyOffset + m.start(2), bodyOffset + m.end(2)));
            }
        }

        Object invoke(Method m, Object[] a) {
            String n = m.getName();
            int q;
            switch (n) {
                case "toByteArray":
                    return byteArray(bytes);
                case "bodyOffset":
                    return bodyOffset;
                case "body":
                    return byteArray(Arrays.copyOfRange(bytes, bodyOffset, bytes.length));
                case "bodyToString":
                    return bodyText();
                case "method":
                    return method;
                case "path":
                    return target;
                case "pathWithoutQuery":
                    q = target.indexOf('?');
                    return q >= 0 ? target.substring(0, q) : target;
                case "query":
                    q = target.indexOf('?');
                    return q >= 0 ? target.substring(q + 1) : "";
                case "url":
                    return url();
                case "fileExtension":
                    return "";
                case "httpVersion":
                    return version;
                case "httpService":
                    return service;
                case "headers": {
                    List<HttpHeader> hs = new ArrayList<HttpHeader>();
                    for (Object[] h : headers) {
                        hs.add(header((String) h[0], (String) h[1]));
                    }
                    return hs;
                }
                case "headerValue":
                    return headerValue((String) a[0]);
                case "header":
                    return headerValue((String) a[0]) == null ? null : header((String) a[0], headerValue((String) a[0]));
                case "hasHeader":
                    return headerValue(a[0] instanceof HttpHeader ? ((HttpHeader) a[0]).name() : (String) a[0]) != null;
                case "contentType":
                    return contentType();
                case "parameters":
                    return parameters(a == null || a.length == 0 ? null : (HttpParameterType) a[0]);
                case "hasParameters":
                    return !parameters(a == null || a.length == 0 ? null : (HttpParameterType) a[0]).isEmpty();
                case "parameterValue": {
                    ParsedHttpParameter p = find((String) a[0], a.length > 1 ? (HttpParameterType) a[1] : null);
                    return p == null ? null : p.value();
                }
                case "parameter": {
                    ParsedHttpParameter p = a[0] instanceof ParsedHttpParameter ? null : find((String) a[0], a.length > 1 ? (HttpParameterType) a[1] : null);
                    return p;
                }
                case "hasParameter":
                    return a[0] instanceof ParsedHttpParameter
                            ? parameters(((ParsedHttpParameter) a[0]).type()).contains(a[0])
                            : find((String) a[0], a.length > 1 ? (HttpParameterType) a[1] : null) != null;
                case "copyToTempFile":
                    return new FakeRequest(bytes, service).proxy;
                case "isInScope":
                    return false;
                case "markers":
                    return new ArrayList<Object>();
                case "contains":
                    return iso(bytes).contains((String) a[0]);
                default:
                    throw unexpected("HttpRequest", m);
            }
        }

        private ParsedHttpParameter find(String name, HttpParameterType type) {
            for (ParsedHttpParameter p : parameters(type)) {
                if (p.name().equals(name)) {
                    return p;
                }
            }
            return null;
        }
    }

    static final class FakeResponse {
        final byte[] bytes;
        final short code;
        final int bodyOffset;
        final HttpResponse proxy;

        FakeResponse(byte[] bytes) {
            this.bytes = bytes;
            this.bodyOffset = headerEnd(bytes);
            String s = iso(bytes);
            int sp = s.indexOf(' ');
            int sp2 = sp < 0 ? -1 : s.indexOf(' ', sp + 1);
            short c = -1;
            if (sp2 > 0) {
                try {
                    c = Short.parseShort(s.substring(sp + 1, sp2));
                } catch (NumberFormatException ignore) {
                    c = -1;
                }
            }
            this.code = c;
            this.proxy = proxy(HttpResponse.class, this::invoke);
        }

        private String headerValue(String name) {
            FakeRequest r = new FakeRequest(bytes, null); // 只借用它的头部解析
            return r.headerValue(name);
        }

        Object invoke(Method m, Object[] a) {
            String n = m.getName();
            switch (n) {
                case "statusCode":
                    return code;
                case "reasonPhrase":
                    return "";
                case "bodyOffset":
                    return bodyOffset;
                case "bodyToString":
                    return new String(bytes, bodyOffset, bytes.length - bodyOffset, UTF8);
                case "body":
                    return byteArray(Arrays.copyOfRange(bytes, bodyOffset, bytes.length));
                case "toByteArray":
                    return byteArray(bytes);
                case "mimeType":
                case "statedMimeType":
                case "inferredMimeType": {
                    String ct = String.valueOf(headerValue("Content-Type")).toLowerCase(Locale.ROOT);
                    return ct.contains("text/html") ? MimeType.HTML : ct.contains("json") ? MimeType.JSON
                            : ct.contains("text/plain") ? MimeType.PLAIN_TEXT : MimeType.UNRECOGNIZED;
                }
                case "headers": {
                    List<HttpHeader> hs = new ArrayList<HttpHeader>();
                    for (Object[] h : new FakeRequest(bytes, null).headers) {
                        hs.add(header((String) h[0], (String) h[1]));
                    }
                    return hs;
                }
                case "headerValue":
                    return headerValue((String) a[0]);
                case "hasHeader":
                    return headerValue(a[0] instanceof HttpHeader ? ((HttpHeader) a[0]).name() : (String) a[0]) != null;
                case "httpVersion":
                    return "HTTP/1.1";
                case "cookies":
                    return new ArrayList<Object>();
                case "copyToTempFile":
                    return new FakeResponse(bytes).proxy;
                case "markers":
                    return new ArrayList<Object>();
                default:
                    throw unexpected("HttpResponse", m);
            }
        }
    }

    static HttpRequestResponse reqResp(final HttpRequest req, final HttpResponse resp) {
        return proxy(HttpRequestResponse.class, (m, a) -> {
            switch (m.getName()) {
                case "request":
                    return req;
                case "response":
                    return resp;
                case "hasResponse":
                    return resp != null;
                case "httpService":
                    return req.httpService();
                case "annotations":
                    return annotations();
                case "url":
                    return req.url();
                case "statusCode":
                    return resp == null ? (short) -1 : resp.statusCode();
                case "contentType":
                    return req.contentType();
                case "requestMarkers":
                case "responseMarkers":
                    return new ArrayList<Object>();
                case "timingData":
                    return Optional.empty();
                case "copyToTempFile":
                    return reqResp(req.copyToTempFile(), resp == null ? null : resp.copyToTempFile());
                default:
                    throw unexpected("HttpRequestResponse", m);
            }
        });
    }

    // ------------------------------------------------------------------
    // HTTP 处理器回调里的对象
    // ------------------------------------------------------------------

    static ToolSource toolSource(final ToolType... tools) {
        return proxy(ToolSource.class, (m, a) -> {
            switch (m.getName()) {
                case "toolType":
                    return tools[0];
                case "isFromTool": {
                    for (ToolType t : (ToolType[]) a[0]) {
                        for (ToolType mine : tools) {
                            if (t == mine) {
                                return true;
                            }
                        }
                    }
                    return false;
                }
                default:
                    throw unexpected("ToolSource", m);
            }
        });
    }

    /** 模拟 Burp 交给 HttpHandler 的"收到响应"事件 */
    static HttpResponseReceived responseReceived(byte[] request, byte[] response, HttpService service, ToolType... tools) {
        final FakeRequest req = new FakeRequest(request, service);
        final FakeResponse resp = new FakeResponse(response);
        return proxy(new Class<?>[]{HttpResponseReceived.class}, (m, a) -> {
            switch (m.getName()) {
                case "messageId":
                    return 1;
                case "initiatingRequest":
                    return req.proxy;
                case "toolSource":
                    return toolSource(tools);
                case "annotations":
                    return annotations();
                default:
                    return resp.invoke(m, a);
            }
        });
    }

    /** 模拟 Burp 交给 HttpHandler 的"即将发送请求"事件 */
    static HttpRequestToBeSent requestToBeSent(byte[] request, HttpService service, ToolType... tools) {
        final FakeRequest req = new FakeRequest(request, service);
        return proxy(new Class<?>[]{HttpRequestToBeSent.class}, (m, a) -> {
            switch (m.getName()) {
                case "messageId":
                    return 1;
                case "toolSource":
                    return toolSource(tools);
                case "annotations":
                    return annotations();
                default:
                    return req.invoke(m, a);
            }
        });
    }

    /** 模拟右键菜单事件 */
    static ContextMenuEvent contextMenu(final ToolType[] tools, final List<HttpRequestResponse> messages) {
        return contextMenu(tools, messages, null);
    }

    /**
     * 模拟在消息编辑器（Repeater 等）里右键：selectedRequestResponses 为空，
     * 选中的请求/响应要从 messageEditorRequestResponse 拿（Montoya 的真实行为）
     */
    @SuppressWarnings("unchecked")
    static ContextMenuEvent contextMenu(final ToolType[] tools, final List<HttpRequestResponse> messages,
                                        final HttpRequestResponse editorMessage) {
        return proxy(new Class<?>[]{ContextMenuEvent.class}, (m, a) -> {
            switch (m.getName()) {
                case "isFromTool":
                    for (ToolType t : (ToolType[]) a[0]) {
                        for (ToolType mine : tools) {
                            if (t == mine) {
                                return true;
                            }
                        }
                    }
                    return false;
                case "toolType":
                    return tools[0];
                case "invocationType":
                    return editorMessage == null ? InvocationType.PROXY_HISTORY : InvocationType.MESSAGE_EDITOR_REQUEST;
                case "selectedRequestResponses":
                    return messages;
                case "messageEditorRequestResponse": {
                    if (editorMessage == null) {
                        return Optional.empty();
                    }
                    Object mer = proxy(new Class<?>[]{MessageEditorHttpRequestResponse.class}, (m2, a2) -> {
                        switch (m2.getName()) {
                            case "selectionContext":
                                return MessageEditorHttpRequestResponse.SelectionContext.REQUEST;
                            case "selectionOffsets":
                                return Optional.empty();
                            case "caretPosition":
                                return 0;
                            case "requestResponse":
                                return editorMessage;
                            case "setRequest":
                            case "setResponse":
                                return null;
                            default:
                                throw unexpected("MessageEditorHttpRequestResponse", m2);
                        }
                    });
                    return Optional.of(mer);
                }
                case "selectedIssues":
                    return new ArrayList<Object>();
                case "inputEvent":
                    return null;
                default:
                    throw unexpected("ContextMenuEvent", m);
            }
        });
    }

    // ------------------------------------------------------------------
    // MontoyaApi 及其子接口
    // ------------------------------------------------------------------

    static final class FakeRegistration {
        volatile boolean registered = true;
        final Registration proxy = proxy(Registration.class, (m, a) -> {
            switch (m.getName()) {
                case "isRegistered":
                    return registered;
                case "deregister":
                    registered = false;
                    return null;
                default:
                    throw unexpected("Registration", m);
            }
        });
    }

    /** 往 StringBuffer 里写的输出流（给 Logging.output()/error() 用） */
    private static final class BufferStream extends OutputStream {
        private final StringBuffer buf;

        BufferStream(StringBuffer buf) {
            this.buf = buf;
        }

        @Override
        public void write(int b) {
            buf.append((char) b);
        }
    }

    /** 模拟服务端：给定插件发来的请求，返回响应 */
    interface ResponseSink {
        HttpRequestResponse send(HttpRequest request, RequestOptions options);
    }

    static final class FakeApi {
        final StringBuffer out = new StringBuffer();
        final List<String> errors = new ArrayList<String>();
        final Map<String, String> prefs = new java.util.HashMap<String, String>();
        final List<HttpHandler> handlers = new ArrayList<HttpHandler>();
        final List<ContextMenuItemsProvider> menuProviders = new ArrayList<ContextMenuItemsProvider>();
        final List<ExtensionUnloadingHandler> unloadHandlers = new ArrayList<ExtensionUnloadingHandler>();
        final List<FakeRegistration> registrations = new ArrayList<FakeRegistration>();
        final List<Long> timeouts = new ArrayList<Long>();
        /** 编辑器里显示过的请求/响应 */
        final List<Object> requestShown = new ArrayList<Object>();
        final List<Object> responseShown = new ArrayList<Object>();
        String extensionName;
        boolean unloaded;
        volatile ComponentRef tab;
        int themed;
        ResponseSink sink;

        static final class ComponentRef {
            String title;
            java.awt.Component component;
        }

        FakeApi() {
        }

        Registration registration() {
            FakeRegistration r = new FakeRegistration();
            registrations.add(r);
            return r.proxy;
        }

        private Object editor(final boolean request) {
            return proxy(new Class<?>[]{request ? HttpRequestEditor.class : HttpResponseEditor.class}, (m, a) -> {
                switch (m.getName()) {
                    case "uiComponent":
                        return new JPanel();
                    case "setRequest":
                        requestShown.add(a[0]);
                        return null;
                    case "setResponse":
                        responseShown.add(a[0]);
                        return null;
                    case "getRequest":
                        return requestShown.isEmpty() ? null : requestShown.get(requestShown.size() - 1);
                    case "getResponse":
                        return responseShown.isEmpty() ? null : responseShown.get(responseShown.size() - 1);
                    case "isModified":
                        return false;
                    case "caretPosition":
                        return 0;
                    case "selection":
                        return Optional.empty();
                    case "setSearchExpression":
                        return null;
                    default:
                        throw unexpected("Editor", m);
                }
            });
        }

        private final Logging logging = proxy(Logging.class, (m, a) -> {
            switch (m.getName()) {
                case "logToOutput":
                    out.append(a[0]).append('\n');
                    return null;
                case "logToError":
                    errors.add(a.length > 1 && a[1] instanceof Throwable ? a[0] + " " + a[1] : String.valueOf(a[0]));
                    return null;
                case "output":
                    return new PrintStream(new BufferStream(out), true);
                case "error":
                    return new PrintStream(new OutputStream() {
                        @Override
                        public void write(int b) {
                            errors.add(String.valueOf((char) b));
                        }
                    }, true);
                default:
                    if (m.getName().startsWith("raise")) {
                        return null;
                    }
                    throw unexpected("Logging", m);
            }
        });

        private final Http http = proxy(Http.class, (m, a) -> {
            switch (m.getName()) {
                case "registerHttpHandler":
                    handlers.add((HttpHandler) a[0]);
                    return registration();
                case "sendRequest": {
                    RequestOptions options = a.length >= 2 && a[1] instanceof RequestOptions ? (RequestOptions) a[1] : null;
                    Long timeout = options == null ? -1L : OPTION_TIMEOUT.getOrDefault(options, -1L);
                    timeouts.add(timeout);
                    ResponseSink s = sink;
                    return s == null ? null : s.send((HttpRequest) a[0], options);
                }
                default:
                    throw unexpected("Http", m);
            }
        });

        private final Preferences preferences = proxy(Preferences.class, (m, a) -> {
            String n = m.getName();
            if (n.equals("getString") || n.equals("getInteger") || n.equals("getBoolean")) {
                String key = m.getReturnType().getSimpleName() + ":" + a[0];
                if (!prefs.containsKey(key)) {
                    return null;
                }
                String v = prefs.get(key);
                switch (n) {
                    case "getString":
                        return v;
                    case "getInteger":
                        return Integer.valueOf(v);
                    default:
                        return Boolean.valueOf(v);
                }
            }
            if (n.startsWith("set")) {
                prefs.put(a[1].getClass().getSimpleName() + ":" + a[0], String.valueOf(a[1]));
                return null;
            }
            if (n.startsWith("delete")) {
                prefs.remove(m.getReturnType() == void.class ? "?" + a[0] : a[0]);
                return null;
            }
            throw unexpected("Preferences", "Preferences." + n);
        });

        private final Persistence persistence = proxy(Persistence.class, (m, a) -> {
            if (m.getName().equals("preferences")) {
                return preferences;
            }
            throw unexpected("Persistence", m);
        });

        private final UserInterface userInterface = proxy(UserInterface.class, (m, a) -> {
            switch (m.getName()) {
                case "registerSuiteTab":
                    tab = new ComponentRef();
                    tab.title = (String) a[0];
                    tab.component = (java.awt.Component) a[1];
                    return registration();
                case "registerContextMenuItemsProvider":
                    menuProviders.add((ContextMenuItemsProvider) a[0]);
                    return registration();
                case "createHttpRequestEditor":
                    return editor(true);
                case "createHttpResponseEditor":
                    return editor(false);
                case "applyThemeToComponent":
                    themed++;
                    return null;
                default:
                    throw unexpected("UserInterface", m);
            }
        });

        private final burp.api.montoya.extension.Extension extension = proxy(
                burp.api.montoya.extension.Extension.class, (m, a) -> {
                    switch (m.getName()) {
                        case "setName":
                            extensionName = (String) a[0];
                            return null;
                        case "filename":
                            return "/fake/xzh-sql-4.0.jar";
                        case "isBapp":
                            return false;
                        case "unload":
                            unloaded = true;
                            return null;
                        case "registerUnloadingHandler":
                            unloadHandlers.add((ExtensionUnloadingHandler) a[0]);
                            return registration();
                        default:
                            throw unexpected("Extension", m);
                    }
                });

        final MontoyaApi montoya = proxy(MontoyaApi.class, (m, a) -> {
            switch (m.getName()) {
                case "http":
                    return http;
                case "logging":
                    return logging;
                case "persistence":
                    return persistence;
                case "userInterface":
                    return userInterface;
                case "extension":
                    return extension;
                default:
                    throw unexpected("MontoyaApi", m);
            }
        });
    }
}
