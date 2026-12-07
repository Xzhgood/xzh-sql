package burp;

import burp.api.montoya.http.message.HttpRequestResponse;

/**
 * 表格日志条目
 */
public class LogEntry {
    public final int id;
    /** 来源：Proxy / Repeater / 右键 */
    public final String source;
    public final HttpRequestResponse requestResponse;
    public final String url;
    public final String parameter;
    /** 参数被改成的完整值（原值 + payload，或整体替换后的新值） */
    public final String value;
    /** 变化标记：✔ / ✔ ==> ? / ? / 参考。请求发出后可能被回填 */
    public volatile String change;
    /** 相似度（百分比文本），无则空串 */
    public volatile String similarity;
    /** 命中的类型或报错规则，无则空串 */
    public volatile String rule;
    public final String dataMd5;
    public final int times;
    public final int responseCode;
    public volatile String state;

    public LogEntry(int id, String source, HttpRequestResponse requestResponse, String url,
                    String parameter, String value, String change, String similarity, String rule,
                    String dataMd5, int times, int responseCode, String state) {
        this.id = id;
        this.source = source;
        this.requestResponse = requestResponse;
        this.url = url;
        this.parameter = parameter;
        this.value = value;
        this.change = change;
        this.similarity = similarity;
        this.rule = rule;
        this.dataMd5 = dataMd5;
        this.times = times;
        this.responseCode = responseCode;
        this.state = state;
    }

    /** 响应体长度；没有响应返回空串 */
    public Object responseLength() {
        try {
            if (requestResponse == null || !requestResponse.hasResponse()) {
                return "";
            }
            return requestResponse.response().toByteArray().length();
        } catch (Exception e) {
            return "";
        }
    }
}
