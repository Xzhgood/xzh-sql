package burp.core;

/**
 * 请求里一个可注入的参数位：值在原始请求字节里的精确区间
 *
 * 定位不靠参数名去 body 里找，所以同名参数、嵌套 JSON、数组元素都能各改各的。
 */
public final class ParamSlot {

    public static final int URL = 0;
    public static final int BODY = 1;
    public static final int JSON = 3;

    /** URL / BODY / JSON */
    public final int kind;
    /** 参数名；JSON 是路径，如 user.name、list[0].id */
    public final String name;
    /** 解码后的原值（JSON 字符串值已去引号解转义；URL/表单值已百分号解码） */
    public final String value;
    /** 值在请求字节里的区间 [start, end)；JSON 字符串值含两侧引号 */
    public final int start;
    public final int end;
    /** JSON 字符串值：区间含两侧引号 */
    public final boolean quoted;
    /** JSON 数字值：区间内是裸数字 */
    public final boolean numeric;
    /** 追加时不做编码，直接写原始字节（multipart 表单字段） */
    public final boolean raw;
    /** 同类型同名参数里它是第几个（从 0 起），右键选参数时用它区分 */
    int occurrence;

    ParamSlot(int kind, String name, String value, int start, int end,
              boolean quoted, boolean numeric, boolean raw) {
        this.kind = kind;
        this.name = name;
        this.value = value;
        this.start = start;
        this.end = end;
        this.quoted = quoted;
        this.numeric = numeric;
        this.raw = raw;
    }

    /** 手工构造一个参数位（测试用；正常流程由 ParamLocator 产生） */
    public static ParamSlot of(int kind, String name, String value, int start, int end,
                               boolean quoted, boolean numeric, boolean raw) {
        return new ParamSlot(kind, name, value, start, end, quoted, numeric, raw);
    }

    public boolean isJson() {
        return kind == JSON;
    }

    /** 同类型同名参数里排第几个（从 0 起） */
    public int occurrence() {
        return occurrence;
    }

    /** 参数标识：类型 + 名称 + 同类型同名里的序号 */
    public String uid() {
        return kind + "\u0000" + name + "#" + occurrence;
    }

    public String typeLabel() {
        switch (kind) {
            case URL:
                return "[URL]";
            case BODY:
                return "[Body]";
            case JSON:
                return "[JSON]";
            default:
                return "[参数]";
        }
    }

    @Override
    public String toString() {
        return typeLabel() + " " + name + " = " + value + " [" + start + "," + end + ")";
    }
}
