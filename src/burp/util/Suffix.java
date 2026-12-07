package burp.util;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * 静态资源后缀黑名单（约 90 项）
 * 旧版仅有 9 项，proxy/repeater 流量下大量静态资源被误处理。
 */
public final class Suffix {

    private Suffix() {
    }

    private static final String LIST = "wma|csv|mov|doc|3g2|mp4|7z|3gp|xbm|jar|avi|ogv|mpv2|tiff|pnm|jpg|"
            + "xpm|xul|epub|au|aac|midi|weba|tar|js|rtf|bin|woff|wmv|tif|css|gif|"
            + "flv|ttf|html|eot|ods|odt|webm|mpg|mjs|bz|ics|ras|aifc|mpa|ppt|mpeg|"
            + "pptx|oga|ra|aiff|asf|woff2|snd|xwd|csh|webp|xlsx|mpkg|vsd|mid|wav|"
            + "svg|mp3|bz2|ico|jpe|pbm|gz|pdf|log|jpeg|rmi|txt|arc|rm|ppm|cod|jfif|"
            + "ram|docx|mpe|odp|otf|pgm|cmx|m3u|mp2|cab|rar|bmp|rgb|png|azw|ogx|aif|"
            + "zip|ief|htm|xls|mpp|swf|rmvb|abw";

    private static final Set<String> SUFFIX_SET = new HashSet<String>(Arrays.asList(LIST.split("\\|")));

    /**
     * 判断 URL 的最后一段是否命中静态后缀（大小写不敏感）
     * @param urlNoQuery 不带查询串的 URL 字符串
     */
    public static boolean isStatic(String urlNoQuery) {
        int slash = urlNoQuery.lastIndexOf('/');
        String last = slash >= 0 ? urlNoQuery.substring(slash) : urlNoQuery;
        int dot = last.lastIndexOf('.');
        if (dot < 0) {
            return false;
        }
        return SUFFIX_SET.contains(last.substring(dot + 1).toLowerCase());
    }
}
