package burp.util;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BiFunction;

/**
 * 响应相似度计算（响应相似度计算（实现自含，零外部依赖））
 *
 * 判断思想：不再比较响应"长度是否相同"，而是比较两个响应体"长得像不像"。
 *  - Levenshtein：编辑距离相似度，用于字符/数字/布尔链
 *  - Jaccard：字符集合相似度，用于 order by 链
 *  - htmlFlag=true 时先剥离公共前后缀，再剥离 poc 内容本身，剩余部分才参与计算
 *  - 长度快速分支：长度差 <=1 直接视为 100%，>=100 直接视为 0%，包含关系直接 0%
 */
public final class MyCompare {

    private MyCompare() {
    }

    /** 单体超过该长度时改用首尾采样比较，防止 O(n^2) 动态规划卡死线程 */
    private static final int MAX_DIRECT_LEN = 20000;

    public static String formatPercent(double number) {
        java.text.NumberFormat percentFormat = java.text.NumberFormat.getPercentInstance();
        percentFormat.setMinimumFractionDigits(1);
        return percentFormat.format(number);
    }

    /**
     * Levenshtein 相似度，带快速失败
     * @return 相似度 (0.0-1.0)
     */
    public static double levenshtein(String str1, String str2) {
        return levenshteinWithThreshold(str1, str2, 0.0);
    }

    public static double levenshteinWithThreshold(String str1, String str2, double threshold) {
        if (str1 == null || str2 == null) {
            return 0.0;
        }
        if (str1.equals(str2)) {
            return 1.0;
        }

        int maxLen = Math.max(str1.length(), str2.length());
        if (maxLen == 0) {
            return 1.0;
        }

        // 超大响应：首 10KB + 尾 5KB 采样比较（超大响应优化）
        if (str1.length() > MAX_DIRECT_LEN || str2.length() > MAX_DIRECT_LEN) {
            return sampleSimilarity(str1, str2, threshold);
        }

        // 长度差异过大，不可能达到阈值
        int lenDiff = Math.abs(str1.length() - str2.length());
        if (lenDiff > maxLen * (1 - threshold)) {
            return 0.0;
        }

        // 前 100 字符差异过大，快速失败
        if (str1.length() > 100 && str2.length() > 100) {
            String prefix1 = str1.substring(0, 100);
            String prefix2 = str2.substring(0, 100);
            if (!prefix1.equals(prefix2)) {
                int prefixDist = plainLevenshtein(prefix1, prefix2);
                if (prefixDist > 50) {
                    return 0.0;
                }
            }
        }

        int distance = plainLevenshtein(str1, str2);
        return 1 - (double) distance / maxLen;
    }

    /** 经典两行动态规划编辑距离 */
    static int plainLevenshtein(String s1, String s2) {
        int n = s1.length(), m = s2.length();
        if (n == 0) return m;
        if (m == 0) return n;
        int[] prev = new int[m + 1];
        int[] curr = new int[m + 1];
        for (int j = 0; j <= m; j++) {
            prev[j] = j;
        }
        for (int i = 1; i <= n; i++) {
            curr[0] = i;
            char c1 = s1.charAt(i - 1);
            for (int j = 1; j <= m; j++) {
                int cost = (c1 == s2.charAt(j - 1)) ? 0 : 1;
                int del = prev[j] + 1;
                int ins = curr[j - 1] + 1;
                int sub = prev[j - 1] + cost;
                curr[j] = Math.min(del, Math.min(ins, sub));
            }
            int[] tmp = prev;
            prev = curr;
            curr = tmp;
        }
        return prev[m];
    }

    /** 超大响应采样比较：头 10KB 与尾 5KB 分别算相似度取均值 */
    private static double sampleSimilarity(String r1, String r2, double threshold) {
        final int HEAD_SIZE = 10 * 1024;
        final int TAIL_SIZE = 5 * 1024;
        String r1Head = r1.substring(0, Math.min(HEAD_SIZE, r1.length()));
        String r1Tail = r1.length() > HEAD_SIZE ? r1.substring(Math.max(0, r1.length() - TAIL_SIZE)) : "";
        String r2Head = r2.substring(0, Math.min(HEAD_SIZE, r2.length()));
        String r2Tail = r2.length() > HEAD_SIZE ? r2.substring(Math.max(0, r2.length() - TAIL_SIZE)) : "";
        double headSim = levenshteinWithThreshold(r1Head, r2Head, threshold);
        double tailSim = levenshteinWithThreshold(r1Tail, r2Tail, threshold);
        return (headSim + tailSim) / 2.0;
    }

    /**
     * Jaccard 相似度（字符集合交并比，与 commons-text JaccardSimilarity 语义一致）
     */
    public static double jaccard(String str1, String str2) {
        if (str1 == null || str2 == null) {
            return 0.0;
        }
        if (str1.equals(str2)) {
            return 1.0;
        }
        Set<Character> set1 = toCharSet(str1);
        Set<Character> set2 = toCharSet(str2);
        if (set1.isEmpty() && set2.isEmpty()) {
            return 1.0;
        }
        Set<Character> intersection = new HashSet<Character>(set1);
        intersection.retainAll(set2);
        Set<Character> union = new HashSet<Character>(set1);
        union.addAll(set2);
        return (double) intersection.size() / (double) union.size();
    }

    private static Set<Character> toCharSet(String s) {
        Set<Character> set = new HashSet<Character>(Math.min(512, s.length() * 2 + 16));
        for (int i = 0; i < s.length(); i++) {
            set.add(s.charAt(i));
        }
        return set;
    }

    /** 字符/数字链入口：Levenshtein */
    public static List<Double> averageLevenshtein(String s1, String s2, String poc1, String poc2, boolean htmlFlag) {
        return calculateSimilarity(s1, s2, poc1, poc2, htmlFlag, MyCompare::levenshtein);
    }

    /** order 链入口：Jaccard */
    public static List<Double> averageJaccard(String s1, String s2, String poc1, String poc2, boolean htmlFlag) {
        return calculateSimilarity(s1, s2, poc1, poc2, htmlFlag, MyCompare::jaccard);
    }

    /**
     * 相似度公共前置判断（长度快速分支语义）
     */
    private static List<Double> calculateSimilarity(
            String s1, String s2,
            String poc1, String poc2,
            boolean htmlFlag,
            BiFunction<String, String, Double> similarityFunc) {
        List<Double> list = new ArrayList<Double>(1);
        int lengthDiff = Math.abs(s1.length() - s2.length());

        // 长度几乎相同：视为 100% 相似（一个引号造成的长度差不构成"变化"）
        if (lengthDiff <= 1) {
            return Collections.singletonList(1.0);
        }
        if (s1.isEmpty() || s2.isEmpty()) {
            return Collections.singletonList(0.0);
        }
        // 长度差过大：判 0（响应被整体替换/大段插入，多半是业务报错页）
        if (lengthDiff >= 100) {
            return Collections.singletonList(0.0);
        }
        // 矮的既然是高的前缀或后缀：说明响应只是单纯多了一段，判 0
        if (s1.length() < s2.length() && (s2.startsWith(s1) || s2.endsWith(s1))) {
            return Collections.singletonList(0.0);
        }
        if (s2.length() < s1.length() && (s1.startsWith(s2) || s1.endsWith(s2))) {
            return Collections.singletonList(0.0);
        }

        if (htmlFlag) {
            String[] newStrList;
            if (s1.length() < s2.length()) {
                newStrList = upgradeStr(s1, s2);
                addHtmlSimilarity(list, newStrList[0], newStrList[1], poc1, poc2, similarityFunc);
            } else {
                newStrList = upgradeStr(s2, s1);
                addHtmlSimilarity(list, newStrList[0], newStrList[1], poc2, poc1, similarityFunc);
            }
        } else {
            list.add(similarityFunc.apply(s1, s2));
        }

        return list;
    }

    /**
     * html 剥离后的补充判断：
     *  - 差异部分一方剥掉 poc 后为空、另一方不为空 → 0.0（变化就是 poc 本身，无实际影响）
     *  - 双方剥掉 poc 后都为空 → 1.0（响应仅相差 poc，等价）
     *  - 否则对差异部分做正常相似度计算
     */
    private static void addHtmlSimilarity(List<Double> list, String a, String b, String pocA, String pocB,
                                          BiFunction<String, String, Double> similarityFunc) {
        String aStripped = pocA.isEmpty() ? a : a.replaceAll(pocA, "");
        String bStripped = pocB.isEmpty() ? b : b.replaceAll(pocB, "");
        boolean aEmpty = aStripped.isEmpty();
        boolean bEmpty = bStripped.isEmpty();
        if (aEmpty != bEmpty) {
            list.add(0.0);
        } else if (aEmpty && bEmpty) {
            list.add(1.0);
        } else {
            list.add(similarityFunc.apply(a, b));
        }
    }

    /**
     * 移除两个字符串的公共前缀和后缀，只保留不同的部分
     */
    public static String[] upgradeStr(String shorter, String longer) {
        int shorterLength = shorter.length();
        int longerLength = longer.length();

        int commonPrefixLength = 0;
        int shorterEndIndex = shorterLength;
        int longerEndIndex = longerLength;

        for (int i = 1; i <= shorterLength; i++) {
            if (shorter.charAt(i - 1) != longer.charAt(i - 1)) {
                commonPrefixLength = i - 1;
                break;
            }
            commonPrefixLength = shorterLength;
        }

        for (int j = 1; j <= shorterLength - commonPrefixLength; j++) {
            if (shorter.charAt(shorterLength - j) != longer.charAt(longerLength - j)) {
                shorterEndIndex = shorterLength - j + 1;
                longerEndIndex = longerLength - j + 1;
                break;
            }
            shorterEndIndex = commonPrefixLength;
            longerEndIndex = longerLength - shorterLength + commonPrefixLength;
        }

        return new String[]{
                shorter.substring(commonPrefixLength, shorterEndIndex),
                longer.substring(commonPrefixLength, longerEndIndex)
        };
    }
}
