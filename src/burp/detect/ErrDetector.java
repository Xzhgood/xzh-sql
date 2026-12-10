package burp.detect;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * 数据库报错检测（内置 96 条检测规则）
 *
 * 对任意响应体做报错关键词匹配，命中即认为存在报错型注入，
 * 返回命中的规则文本，用于在界面上标注 Err(规则)。
 * 规则预编译且大小写不敏感；匹配前先去掉换行防止规则跨行失配。
 *
 * 规则来源：前 91 条与 DetSql（https://github.com/whgoopen/DetSql）的
 * ERROR_DETECTION_RULES 规则集一致（已全量覆盖），后 5 条为 DB2 除零 /
 * SQLite 驱动 / MSSQL、PG 除零的补充指纹。
 */
public final class ErrDetector {

    private ErrDetector() {
    }

    private static final Pattern NEWLINE = Pattern.compile("\\n|\\r|\\r\\n");

    /**
     * 报错探测 PoC 集（含宽字节 %DF，中度检测时发送）
     * 单引号 ' 不在此列：轻度流程已经发过并对响应做过报错匹配，这里不再重复
     *
     * 写法是 URL 表单写法：%XX 表示一个原始字节，发往 JSON 等位置时会先还原（见 Payloads）
     */
    public static final String[] ERR_POCS = {
            "\"", "%DF'", "%DF\"", "\\", "`"
    };

    private static final String[] RULES = {
            "the\\s+used\\s+select\\s+statements\\s+have\\s+different\\s+number\\s+of\\s+columns",
            "An\\s+illegal\\s+character\\s+has\\s+been\\s+found\\s+in\\s+the\\s+statement",
            "MySQL\\s+server\\s+version\\s+for\\s+the\\s+right\\s+syntax\\s+to\\s+use",
            "supplied\\s+argument\\s+is\\s+not\\s+a\\s+valid\\s+PostgreSQL\\s+result",
            "Unclosed\\s+quotation\\s+mark\\s+before\\s+the\\s+character\\s+string",
            "Unclosed\\s+quotation\\s+mark\\s+after\\s+the\\s+character\\s+string",
            "Column\\s+count\\s+doesn't\\s+match\\s+value\\s+count\\s+at\\s+row",
            "Syntax\\s+error\\s+in\\s+string\\s+in\\s+query\\s+expression",
            "Microsoft\\s+OLE\\s+DB\\s+Provider\\s+for\\s+ODBC\\s+Drivers",
            "Microsoft\\s+OLE\\s+DB\\s+Provider\\s+for\\s+SQL\\s+Server",
            "\\[Microsoft\\]\\[ODBC\\s+Microsoft\\s+Access\\s+Driver\\]",
            "You\\s+have\\s+an\\s+error\\s+in\\s+your\\s+SQL\\s+syntax",
            "supplied\\s+argument\\s+is\\s+not\\s+a\\s+valid\\s+MySQL",
            "Data\\s+type\\s+mismatch\\s+in\\s+criteria\\s+expression",
            "internal\\s+error\\s+\\[IBM\\]\\[CLI\\s+Driver\\]\\[DB2",
            "Unexpected\\s+end\\s+of\\s+command\\s+in\\s+statement",
            "\\[Microsoft\\]\\[ODBC\\s+SQL\\s+Server\\s+Driver\\]",
            "\\[Macromedia\\]\\[SQLServer\\s+JDBC\\s+Driver\\]",
            "has\\s+occurred\\s+in\\s+the\\s+vicinity\\s+of:",
            "A\\s+Parser\\s+Error\\s+\\(syntax\\s+error\\)",
            "Procedure\\s+'[^']+'\\s+requires\\s+parameter",
            "Microsoft\\s+SQL\\s+Native\\s+Client\\s+error",
            "Syntax\\s+error\\s+in\\s+query\\s+expression",
            "System\\.Data\\.SqlClient\\.SqlException",
            "Dynamic\\s+Page\\s+Generation\\s+Error:",
            "System\\.Exception: SQL Execution Error",
            "Microsoft\\s+JET\\s+Database\\s+Engine",
            "System\\.Data\\.OleDb\\.OleDbException",
            "Sintaxis\\s+incorrecta\\s+cerca\\s+de",
            "Table\\s+'[^']+'\\s+doesn't\\s+exist",
            "java\\.sql\\.SQLSyntaxErrorException",
            "Column\\s+count\\s+doesn't\\s+match",
            "your\\s+MySQL\\s+server\\s+version",
            "\\[SQLServer\\s+JDBC\\s+Driver\\]",
            "ADODB\\.Field\\s+\\(0x800A0BCD\\)",
            "com.microsoft\\.sqlserver\\.jdbc",
            "ODBC\\s+SQL\\s+Server\\s+Driver",
            "(PLS|ORA)-[0-9][0-9][0-9][0-9]",
            "PostgreSQL\\s+query\\s+failed:",
            "on\\s+MySQL\\s+result\\s+index",
            "valid\\s+PostgreSQL\\s+result",
            "macromedia\\.jdbc\\.sqlserver",
            "Access\\s+Database\\s+Engine",
            "SQLServer\\s+JDBC\\s+Driver",
            "Incorrect\\s+syntax\\s+near",
            "java\\.sql\\.SQLException",
            "MySQLSyntaxErrorException",
            "<b>Warning</b>:\\s+ibase_",
            "valid\\s+MySQL\\s+result",
            "org\\.postgresql\\.jdbc",
            "com\\.jnetdirect\\.jsql",
            "Dynamic\\s+SQL\\s+Error",
            "\\[DM_QUERY_E_SYNTAX\\]",
            "mysql_fetch_array\\(\\)",
            "pg_query\\(\\)\\s+\\[:",
            "pg_exec\\(\\)\\s+\\[:",
            "com\\.informix\\.jdbc",
            "DB2\\s+SQL\\s+error",
            "Microsoft\\s+Access",
            "\\[CLI\\s+Driver\\]",
            "\\[SQL\\s+Server\\]",
            "com\\.mysql\\.jdbc",
            "Sybase\\s+message:",
            "\\[MySQL\\]\\[ODBC",
            "ADODB\\.Recordset",
            "Unknown\\s+column",
            "mssql_query\\(\\)",
            "Sybase\\s+message",
            "Database\\s+error",
            "PG::SyntaxError:",
            "where\\s+clause",
            "Syntax\\s+error",
            "Oracle\\s+error",
            "SQLite\\s+error",
            "SybSQLException",
            "\\[SqlException",
            "odbc_exec\\(\\)",
            "MySqlException",
            "INSERT\\s+INTO",
            "SQL\\s+syntax",
            "Error\\s+SQL:",
            "SQL\\s+error",
            "PSQLException",
            "SQLSTATE=\\d+",
            "SELECT .{1,30}FROM ",
            "UPDATE .{1,30}SET ",
            "附近有语法错误",
            "MySqlClient",
            "ORA-\\d{5}",
            "引号不完整",
            // 其它数据库的特征报错（指纹兜底）：DB2 除零、SQLite 驱动错误、MSSQL/PG 除零
            "SQL0801N",
            "SQLite3::",
            "sqlite3\\.",
            "Divide by zero error encountered",
            "division by zero",
            "数据库出错"
    };

    private static final List<Pattern> COMPILED = new ArrayList<Pattern>();

    static {
        for (String rule : RULES) {
            COMPILED.add(Pattern.compile(rule, Pattern.CASE_INSENSITIVE));
        }
    }

    /**
     * 在响应体中匹配数据库报错特征
     * @return 命中的规则原文；未命中返回 null
     */
    public static String match(String body) {
        if (body == null || body.isEmpty()) {
            return null;
        }
        // 换行替换为空格（而非删除）：保证"SQL\nsyntax"这类跨行报错仍能命中 \s+ 规则
        String text = NEWLINE.matcher(body).replaceAll(" ");
        for (Pattern p : COMPILED) {
            try {
                if (p.matcher(text).find()) {
                    return p.pattern();
                }
            } catch (Exception ignore) {
                // 单条规则异常不影响其它规则
            }
        }
        return null;
    }

    /** 内置规则条数 */
    public static int ruleCount() {
        return RULES.length;
    }

    /**
     * 把规则原文转成适合显示的样子：\s+ 显示成空格，去掉正则里的转义
     */
    public static String pretty(String rule) {
        if (rule == null) {
            return "";
        }
        return rule.replace("\\s+", " ").replace("\\\\", "\\").replace("\\[", "[").replace("\\]", "]")
                .replace("\\(", "(").replace("\\)", ")").replace("\\.", ".").replace("\\{", "{").replace("\\}", "}");
    }
}
