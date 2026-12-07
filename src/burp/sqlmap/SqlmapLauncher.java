package burp.sqlmap;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

/**
 * 把 Burp 里的请求交给 sqlmap：请求写成文件，在新开的终端窗口里执行用户配置的命令
 * （做法参考明洞的"命令模板"：python sqlmap.py -r %R）
 *
 *  - 命令模板里的 %R 替换成请求文件路径；多段命令用 && 连接（如 cd /opt/sqlmap && python3 sqlmap.py -r %R）
 *  - macOS：生成 .command 脚本，用 open -a Terminal 打开（不依赖自动化权限）
 *  - Windows：生成 .bat，用 start 开新的控制台窗口
 *  - Linux：依次找 x-terminal-emulator / gnome-terminal / konsole / xfce4-terminal，
 *    都没有就直接运行并把输出打到 Burp 的 Output 面板
 *
 * 文件都放在 ~/.xzh_sql 下：requests/ 是请求文件；脚本也在那里。超过 7 天的旧文件在下次发送时清掉。
 *
 * 分两步：prepare（写文件、生成脚本，可离线验证）和 execute（开终端执行）。
 *
 * 本类不依赖 Burp 接口，可单独自测。
 */
public final class SqlmapLauncher {

    private SqlmapLauncher() {
    }

    /** 命令模板里的占位符：发送时替换成请求文件路径 */
    public static final String PLACEHOLDER = "%R";

    /** 默认命令模板：sqlmap 不在 PATH 时可改成 python3 sqlmap.py -r %R 等写法 */
    public static final String DEFAULT_TEMPLATE = "sqlmap -r " + PLACEHOLDER
            + " --batch --time-sec=2 --force-ssl --level=1 --risk=2 --random-agent --threads=5 --delay=1 --flush-session -v 3";

    public static final String MAC = "mac";
    public static final String WIN = "win";
    public static final String LINUX = "linux";

    private static final long KEEP_MS = 7L * 24 * 3600 * 1000;

    /** 一次发送准备好的东西：请求文件、脚本 */
    public static final class Plan {
        public final String os;
        public final List<File> requestFiles;
        /** 脚本里的命令行（%R 已替换），每条请求一行 */
        public final List<String> commands;
        public final File script;

        Plan(String os, List<File> requestFiles, List<String> commands, File script) {
            this.os = os;
            this.requestFiles = requestFiles;
            this.commands = commands;
            this.script = script;
        }
    }

    /** 插件的文件目录：<user.home>/.xzh_sql */
    public static File baseDir() {
        return new File(System.getProperty("user.home", "."), ".xzh_sql");
    }

    /** 默认命令模板（各平台相同；sqlmap 不在 PATH 时用户可在侧栏改成 python3 sqlmap.py -r %R 等写法） */
    public static String defaultCommand(String os) {
        return DEFAULT_TEMPLATE;
    }

    public static String detectCommand() {
        return DEFAULT_TEMPLATE;
    }

    public static String detectCommand(String os, String pathEnv) {
        return DEFAULT_TEMPLATE;
    }

    /**
     * 用户选了 sqlmap 的路径后自动填出来的命令模板：
     *  - 选的是目录：在里面找 sqlmap.py（其次 sqlmap、sqlmap.exe）
     *  - .py 结尾：用 python/python3 跑（sqlmap 自己会按脚本位置找数据文件，从哪个目录启动都行）
     *  - 其它按可执行文件直接跑
     * @return 命令模板；路径不存在或没找到 sqlmap 时返回 null
     */
    public static String commandForPath(String os, String path) {
        if (path == null || path.trim().isEmpty()) {
            return null;
        }
        File f = new File(path.trim());
        if (f.isDirectory()) {
            File found = null;
            for (String name : new String[]{"sqlmap.py", "sqlmap", "sqlmap.exe"}) {
                File candidate = new File(f, name);
                if (candidate.isFile()) {
                    found = candidate;
                    break;
                }
            }
            if (found == null) {
                return null;
            }
            f = found;
        } else if (!f.isFile()) {
            return null;
        }
        String absolute = f.getAbsolutePath();
        if (absolute.toLowerCase(Locale.ROOT).endsWith(".py")) {
            return (os == WIN ? "python " : "python3 ") + quote(absolute, os) + " -r " + PLACEHOLDER;
        }
        return quote(absolute, os) + " -r " + PLACEHOLDER;
    }

    public static String os(String osName) {
        String n = osName == null ? "" : osName.toLowerCase(Locale.ROOT);
        if (n.contains("win")) {
            return WIN;
        }
        if (n.contains("mac") || n.contains("darwin")) {
            return MAC;
        }
        return LINUX;
    }

    /** 把模板里的 %R 换成请求文件路径（路径里有空白或特殊字符时加引号） */
    public static String render(String template, String requestFile) {
        return render(template, requestFile, os(System.getProperty("os.name", "")));
    }

    public static String render(String template, String requestFile, String os) {
        return template.replace(PLACEHOLDER, needQuote(requestFile) ? quote(requestFile, os) : requestFile);
    }

    /** 对话框里预览用的请求文件路径（还没真正写文件） */
    public static String previewPath(File baseDir, String host) {
        return new File(new File(baseDir, "requests"),
                safeName(host) + "-" + stamp(new Date()) + "-0.raw").getAbsolutePath();
    }

    /** 第一步：写请求文件、生成脚本 */
    public static Plan prepare(String template, List<byte[]> requests, List<String> hosts, File baseDir) throws IOException {
        String os = os(System.getProperty("os.name", ""));
        String stamp = stamp(new Date());
        File requestDir = new File(baseDir, "requests");
        if (!requestDir.isDirectory() && !requestDir.mkdirs()) {
            throw new IOException("无法创建目录 " + requestDir);
        }
        List<String> commands = new ArrayList<String>();
        List<File> requestFiles = new ArrayList<File>();
        for (int i = 0; i < requests.size(); i++) {
            String host = hosts != null && i < hosts.size() && hosts.get(i) != null ? hosts.get(i) : "request";
            File requestFile = new File(requestDir, safeName(host) + "-" + stamp + "-" + i + ".raw");
            Files.write(requestFile.toPath(), requests.get(i));
            requestFiles.add(requestFile);
            commands.add(render(template, requestFile.getAbsolutePath(), os));
        }
        File script = writeScript(baseDir, commands, requestFiles, os, stamp);
        cleanup(baseDir);
        return new Plan(os, requestFiles, commands, script);
    }

    /** 第二步：打开终端执行脚本 */
    public static void execute(Plan plan, Consumer<String> out) {
        openTerminal(plan.script, plan.os, out);
    }

    /** 一步到位：准备 + 执行 */
    public static void launch(String template, List<byte[]> requests, List<String> hosts, File baseDir, Consumer<String> out) {
        Plan plan;
        try {
            plan = prepare(template, requests, hosts, baseDir);
        } catch (IOException e) {
            out.accept("[xzh SQL] sqlmap 启动失败: " + e);
            return;
        }
        for (File f : plan.requestFiles) {
            out.accept("[xzh SQL] sqlmap 请求文件: " + f.getAbsolutePath());
        }
        out.accept("[xzh SQL] sqlmap 执行: " + String.join(" ; ", plan.commands));
        execute(plan, out);
    }

    /** 生成终端里要执行的脚本，返回脚本文件 */
    public static File writeScript(File dir, List<String> commands, List<File> requestFiles, String os, String stamp)
            throws IOException {
        boolean win = os == WIN;
        File script = new File(dir, "sqlmap-" + stamp + (win ? ".bat" : ".command"));
        StringBuilder sb = new StringBuilder();
        String eol = win ? "\r\n" : "\n";
        if (win) {
            sb.append("@echo off").append(eol);
            // 脚本按 UTF-8 保存：切到 65001，中文用户名/路径才不会乱码
            sb.append("chcp 65001 >nul").append(eol);
        } else {
            sb.append("#!/bin/bash").append(eol);
        }
        for (String command : commands) {
            sb.append(command).append(eol);
        }
        String first = requestFiles.isEmpty() ? "" : requestFiles.get(0).getAbsolutePath();
        sb.append(win ? "echo." : "echo").append(eol);
        if (win) {
            sb.append("echo [xzh SQL] sqlmap 已结束，请求文件: ").append(first).append(eol);
        } else {
            sb.append("echo \"[xzh SQL] sqlmap 已结束，请求文件: ").append(insideDoubleQuotes(first)).append("\"").append(eol);
        }
        Files.write(script.toPath(), sb.toString().getBytes(StandardCharsets.UTF_8));
        if (!win && !script.setExecutable(true)) {
            throw new IOException("无法给脚本加执行权限: " + script);
        }
        return script;
    }

    /**
     * 打开终端执行脚本的命令行
     * @param pathEnv 在 PATH 里找终端程序（Linux 用）；null 表示不找
     * @return Linux 上找不到可用终端返回 null
     */
    public static List<String> terminalCommand(String os, File script, String pathEnv) {
        String path = script.getAbsolutePath();
        if (os == MAC) {
            return Arrays.asList("open", "-a", "Terminal", path);
        }
        if (os == WIN) {
            // start 的第一个带引号参数是窗口标题；/k 让窗口在脚本跑完后保留
            return Arrays.asList("cmd.exe", "/c", "start", "\"sqlmap\"", "cmd.exe", "/k", path);
        }
        String[][] candidates = {
                {"x-terminal-emulator", "-e"},
                {"gnome-terminal", "--"},
                {"konsole", "-e"},
                {"xfce4-terminal", "-e"},
                {"terminator", "-e"},
        };
        for (String[] candidate : candidates) {
            if (onPath(candidate[0], pathEnv)) {
                return Arrays.asList(candidate[0], candidate[1], path);
            }
        }
        return null;
    }

    static void openTerminal(File script, String os, Consumer<String> out) {
        List<String> command = terminalCommand(os, script, System.getenv("PATH"));
        if (command == null) {
            out.accept("[xzh SQL] 没有找到可用的终端，直接在 Output 面板运行");
            runScript(script, os, out, true);
            return;
        }
        try {
            final Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
            // open / start 很快返回；收尾一下避免留下僵尸进程，启动失败时的报错也能看到
            Thread reaper = new Thread(() -> drain(process, "[xzh SQL] ", out, false), "xzh-sql-sqlmap-open");
            reaper.setDaemon(true);
            reaper.start();
        } catch (IOException e) {
            out.accept("[xzh SQL] 打开终端失败（" + String.join(" ", command) + "）: " + e);
            runScript(script, os, out, true);
        }
    }

    /**
     * 不开终端，直接运行脚本，输出逐行交给 out
     * @param async true 时在新线程里跑，立即返回
     */
    public static void runScript(File script, String os, Consumer<String> out, boolean async) {
        Runnable job = () -> {
            List<String> command = os == WIN
                    ? Arrays.asList("cmd.exe", "/c", script.getAbsolutePath())
                    : Arrays.asList("/bin/bash", script.getAbsolutePath());
            try {
                Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
                drain(process, "[sqlmap] ", out, true);
                out.accept("[xzh SQL] sqlmap 已结束，退出码 " + process.exitValue());
            } catch (Exception e) {
                out.accept("[xzh SQL] sqlmap 运行失败: " + e);
            }
        };
        if (async) {
            Thread runner = new Thread(job, "xzh-sql-sqlmap-run");
            runner.setDaemon(true);
            runner.start();
        } else {
            job.run();
        }
    }

    /** 清掉目录里超过 7 天的请求文件和脚本 */
    public static void cleanup(File baseDir) {
        cleanup(new File(baseDir, "requests"), System.currentTimeMillis() - KEEP_MS);
        cleanup(baseDir, System.currentTimeMillis() - KEEP_MS);
    }

    private static void cleanup(File dir, long olderThan) {
        File[] files = dir.listFiles();
        if (files == null) {
            return;
        }
        for (File f : files) {
            String n = f.getName();
            boolean ours = n.endsWith(".raw") || n.startsWith("sqlmap-");
            if (f.isFile() && ours && f.lastModified() < olderThan && !f.delete()) {
                // 删不掉就算了，下次再试
            }
        }
    }

    private static void drain(Process process, String prefix, Consumer<String> out, boolean wait) {
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                out.accept(prefix + line);
            }
            if (wait) {
                process.waitFor();
            }
        } catch (Exception ignore) {
            // 收尾失败不影响已经打开的终端
        }
    }

    private static boolean onPath(String program, String pathEnv) {
        if (pathEnv == null) {
            return false;
        }
        for (String dir : pathEnv.split(File.pathSeparator)) {
            if (new File(dir, program).canExecute() || new File(dir, program + ".exe").canExecute()) {
                return true;
            }
        }
        return false;
    }

    private static boolean needQuote(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= ' ' || c == '"' || c == '\'' || c == '\\' || c == '$' || c == '`' || c > 126) {
                return true;
            }
        }
        return s.isEmpty();
    }

    /** 路径里有空白或特殊字符时加引号：bash 下转义引号和 $ `，cmd.exe 下直接包双引号 */
    static String quote(String s, String os) {
        if (os == WIN) {
            return "\"" + s + "\"";
        }
        return shellQuote(s);
    }

    static String shellQuote(String s) {
        return "\"" + insideDoubleQuotes(s) + "\"";
    }

    /** 放进 bash 双引号里时要转义的字符（反斜杠、双引号、$、反引号） */
    static String insideDoubleQuotes(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("$", "\\$").replace("`", "\\`");
    }

    /** 文件名里只留字母、数字、点、横线 */
    public static String safeName(String s) {
        if (s == null || s.isEmpty()) {
            return "request";
        }
        StringBuilder sb = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            sb.append(c == '.' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    ? c : '_');
        }
        return sb.length() > 80 ? sb.substring(0, 80) : sb.toString();
    }

    private static String stamp(Date date) {
        return new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(date);
    }
}
