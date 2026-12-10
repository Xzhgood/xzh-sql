# xzh SQL

<p align="left">
  <img alt="platform" src="https://img.shields.io/badge/Burp%20Suite-Montoya%20API-orange">
  <img alt="java" src="https://img.shields.io/badge/Java-17-blue">
  <img alt="license" src="https://img.shields.io/badge/License-MIT-green">
</p>

**xzh SQL** 是一款 Burp Suite SQL 注入检测插件：三档检测模式（轻度 / 中度 / 深度）、被动监控 Proxy / Repeater、右键发送、参数自选深度检测，以及 **sqlmap 一键联调**（自动写请求文件、开终端执行）。

> [!IMPORTANT]
> ## 郑重声明：本项目借鉴 / 二次开发自 xia SQL（瞎注）
> 本插件是在 **[xia SQL (瞎注)](https://github.com/smxiazi/xia_sql)**（作者 [@smxiazi](https://github.com/smxiazi)）基础上二次开发而来。
> **核心检测思路完全来自 xia SQL**：在每个参数后追加单引号 `'`、双单引号 `''`，纯数字参数追加 `-1`、`-0`，通过响应差异对比判断是否存在注入 —— 这一原创思想属于 xia SQL 项目。
> 没有前辈的开源分享就没有本插件，**请先给 [原项目](https://github.com/smxiazi/xia_sql) 点一个 Star**，再考虑要不要给本项目点。

## English

A Burp Suite extension (Montoya API, Java 17) for SQL injection detection with three detection levels (Light / Medium / Deep), passive monitoring of Proxy & Repeater traffic, context-menu actions, per-parameter deep scanning, and one-click sqlmap integration.

This project is a fork-style derivative of **[xia SQL (瞎注)](https://github.com/smxiazi/xia_sql)** by [@smxiazi](https://github.com/smxiazi). The core detection idea (appending `'` / `''` to every parameter, appending `-1` / `-0` to numeric values, and judging injection by response diff) is entirely credited to xia SQL. Please star the original project first. Full docs below are in Chinese.

---

## 截图演示

### 图1 · 主界面

左侧为原始流量列表（URL / 返回包长度 / 状态），中间为发出的 payload 列表（参数 / payload / 长度 / 变化 / 相似度 / 用时 / 响应码），下方 Request / Response 左右并排对照，右侧控制栏：启停开关、三档模式单选、白名单 / 黑名单、发包限速、sqlmap 配置、报错注入 payload 速查。

<img width="100%" alt="主界面" src="assets/01-main.png">

### 图2 · 轻度检测

默认模式。对 `id=1` 发出 `1'`、`1''`、`1-1`、`1-0` 共 4 个 payload（xia SQL 经典套路），通过相似度与长度差分给出 `✔` 标记，状态列显示 `轻度 end!`。

<img width="100%" alt="轻度检测" src="assets/02-light-detect.png">

### 图3 · 中度检测

在轻度基础上自动走完策略链：报错 PoC（`"`、`%DF'`、`%DF"`、`\`、`` ` ``）、字符回声确认、数字运算、order by 链、布尔链；参数无戏立即短路放弃，不浪费请求。

<img width="100%" alt="中度检测" src="assets/03-medium-detect.png">

### 图4 · 深度检测

只发深度模板全集（每参数固定 50 个）：基准探针 → 布尔真假对 → 报错回显（md5 标记）→ 时间盲注（MySQL / PostgreSQL / MSSQL / Oracle / SQLite 各自专属语法，命中类型即库指纹）→ 宽字节 / 转义。截图中 `(select*from(select+sleep(5)...)` 命中 `✔ time_mysql`。

<img width="100%" alt="深度检测" src="assets/04-deep-detect.png">

### 图5 · 插件右键功能

在 Proxy / Repeater 中右键 → `Extensions` → `xzh SQL V4.0`：一键发送到轻度 / 中度 / 深度检测，或选择参数后深度检测，或直接转发给 sqlmap。

<img width="100%" alt="插件右键功能" src="assets/05-context-menu.png">

### 图6 · 可自主选择参数进入深度检测

右键「选择参数发送到深度检测...」弹窗列出 URL / Body / JSON（含嵌套路径与同名键）中的可测参数，勾选后只测勾选项。深度检测请求量大（每参数 50 个、时间盲注每包等 5 秒），按参数精挑细选更省流量。

<img width="100%" alt="选择参数深度检测" src="assets/06-param-select-deep.png">

### 图7 · 转发到 sqlmap

右键「发送到 sqlmap」：弹窗确认命令（`%R` 自动替换为请求文件路径，改过的命令自动记住），确认后写请求文件、开新终端自动执行 sqlmap。

<img width="100%" alt="发送到 sqlmap" src="assets/07-sqlmap-dialog.png">

sqlmap 在新终端窗口自动启动并载入请求文件：

<img width="100%" alt="sqlmap 自动执行" src="assets/08-sqlmap-running.png">

---

## 功能特性

- **三档检测模式（单选）**：

| 模式 | 内容 | 请求量 |
|---|---|---|
| **轻度检测**（默认） | `'`、`''`，纯数字参数追加 `-1`、`-0`（xia SQL 原版思路） | 每参数 2~4 个 |
| **中度检测** | 轻度 + 策略链：报错 PoC ×5、字符回声确认、数字运算、order by 链、布尔链；短路式，参数无戏立即放弃 | 自适应 |
| **深度检测** | 深度模板全集：基准探针、布尔真假对、报错回显（md5 标记）、时间盲注指纹、宽字节 / 转义；可开启「深度扫到即停」——确证命中即停，停下后可询问是否继续完整流程 | 每参数固定 50 个（即停更少） |

- **被动监控**：可分别勾选监控 Proxy / Repeater 流量；同包去重，静态资源后缀（105 项）自动跳过。
- **右键菜单**：Burp 里右键发送到轻度 / 中度 / 深度检测（只对该请求生效）、勾选参数深度检测、发送到 sqlmap；**插件自己的左表同样支持右键转发**——扫过的记录可直接「发送到深度检测 / 发送到深度检测(完整流程) / 选择参数发送到深度检测 / 发送到 sqlmap」；下方 Request/Response 编辑器里右键也可转发（消息只带请求一半时，自动配对表里记录的响应包）。
- **sqlmap 一键联调**：`%R` 占位符自动替换为请求文件路径；支持「选择 sqlmap 路径自动填命令」；命令跨会话记忆；Windows / macOS / Linux 均自动开对应终端。
- **JSON 自扫描**：嵌套对象、数组、二维数组、同名键（`id`、`id#1` 各测各的）、宽松写法都支持；数字值自动加引号保证请求体仍是合法 JSON。
- **相似度判断**：Levenshtein / Jaccard 自实现（阈值 0.9），比相似度不比总长度，页面随机数 / 时间戳不再误报；比较前先抹掉页面回显的探针文本。
- **时间盲注库指纹**：谁的语法真的慢了（≥4.5 秒且复测成立）命中类型就是谁 —— `time_mysql` / `time_pg` / `time_mssql` / `time_oracle` / `time_sqlite`；达梦归入 Oracle、人大金仓归入 PostgreSQL 家族指纹；三轮取两轮判定，单轮网络抖动不再漏报。
- **报错注入 payload 速查**：MySQL / MSSQL / PostgreSQL / Oracle 每库三条（出当前库名、出全部库名翻页、出当前库第一条表名），明文 / URL 编码 / JSON 字符串三种格式一键复制。
- **实用控制**：域名白名单、参数黑名单、全局发包限速（0.05~60 秒，时间盲注计时不受影响）、深度扫到即停（确证命中即停，停下后可询问是否继续完整流程）、立刻停止 / 恢复扫描（清空列表会同时复位停止状态）、删除无漏洞历史、配置持久化（Montoya Preferences）。

### 状态列与类型

格式如 `深度 end! bool_num-err_mysql-time_mysql`：

| 类型 | 来源 | 含义 |
|---|---|---|
| `char` / `num` | 轻度 | 引号对 / 数字对出现差异 |
| `error` | 全部 | 响应命中数据库报错规则（内置 96 条，含 DB2 / SQLite 等） |
| `stringsql` / `numsql` / `ordersql` / `boolsql` | 中度 | 四条策略链确认 |
| `bool_num` / `bool_quote` / `bool_dquote` | 深度 | 布尔盲注真假对差分 |
| `err_mysql` / `err_mssql` | 深度 | 报错回显里出现 md5 标记 |
| `time_mysql` / `time_pg` / `time_mssql` / `time_oracle` / `time_sqlite` | 深度 | 时间盲注 / 延迟指纹（命中类型即库指纹） |
| `widebyte` | 深度 | 宽字节 / 转义可疑，需人工确认 |

## 安装

```
Extensions -> Installed -> Add -> 选择 xzh-sql-4.0.jar -> Next
```

- 要求 **Burp Suite 2023+**（带 Montoya API），纯 Java + Swing，jar 跨平台通用，无需安装其它依赖。
- 编译产物 `xzh-sql-4.0.jar` 在仓库根目录，也可到 [Releases](../../releases) 下载。

## sqlmap 联调

- 侧栏 `sqlmap命令` 输入框中 `%R` 会替换成请求文件路径；回车 / 失焦 / 点「保存配置」都会记住（Burp 重启后还在），支持 `&&` 串联。
- 默认命令：`sqlmap -r %R --batch --time-sec=2 --force-ssl --level=1 --risk=2 --random-agent --threads=5 --delay=1 --flush-session -v 3`；清空命令框再点「保存配置」即可恢复默认。
- 「选择sqlmap路径(自动填命令)」：选 `sqlmap.py` 或所在目录，自动生成对应平台的命令。
- 请求文件写在 `~/.xzh_sql/requests/`，脚本在 `~/.xzh_sql/`，超过 7 天自动清理。

## 过滤与配置

- **域名白名单**：开启后只测 URL 包含所填域名的请求（逗号分隔）。
- **参数黑名单**：列出的参数不测试（逗号分隔、忽略大小写；JSON 参数写完整路径或末段名都算）。
- **发包限速**：全局每隔 N 秒发一条 payload（支持小数），被动监听与右键发送共享节奏；等待不计入时间盲注计时，「立刻停止」可立即中断。
- Cookie 参数不测试；响应体超过 50000 字符跳过；右键发送必须有响应包（需要对比）。
- 深度检测请求量大，建议只对单个请求右键使用，**不要开深度被动扫代理**。

## 构建

```bash
./build.sh   # 产物 xzh-sql-4.0.jar（JDK 17，只含插件类，不带 Montoya API）
./test.sh    # SelfTest 204 项 + FlowTest 230 项
```

两个脚本开头的 `BURP_JAR` 需指向本机 Burp 的 jar 路径。完整使用文档见 [README-V4.md](README-V4.md)。

## 免责声明

本工具仅供 **安全研究** 与 **已授权的渗透测试** 使用。使用本工具对未授权目标进行测试属于违法行为，由此产生的一切后果由使用者自行承担，作者不承担任何责任。下载即视为同意本声明。

## 致谢

- **[xia SQL (瞎注)](https://github.com/smxiazi/xia_sql)** —— 作者 [@smxiazi](https://github.com/smxiazi)。本项目是在其基础上的二次开发，单引号 / 双引号成对探测、纯数字 `-1` / `-0` 差分等核心检测思路、以及「响应差异 + 人工确认」的轻量判断哲学全部来自 xia SQL。再次强调：**没有 xia SQL 就没有 xzh SQL**。
- [sqlmap](https://github.com/sqlmapproject/sqlmap) —— 深度验证阶段的最佳搭档。

## License

[MIT](LICENSE) © Xzh
