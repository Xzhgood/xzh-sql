#!/bin/bash
# 离线自测（先 ./build.sh）：
#   SelfTest  纯函数：相似度 / JSON 扫描 / 编码 / 请求拼接 / 报错规则 / 模板 / sqlmap 启动器 / 配置
#   FlowTest  扫描流程：用伪造的 Montoya API 把插件完整跑一遍，统计每个参数实际发出的 payload
# 两者都需要 Burp jar 提供 burp.api.montoya.* 接口（只加载接口，不启动 Burp）
BURP_JAR="/Applications/Burp Suite Professional.app/Contents/Resources/app/burpsuite_pro.jar"
cd "$(dirname "$0")"

[ -f "$BURP_JAR" ] || { echo "找不到 Burp：$BURP_JAR（换成你的 Burp 安装路径再构建）"; exit 1; }
[ -f out/burp/BurpExtender.class ] || { echo "没有构建产物（out/burp/BurpExtender.class）：先运行 ./build.sh，构建失败时先看它的报错"; exit 1; }

rm -rf out-test
mkdir -p out-test
# sourcepath 指到空目录的原因同 build.sh：别把 Burp jar 里的 API 源码也编译出来
EMPTY_DIR="$(mktemp -d)"
trap 'rmdir "$EMPTY_DIR" 2>/dev/null' EXIT
javac -Xmaxerrs 20 --release 17 -encoding UTF-8 -Xlint:-options -sourcepath "$EMPTY_DIR" -implicit:none \
      -cp "out:$BURP_JAR" -d out-test test/burptest/*.java || exit 1

java -Dfile.encoding=UTF-8 -Djava.awt.headless=true -cp "out:out-test:$BURP_JAR" burptest.SelfTest > out-test/selftest.log 2>&1
self_rc=$?
tail -1 out-test/selftest.log

java -Dfile.encoding=UTF-8 -Djava.awt.headless=true -cp "out:out-test:$BURP_JAR" burptest.FlowTest > out-test/flowtest.log 2>&1
flow_rc=$?
# 流程测试有两百多项，屏幕上只显示汇总和没通过的；完整输出在 out-test/flowtest.log
/usr/bin/grep -a "FAIL\|PASS=" out-test/flowtest.log

[ $self_rc -eq 0 ] && [ $flow_rc -eq 0 ]
