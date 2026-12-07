#!/bin/bash
# xzh SQL V4.0 构建脚本（离线，直接对本机 Burp 自带的 Montoya API 编译，目标 JDK 17）
# 产物：xzh-sql-4.0.jar，Burp 中 Extensions -> Add 加载
set -e

BURP_JAR="/Applications/Burp Suite Professional.app/Contents/Resources/app/burpsuite_pro.jar"
cd "$(dirname "$0")"

[ -f "$BURP_JAR" ] || { echo "找不到 Burp：$BURP_JAR（换成你的 Burp 安装路径再构建）"; exit 1; }

rm -rf out
mkdir -p out
find src -name "*.java" | sort > sources.txt

# Burp 的 jar 里除了 API 的 .class 还带着同一套 API 的 .java 源码。不指定 sourcepath 时，
# javac 会到 classpath 上找源码，把这些 API 源码也编译进 out，最后被打进插件 jar。
# 插件里再带一份 burp.api.montoya.* 会和 Burp 自己的类重复，加载时可能类型不兼容，
# 所以把 sourcepath 指到一个空目录：只编译 sources.txt 里插件自己的源码。
EMPTY_DIR="$(mktemp -d)"
# 构建失败时不留下旧的 jar，免得误以为已经编译进去了
trap 'rc=$?; rmdir "$EMPTY_DIR" 2>/dev/null; [ $rc -eq 0 ] || rm -f xzh-sql-4.0.jar' EXIT
javac -Xmaxerrs 20 --release 17 -encoding UTF-8 -Xlint:-options -sourcepath "$EMPTY_DIR" -implicit:none \
      -cp "$BURP_JAR" -d out @sources.txt

if [ -d out/burp/api ]; then
    echo "构建失败：out/burp/api 下混进了 Montoya API 的类，插件 jar 里不能带它们"
    exit 1
fi

jar cf xzh-sql-4.0.jar -C out .
echo "构建完成: xzh-sql-4.0.jar（$(find out -name '*.class' | wc -l | tr -d ' ') 个类，$(du -h xzh-sql-4.0.jar | cut -f1)）"
