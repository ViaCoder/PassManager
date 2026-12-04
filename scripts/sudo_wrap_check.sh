#!/bin/sh
# 用真 sudo 检查 SSH 执行器的 sudo 包装（crates/pm-service/src/ssh.rs 的 SUDO_WRAP 和 SUDO_CHECK_WRAP）。
# 在一次性容器里跑（CI 用，需要 docker）：建一个有口令的测试账号，没有终端，像经 SSH 执行一样从 stdin 交口令。
# 用法：sh scripts/sudo_wrap_check.sh debian:13 [ubuntu:24.04 ...]
set -eu
[ $# -gt 0 ] || { echo "用法：$0 <镜像>..." >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)                      # 仓库根目录
src="$root/crates/pm-service/src/ssh.rs"
# 取出 r#"…"# 里的包装脚本（这一行就是源码里的常量）
wrap=$(sed -n 's/^const SUDO_WRAP: &str = r#"\(.*\)"#;$/\1/p' "$src")
[ -n "$wrap" ] || { echo "在 $src 里找不到 SUDO_WRAP" >&2; exit 1; }
check=$(sed -n 's/^const SUDO_CHECK_WRAP: &str = r#"\(.*\)"#;$/\1/p' "$src")   # 只检查口令（sudo -v / -l）
[ -n "$check" ] || { echo "在 $src 里找不到 SUDO_CHECK_WRAP" >&2; exit 1; }
work=$(mktemp -d)                                           # 交给容器的只读目录
trap 'rm -rf "$work"' EXIT
printf '%s' "$wrap" > "$work/new.wrap"
printf '%s' "$check" > "$work/check.wrap"
cp "$root/scripts/sudo_wrap_inner.sh" "$work/inner.sh"
chmod -R a+rX "$work"
fail=0
for img in "$@"; do
  echo "== $img"
  # -i 不加 -t：容器里没有终端，和 SSH exec 一样
  docker run --rm -i -v "$work:/w:ro" "$img" sh /w/inner.sh </dev/null || fail=1
done
exit "$fail"
