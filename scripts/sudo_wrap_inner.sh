#!/bin/sh
# 在一次性容器里（root）用真 sudo 检查 /w/new.wrap（由 sudo_wrap_check.sh 放进来）。
# 每项打印 ok 或 FAIL；有 FAIL 时退出码 1。口令在容器里随机生成，从不打印。
set -u
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq sudo >/dev/null 2>&1 || { echo "FAIL 装不上 sudo"; exit 1; }
echo "sudo: $(sudo -V | head -n 1)"
useradd -m -s /bin/sh pmt                                   # 测试账号
pw=$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')  # 随机口令（只在容器里）
echo "pmt:$pw" | chpasswd
t=$(mktemp -d); chmod 755 "$t"
cp /w/new.wrap "$t/new.wrap"
# rc.34 的包装（对照组）：先 sudo -k -S -v，再 sudo -n 执行
cat > "$t/old.wrap" <<'OLD'
IFS= read -r p; printf '%s\n' "$p" | sudo -k -S -p '' -v; s=$?; unset p; [ "$s" -eq 0 ] || exit "$s"; sudo -n -- sh -c "$1" </dev/null; s=$?; sudo -k; exit "$s"
OLD
chmod 644 "$t"/*.wrap
rule() { printf '%s\n' "$@" > /etc/sudoers.d/pmt; chmod 0440 /etc/sudoers.d/pmt; }   # 换 sudo 规则
# run <包装文件> <口令> <命令> [PATH 前缀]：以 pmt 身份、没有终端、口令一行写进 stdin，像 ssh::exec 一样
run() {
  printf '%s\n' "$2" > "$t/cmd.in"; printf '%s' "$3" > "$t/cmd"; chmod 644 "$t/cmd" "$t/cmd.in"
  su pmt -s /bin/sh -c "PATH=${4:-}\$PATH; sh -c \"\$(cat $1)\" pm-sudo \"\$(cat $t/cmd)\"" < "$t/cmd.in" >"$t/out" 2>"$t/err"
  code=$?
  out=$(cat "$t/out")
}
nfail=0
check() { if [ "$1" = yes ]; then echo "ok   $2"; else echo "FAIL $2 (code=$code out=$(head -c 200 "$t/out") err=$(head -c 200 "$t/err"))"; nfail=$((nfail+1)); fi; }
is() { [ "$1" = "$2" ] && echo yes || echo no; }

rule 'pmt ALL=(ALL) ALL'
run "$t/old.wrap" "$pw" 'id -u'
check "$( [ $code -ne 0 ] && grep -q 'password is required' "$t/err" && echo yes || echo no)" "对照：rc.34 的包装报 a password is required"
run "$t/new.wrap" "$pw" 'id -u'
check "$(is "$code:$out" "0:0")" "口令正确：命令以 root 执行"
run "$t/new.wrap" "$pw" 'cat; echo end'
check "$(is "$code:$out" "0:end")" "命令读 stdin 只读到空（读不到口令）"
run "$t/new.wrap" "$pw" 'echo "a b"; exit 7'
check "$(is "$code:$out" "7:a b")" "退出码与输出原样返回"
run "$t/new.wrap" "wrong-$pw" 'touch /tmp/ran'
check "$( [ $code -ne 0 ] && [ ! -e /tmp/ran ] && echo yes || echo no)" "口令错误：命令不执行，退出码非 0"
su pmt -s /bin/sh -c 'sudo -n true' </dev/null >/dev/null 2>&1; code=$?
check "$( [ $code -ne 0 ] && echo yes || echo no)" "执行后不留可复用的 sudo 认证"
rule 'Defaults:pmt timestamp_timeout=0' 'pmt ALL=(ALL) ALL'
run "$t/new.wrap" "$pw" 'id -u'
check "$(is "$code:$out" "0:0")" "timestamp_timeout=0 也能用"
rule 'pmt ALL=(ALL) NOPASSWD: ALL'
run "$t/new.wrap" "$pw" 'cat; id -u'
check "$(is "$code:$out" "0:0")" "NOPASSWD：命令执行，读不到口令"
rule 'pmt ALL=(ALL) ALL'
# sudo-rs（Debian 13 起有这个包）：用同一个包装，把 sudo 指向 sudo-rs
# sudo-rs 0.2.5 之前不认 -p（Ubuntu 24.04 的 0.2.2 报 invalid option），这些旧版本不支持，跳过并说明
if apt-get install -y -qq sudo-rs >/dev/null 2>&1 && [ -x /usr/bin/sudo-rs ]; then
  rsv=$(/usr/bin/sudo-rs -V 2>&1 | head -n 1 | grep -o '[0-9][0-9.]*' | head -n 1)
  echo "sudo-rs: $rsv"
fi
if [ -n "${rsv:-}" ] && [ "$(printf '%s\n0.2.5\n' "$rsv" | sort -V | head -n 1)" != 0.2.5 ]; then
  echo "skip sudo-rs $rsv（早于 0.2.5，不支持 -p，不在支持范围）"
elif [ -n "${rsv:-}" ]; then
  mkdir -p "$t/rs"; ln -s /usr/bin/sudo-rs "$t/rs/sudo"; chmod 755 "$t/rs"
  run "$t/new.wrap" "$pw" 'id -u' "$t/rs:"
  check "$(is "$code:$out" "0:0")" "sudo-rs：口令正确，命令以 root 执行"
  run "$t/new.wrap" "$pw" 'cat; echo end' "$t/rs:"
  check "$(is "$code:$out" "0:end")" "sudo-rs：命令读不到口令"
  run "$t/new.wrap" "wrong-$pw" 'touch /tmp/ran-rs' "$t/rs:"
  check "$( [ $code -ne 0 ] && [ ! -e /tmp/ran-rs ] && echo yes || echo no)" "sudo-rs：口令错误，命令不执行"
else
  echo "skip sudo-rs（这个镜像没有 sudo-rs 包）"
fi
[ "$nfail" -eq 0 ] && echo "全部通过" || { echo "$nfail 项失败"; exit 1; }
