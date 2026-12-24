#!/usr/bin/env bash
# 可移植性自证（一条命令，数字全部本脚本现读；不手抄任何回显）
#
# 口径（两条，缺一不可）：
#   ① 静态：可执行物里不许有本机家目录路径 / 主机名 / 内网 IP / 密钥
#      规则直接复用 tools/privacy_scan.py（占位豁免 /home/user/、供应商名口径都在那里），
#      本脚本只做分类聚合，不另写正则。
#   ② 动态：cp -a 到临时目录，用 env HOME=<空目录> PATH=/usr/bin:/bin make ci 跑一遍
#      —— 换掉 HOME 与 PATH，本机私有环境就进不去。
#
# 用法：
#   bash scripts/portability_check.sh                        # 只测本仓
#   bash scripts/portability_check.sh ../some-clone ...      # 顺带测同级 clone（按 git remote 认仓名）
#   bash scripts/portability_check.sh --verify-doc           # 把 docs/PORTABILITY.md 里
#        # portability:matrix 标记块的表逐行与实测比对（按仓名在同级目录找 clone），数字漂移即红
#        # 找不到 clone 无法核对 ⇒ **也判红**（SKIP 不许当通过：核不了就是没证）
#   bash scripts/portability_check.sh --selftest             # 自查这道文档闸本身会红不会白
#        # （假造一行「不存在的仓」跑 --verify-doc，必须非 0；把 skip 改回 0 的变异当场失败）
#   PORTABILITY_CLONES="仓名=/路径,..." 可显式指定 clone 位置（同级目录里找不到时用）
#   PORTABILITY_DOC=<path> 可指定要比对的文档（默认 docs/PORTABILITY.md；selftest 用）
#
# 退出码：0 全部 PASS 且有文档行被实测｜1 有 FAIL / 文档漂移 / 文档行无法核对｜2 用法/环境错误
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCAN="$ROOT/tools/privacy_scan.py"
DOC="${PORTABILITY_DOC:-$ROOT/docs/PORTABILITY.md}"
WORK="$(python3 -c 'import tempfile; print(tempfile.mkdtemp(prefix="portcheck-"))')"
trap 'rm -rf "$WORK"' EXIT

VERIFY=0
SELFTEST=0
TARGETS=()
for a in "$@"; do
  case "$a" in
    --verify-doc) VERIFY=1 ;;
    --selftest) SELFTEST=1 ;;
    -h|--help) sed -n '2,/^set -u$/p' "${BASH_SOURCE[0]}" | sed '$d'; exit 0 ;;
    *) TARGETS+=("$a") ;;
  esac
done

command -v python3 >/dev/null 2>&1 || { echo "ERROR 缺 python3（本仓不静默降级）"; exit 2; }

# ------------------------------------------------ 小工具
repo_name() {   # $1=目录 → 仓名（git remote 末段，退化为目录名）
  local n
  n="$(git -C "$1" remote get-url origin 2>/dev/null | sed 's|.*/||; s|\.git$||')"
  [ -n "$n" ] || n="$(basename "$1")"
  echo "$n"
}

resolve_repo() { # $1=仓名 → 目录路径；找不到就不输出
  local want="$1" d n
  [ "$(repo_name "$ROOT")" = "$want" ] && { echo "$ROOT"; return; }
  if [ -n "${PORTABILITY_CLONES:-}" ]; then
    for pair in $(printf '%s' "$PORTABILITY_CLONES" | tr ',' ' '); do
      case "$pair" in "$want="*) echo "${pair#*=}"; return ;; esac
    done
  fi
  for d in "$ROOT"/../*/; do
    [ -d "$d" ] || continue
    n="$(repo_name "${d%/}")"
    [ "$n" = "$want" ] && { echo "${d%/}"; return; }
  done
}

# ------------------------------------------------ 测量：结果写进全局变量
HITS=""; VENDOR=""; CI_RC=""; NOTE=""

static_probe() {   # $1=路径；HITS=可移植性相关类（PATH/HOST/IP/SECRET），VENDOR 单列
  local out rc
  out="$(python3 "$SCAN" --root "$1" 2>&1)"; rc=$?
  if ! printf '%s\n' "$out" | grep -qE '^TOTAL [0-9]+$'; then
    HITS="ERROR"; VENDOR="ERROR"; NOTE="privacy_scan rc=$rc 无 TOTAL 行（不许当成 0）"
    printf '%s\n' "$out" | tail -3 | sed 's/^/    scan| /'
    return 1
  fi
  HITS="$(printf '%s\n' "$out" | awk -F'\t' '$1=="PATH"||$1=="HOST"||$1=="IP"||$1=="SECRET"{c++} END{print c+0}')"
  VENDOR="$(printf '%s\n' "$out" | awk -F'\t' '$1=="VENDOR"{c++} END{print c+0}')"
  if [ "$HITS" != "0" ]; then
    printf '%s\n' "$out" | awk -F'\t' '$1=="PATH"||$1=="HOST"||$1=="IP"||$1=="SECRET"' \
      | head -5 | tr '\t' ' ' | sed 's/^/    hit| /'
  fi
  [ "$VENDOR" != "0" ] && NOTE="${NOTE:+$NOTE；}VENDOR 命中 $VENDOR（发布口径项，不计入可移植性）"
  return 0
}

dynamic_probe() {  # $1=路径；CI_RC=数字 / n.a.（无 ci 目标）/ ERROR
  local src dst rc
  src="$(cd "$1" && pwd)"
  if ! grep -qE '^ci:' "$src/Makefile" 2>/dev/null; then
    CI_RC="n.a."; NOTE="${NOTE:+$NOTE；}无 Makefile ci 目标"
    return 0
  fi
  dst="$WORK/$(basename "$src")"
  rm -rf "$dst"; mkdir -p "$dst" "$WORK/emptyhome"
  if ! cp -a "$src/." "$dst/" 2>/dev/null; then
    CI_RC="ERROR"; NOTE="${NOTE:+$NOTE；}cp -a 失败"; return 1
  fi
  ( cd "$dst" && env HOME="$WORK/emptyhome" PATH=/usr/bin:/bin make ci ) > "$WORK/ci.log" 2>&1
  rc=$?
  CI_RC="$rc"
  tail -2 "$WORK/ci.log" | sed 's/^/    ci| /'
  [ "$rc" -eq 0 ]
}

verdict_of() {     # 依 HITS/CI_RC 出结论：PASS 要求两维都验过；某一维没验就只能 SKIP，不许记绿
  if [ "$HITS" = "0" ]; then
    case "$CI_RC" in
      0)    echo "PASS" ;;
      n.a.) echo "SKIP(n.a.)" ;;   # 没有 ci 目标 ⇒ 这一维没验；记成 PASS 就是假绿
      *)    echo "FAIL" ;;
    esac
  else
    echo "FAIL"                    # 含 HITS=ERROR（扫描器没给 TOTAL 行）：fail-closed
  fi
}

measure_one() {    # $1=路径 $2=展示名；结果在 HITS/CI_RC/NOTE
  HITS=""; VENDOR=""; CI_RC=""; NOTE=""
  echo "== $2（$1）" >> "$WORK/detail.txt"
  static_probe "$1" >> "$WORK/detail.txt" 2>&1 || true
  dynamic_probe "$1" >> "$WORK/detail.txt" 2>&1 || true
  echo "   结果| 命中=$HITS vendor=$VENDOR ci_rc=$CI_RC → $(verdict_of)${NOTE:+（$NOTE）}" >> "$WORK/detail.txt"
}

# ------------------------------------------------ 逐仓跑：打印可粘贴的矩阵行
matrix_rows() {
  local p name
  for p in "$@"; do
    if [ ! -d "$p" ]; then
      printf '| `%s` | 未测量 | 未测量 | 未测量 |\n' "$(basename "$p")"
      continue
    fi
    name="$(repo_name "$p")"
    measure_one "$p" "$name"
    printf '| `%s` | %s | %s | %s |\n' "$name" "$HITS" "$CI_RC" "$(verdict_of)"
  done
}

# ------------------------------------------------ 文档比对（防手抄漂移）
doc_rows() {
  sed -n '/<!-- portability:matrix -->/,/<!-- \/portability:matrix -->/p' "$DOC" \
    | grep -E '^\| *`' \
    | sed 's/`//g; s/^[[:space:]]*|[[:space:]]*//; s/[[:space:]]*|[[:space:]]*$//; s/[[:space:]]*|[[:space:]]*/|/g'
}

verify_doc() {
  local name want_hits want_rc want_v path bad=0 n=0 skip=0
  [ -f "$DOC" ] || { echo "ERROR 没有 $DOC"; return 2; }
  local rows; rows="$(doc_rows)"
  [ -n "$rows" ] || { echo "ERROR 文档里没有 portability:matrix 标记块"; return 2; }
  while IFS='|' read -r name want_hits want_rc want_v; do
    [ -z "${name:-}" ] && continue
    n=$((n + 1))
    path="$(resolve_repo "$name")"
    if [ -z "$path" ]; then
      printf 'DOC-CHECK|%-30s|未测量（同级目录找不到该仓 clone）|SKIP\n' "$name"
      skip=$((skip + 1)); continue
    fi
    measure_one "$path" "$name"
    if [ "$HITS" = "$want_hits" ] && [ "$CI_RC" = "$want_rc" ] && [ "$(verdict_of)" = "$want_v" ]; then
      printf 'DOC-CHECK|%-30s|命中=%s ci_rc=%s %s|PASS\n' "$name" "$HITS" "$CI_RC" "$(verdict_of)"
    else
      printf 'DOC-CHECK|%-30s|文档 命中=%s ci_rc=%s %s → 实测 命中=%s ci_rc=%s %s|FAIL\n' \
        "$name" "$want_hits" "$want_rc" "$want_v" "$HITS" "$CI_RC" "$(verdict_of)"
      bad=$((bad + 1))
    fi
  done <<< "$rows"
  echo "SUMMARY doc-check rows=$n mismatch=$bad skipped=$skip"
  if [ "$skip" -gt 0 ]; then
    echo "FAIL doc-check：$skip 行无法核对（同级目录找不到该仓 clone）——SKIP 不许当通过；"
    echo "     用 PORTABILITY_CLONES=\"仓名=/路径\" 指定 clone 后重跑"
    return 1
  fi
  [ "$bad" -eq 0 ] || return 1
  [ "$n" -gt 0 ] || { echo "FAIL doc-check：文档里一行可核的都没有"; return 1; }
}

# 自查：假造一行「不存在的仓」，--verify-doc 必须非 0（把 skip 改回「当通过」的变异在这里当场失败）
selftest() {
  local tmp doc rc
  tmp="$(python3 -c 'import tempfile; print(tempfile.mkdtemp(prefix="portselftest-"))')"
  doc="$tmp/PORTABILITY.md"
  {
    echo '<!-- portability:matrix -->'
    echo '| 仓 | 路径/主机名/IP/密钥命中 | 干净环境 ci_rc | 结论 |'
    echo '|---|---:|---|---|'
    echo '| `no-such-repo-xyz` | 0 | 0 | PASS |'
    echo '<!-- /portability:matrix -->'
  } > "$doc"
  DOC="$doc" verify_doc > "$tmp/out" 2>&1; rc=$?
  cat "$tmp/out"
  # 第二组（外部评审核实的两处真缺陷）：①SECRET 命中必须计入命中并判 FAIL——此前 awk 只认 KEY 分类，
  # 而 privacy_scan 发出的分类里根本没有 KEY ⇒ SECRET 永远进不了 HITS；②n.a. 不许记 PASS（那是「这维没验」）
  local sdir cdir rows2
  sdir="$tmp/synth_secret"; cdir="$tmp/synth_clean"
  mkdir -p "$sdir" "$cdir"
  printf 'API = "%s%s"\n' "s""k-" "$(python3 -c 'print("A"*24)')" > "$sdir/app.py"
  printf 'x = 1\n' > "$cdir/app.py"
  rows2="$(matrix_rows "$sdir" "$cdir")"
  printf '%s\n' "$rows2" | grep -q '| 1 | n.a. | FAIL |' \
    || { echo "SELFTEST FAIL：合成仓有 SECRET 命中却没判 FAIL（命中被分类表吞掉）"; printf '%s\n' "$rows2"; rm -rf "$tmp"; return 1; }
  printf '%s\n' "$rows2" | grep -q '| 0 | n.a. | SKIP(n.a.) |' \
    || { echo "SELFTEST FAIL：无 ci 目标的干净仓没记 SKIP(n.a.)"; printf '%s\n' "$rows2"; rm -rf "$tmp"; return 1; }
  printf '%s\n' "$rows2" | grep -q '| PASS |' \
    && { echo "SELFTEST FAIL：n.a. 行仍出现 PASS"; printf '%s\n' "$rows2"; rm -rf "$tmp"; return 1; }
  echo "SELFTEST portability-verdict OK：SECRET⇒命中=1 FAIL / 干净+n.a.⇒SKIP(n.a.)（不再记 PASS）"
  rm -rf "$tmp"
  [ "$rc" -ne 0 ] || { echo "SELFTEST FAIL：缺 clone 的 SKIP 被当成通过（rc=0）"; return 1; }
  echo "SELFTEST portability-docgate OK：缺 clone ⇒ rc=$rc（非 0）"
  return 0
}

# ------------------------------------------------ 主流程
if [ "${#TARGETS[@]}" -eq 0 ]; then TARGETS=("$ROOT"); fi
PATHS=()
for a in "${TARGETS[@]}"; do
  [ -d "$a" ] && a="$(cd "$a" && pwd)"
  case " ${PATHS[*]:-} " in *" $a "*) continue ;; esac
  PATHS+=("$a")
done
case " ${PATHS[*]} " in *" $ROOT "*) ;; *) PATHS=("$ROOT" "${PATHS[@]}") ;; esac

if [ "$SELFTEST" -eq 1 ]; then
  selftest; exit $?
fi

echo "<!-- portability:matrix -->"
echo "| 仓 | 路径/主机名/IP/密钥命中 | 干净环境 ci_rc | 结论 |"
echo "|---|---:|---|---|"
ROWS="$(matrix_rows "${PATHS[@]}")"
printf '%s\n' "$ROWS" | grep '^| `' || true
echo "<!-- /portability:matrix -->"
if [ -s "$WORK/detail.txt" ]; then
  echo
  echo "逐仓明细（脚本现读的命中行与 ci 尾行）："
  cat "$WORK/detail.txt"
fi
total=$(printf '%s\n' "$ROWS" | grep -c '^| `') || true
pass=$(printf '%s\n' "$ROWS" | grep -c '| PASS |') || true
fail=$(printf '%s\n' "$ROWS" | grep -c '| FAIL |') || true
skip=$(printf '%s\n' "$ROWS" | grep -cE '\| 未测量 \||SKIP') || true   # SKIP(n.a.) 也是「没验」，不进 pass
echo "SUMMARY portability rows=$total pass=$pass fail=$fail skip=$skip 口径=privacy_scan 规则 + 空 HOME make ci"
rc=0
[ "$fail" -eq 0 ] || rc=1
# G3（2026-12-24）：三项加严扫描——出包引用 / ~/.hermes 硬编码 / host_only 规则开关
if [ -f "$ROOT/tools/portability_extra.py" ]; then
  echo
  echo "<!-- portability:extra -->"
  _extra_out="$(cd "$ROOT" && python3 tools/portability_extra.py 2>&1)"; _extra_rc=$?
  printf '%s\n' "$_extra_out"
  echo "SUMMARY portability_extra rc=$_extra_rc"
  [ "$_extra_rc" -eq 0 ] || rc=1
  echo
  echo "<!-- portability:probe-unknown-home -->"
  _probe_out="$(cd "$ROOT" && python3 tools/portability_extra.py --probe-unknown-home 2>&1)"; _probe_rc=$?
  printf '%s\n' "$_probe_out"
  echo "SUMMARY portability_probe rc=$_probe_rc"
  [ "$_probe_rc" -eq 0 ] || rc=1
fi
if [ "$VERIFY" -eq 1 ]; then verify_doc || rc=1; fi
exit "$rc"
