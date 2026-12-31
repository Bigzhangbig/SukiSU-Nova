#!/system/bin/sh
# Builtin KernelSU (SukiSU) hot-switch / dynamic SELinux rule sync.
# The builtin selinux_hide owns the rule engine; never touch KSU feature 4.
MODDIR="$(cd "$(dirname "$0")" && pwd)"
PARAM="/sys/module/kernelsu/parameters/rules"
PROP="$MODDIR/module.prop"
if [ -x "$MODDIR/bin/sepolicy-diff" ]; then
  DIFFBIN="$MODDIR/bin/sepolicy-diff"
else
  DIFFBIN="$MODDIR/sepolicy-diff"
fi
BASE_DESC="SELinux 动态差异过滤（builtin KernelSU rules 接口）：出厂与实时策略自动对比，按 CLEAR_ALL / T / E / COMMIT 下发动态规则。"

update_desc() {
  [ -f "$PROP" ] || return 0
  sed -i "s#^description=.*#description=$1#" "$PROP" 2>/dev/null || true
}

rule_summary() {
  head -n 1 "$PARAM" 2>/dev/null
}

if [ ! -e "$PARAM" ]; then
  echo "! Missing $PARAM (builtin KernelSU rules interface not available)"
  exit 1
fi
if [ ! -w "$PARAM" ]; then
  echo "! Not writable: $PARAM (root required)"
  exit 1
fi

case "${1:-}" in
  off)
    # Pause dynamic filtering only; existing static backup_sepolicy fallback is untouched.
    if ! printf 'CLEAR_ALL\nCOMMIT\n' > "$PARAM"; then
      echo "! Failed to clear dynamic rules on $PARAM"
      exit 1
    fi
    echo "- Dynamic rules paused (CLEAR_ALL + COMMIT); static backup_sepolicy fallback preserved."
    STAT="$(rule_summary)"
    update_desc "[已暂停 (${STAT:-no rules})] ${BASE_DESC}"
    ;;
  ""|on|sync)
    if [ ! -x "$DIFFBIN" ]; then
      echo "! Missing executable: $DIFFBIN"
      exit 1
    fi
    echo "- Syncing dynamic SELinux policy diff to $PARAM..."
    if ! "$DIFFBIN" --apply "$PARAM" 2>&1; then
      echo "! sepolicy-diff --apply failed; static backup_sepolicy fallback preserved."
      exit 1
    fi
    STAT="$(rule_summary)"
    update_desc "[已生效${STAT:+ ($STAT)}] ${BASE_DESC}"
    ;;
  *)
    echo "usage: sh action.sh [on|off]"
    exit 1
    ;;
esac

echo "- Current rule summary ($PARAM): ${STAT:-<empty>}"
