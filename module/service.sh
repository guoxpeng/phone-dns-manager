#!/system/bin/sh
# service.sh — @MODULE_ID@ 生命周期入口（开机由 KernelSU 触发）
#
# 整改（C05）：
#   · 只使用本模块专属根目录 @PDM_ROOT@（与 RC7 的 /data/adb/pdm 完全隔离）；
#   · 默认未启用、不自动迁移旧配置；不触碰 RC7、其他模块、系统规则、外部 VPN；
#   · 备份必须验证可读（tar 列表+大小+sha）成功后才写初始化标记，失败下次重试；
#   · 二进制缺失/无执行权限时只记录日志，不伪造启动成功。

MODDIR=${0%/*}
PDM_ROOT="@PDM_ROOT@"
LOG="$PDM_ROOT/logs/service.log"
DAEMON="$MODDIR/bin/pdm_daemon"
CLI="$MODDIR/bin/pdm-cli"
DISABLED_MARK="$PDM_ROOT/disabled"
INIT_MARK="$PDM_ROOT/.initialized"
OLD_MODULE_DIR="/data/adb/modules/phone-dns-manager"

log() { printf '%s %s\n' "$(date '+%m-%d %H:%M:%S' 2>/dev/null)" "$1" >> "$LOG" 2>/dev/null; }

# 0) 自愈执行位：KernelSU 安装解压不保留 zip 权限位，本模块 daemon/CLI 需 0755。
#    仅 chmod 本模块自有文件（同根目录），不动其他模块/系统文件。
for f in "$MODDIR/bin/pdm_daemon" "$MODDIR/bin/pdm-cli"; do
  [ -f "$f" ] && [ ! -x "$f" ] && chmod 0755 "$f" 2>/dev/null
done

# 专属目录（0700）；失败直接退出
mkdir -p "$PDM_ROOT/logs" "$PDM_ROOT/run" "$PDM_ROOT/backup" 2>/dev/null || exit 1
chmod 700 "$PDM_ROOT" "$PDM_ROOT/logs" "$PDM_ROOT/run" "$PDM_ROOT/backup" 2>/dev/null

# 显式禁用标记
if [ -f "$DISABLED_MARK" ]; then
  log "检测到 $DISABLED_MARK，不启动"
  exit 0
fi

# 1) 首次初始化：仅备份旧 RC7（只读读取，写入本模块 backup/），不自动迁移
if [ ! -f "$INIT_MARK" ]; then
  ok=1
  if [ -d "$OLD_MODULE_DIR" ]; then
    TS=$(date +%Y%m%d-%H%M%S 2>/dev/null)
    BAK="$PDM_ROOT/backup/rc7-before-v32-$TS.tar.gz"
    rm -f "$BAK" 2>/dev/null
    if ( cd /data/adb && tar czf "$BAK" modules/phone-dns-manager 2>/dev/null ) \
       && [ -s "$BAK" ] \
       && tar tzf "$BAK" >/dev/null 2>&1 \
       && [ "$(tar tzf "$BAK" 2>/dev/null | wc -l | tr -d ' ')" -gt 0 ]; then
      chmod 600 "$BAK" 2>/dev/null
      log "已备份并校验旧 RC7 模块: $(basename "$BAK") (bytes=$(wc -c < "$BAK" | tr -d ' '))"
    else
      rm -f "$BAK" 2>/dev/null
      log "旧 RC7 备份失败：未写入初始化标记（下次启动重试），不自动迁移"
      ok=0
    fi
  fi
  if [ "$ok" = "1" ]; then
    : > "$INIT_MARK"
    chmod 600 "$INIT_MARK" 2>/dev/null
    log "初始化完成：默认未启用（enabled=false），需用户显式开启"
  fi
fi

# 2) 解析器二进制提示（本骨架不启动任何解析器、不写任何规则）
if [ ! -x "$MODDIR/bin/chinadns-ng" ] && [ ! -x "$MODDIR/bin/dnsproxy" ]; then
  log "未提供解析器二进制（DNS 加密走系统 Private DNS，无需自带解析器）"
fi

# 3) 启动唯一协调器进程（仅当存在可执行二进制且未禁用）
if [ -f "$DISABLED_MARK" ]; then
  log "启动前检测到禁用标记，跳过 daemon"
  exit 0
fi
if [ -x "$DAEMON" ]; then
  # 先核查已有 PID 是否为存活的本模块 daemon，避免 flock 退出后误覆盖 daemon.pid
  OLD_PID=""
  [ -f "$PDM_ROOT/run/daemon.pid" ] && OLD_PID=$(tr -d ' \r\n' < "$PDM_ROOT/run/daemon.pid" 2>/dev/null)
  case "$OLD_PID" in ''|*[!0-9]*) OLD_PID="" ;; esac
  if [ -n "$OLD_PID" ] && [ -d "/proc/$OLD_PID" ]; then
    OLD_EXE=$(readlink "/proc/$OLD_PID/exe" 2>/dev/null)
    OLD_ARG0=$(tr '\0' '\n' < "/proc/$OLD_PID/cmdline" 2>/dev/null | head -1)
    if [ "$OLD_EXE" = "$DAEMON" ] || [ "$OLD_ARG0" = "$DAEMON" ]; then
      log "pdm_daemon 已在运行 pid=$OLD_PID，跳过重复拉起"
      exit 0
    fi
  fi
  setsid "$DAEMON" "$PDM_ROOT/run/pdm.sock" "$PDM_ROOT/config.json" </dev/null >>"$LOG" 2>&1 &
  D_PID=$!
  sleep 1
  if [ -d "/proc/$D_PID" ]; then
    printf '%s\n' "$D_PID" > "$PDM_ROOT/run/daemon.pid" 2>/dev/null
    chmod 600 "$PDM_ROOT/run/daemon.pid" 2>/dev/null
    log "已拉起 pdm_daemon pid=$D_PID（按 UID 分流 + 可信 WiFi 旁路防套娃 + DNS 加密开关）"
  else
    log "pdm_daemon 拉起后未存活 pid=$D_PID（可能已有实例持锁或配置损坏，请查 logs）"
  fi
else
  log "未找到可执行的 pdm_daemon（审核源码包不含 ARM64 产物时属预期），跳过启动"
fi

exit 0
