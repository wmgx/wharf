# 参数已校验。人和 AI 共用 root 的独立 tmux 服务端，避免改动其它会话的全局选项。
session=$1 user=$2 server=$3 mode=$4
cd /root 2>/dev/null || cd /
case "${LC_ALL:-${LC_CTYPE:-$LANG}}" in
  *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) ;;
  *) unset LC_ALL LC_CTYPE; export LANG=C.UTF-8 ;;
esac
fail() {
  printf '%s\r\n' "$1" >&2
  exit 1
}
if ! command -v tmux >/dev/null 2>&1; then
  printf '正在安装 tmux，用来在关掉页面后保留会话…\r\n' >&2
  # 安装时不能读终端，否则后台进程组可能被挂起。
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive timeout 120 sh -c 'apt-get install -y -qq tmux || { apt-get update -qq && apt-get install -y -qq tmux; }' </dev/null >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then timeout 120 dnf install -y -q tmux </dev/null >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then timeout 120 yum install -y -q tmux </dev/null >/dev/null 2>&1
  elif command -v apk >/dev/null 2>&1; then timeout 120 apk add -q tmux </dev/null >/dev/null 2>&1
  fi
fi
tm() { tmux -u -L wharf "$@"; }
owner() { tm show-options -qv -t "=$session:" @wharf-user 2>/dev/null; }
if [ "$mode" = default ] && tm has-session -t "=$session" 2>/dev/null && [ "$(owner)" != "$user" ]; then
  # 修改服务器默认用户后保留旧会话，不能直接接进去。
  session=wharf-$user
fi
if ! tm has-session -t "=$session" 2>/dev/null; then
  case "$session:$mode" in
    ai-*:ai) ;;
    ai-*:*) fail 'AI 会话不存在，请先用 wharf session start 创建。' ;;
  esac
  entry=$(timeout 10 getent passwd "$user") || fail "找不到用户 $user，请检查服务器上的账号或改用 --root。"
  shell=${entry##*:}
  [ -x "$shell" ] || fail "用户 $user 的登录 shell 不可用，请检查 passwd。"
  login="exec su - $user"
  if su --help 2>&1 | grep -q -- '--whitelist-environment'; then
    login="exec su -w LANG,LC_ALL,LC_CTYPE - $user"
  fi
  if [ "$(id -u)" != 0 ] && [ "$(id -un)" = "$user" ]; then
    home=${entry%:*}
    cd "${home##*:}" || exit 1
    login='exec "$SHELL" -l'
    export SHELL="$shell"
  fi
  if ! command -v tmux >/dev/null 2>&1; then
    [ "$mode" != ai ] || fail '需要 tmux，请先在服务器安装。'
    printf 'tmux 没装上，关掉页面后会话不会保留。\r\n'
    exec sh -c "$login"
  fi
  first=$login
  if [ "$mode" = ai ]; then
    # 由外层等待登录 shell 退出，保留用户的 EXIT 陷阱和真实退出码。
    first="( $login ); printf '\033]9;${5}X%d\007' \"\$?\""
  fi
  # 服务端必须脱离临时容器的 cgroup。由已运行的服务端创建的后续窗口自然继承。
  set -- tmux -u -L wharf -f /dev/null new-session -d -P -F '#{session_id}' -s "$session" "$first" \
    ';' set-option -t "=$session:" @wharf-user "$user" \
    ';' set-option -t "=$session:" default-command "$login"
  if [ "$(id -u)" = 0 ]; then
    if [ -d /run/systemd/system ]; then
      set -- systemd-run --scope --quiet --collect "$@"
    else
      # 无 systemd 的 cgroup v2 宿主机，只移动启动 tmux 的子进程。
      set -- sh -c 'echo $$ > /sys/fs/cgroup/cgroup.procs && exec "$@"' sh "$@"
    fi
  fi
  if ! created=$(timeout 15 "$@" </dev/null) || [ "$(owner)" != "$user" ]; then
    # 同名竞争失败时没有新 ID，不能误删别人的会话。
    [ -z "$created" ] || tm kill-session -t "$created" 2>/dev/null
    fail '无法创建会话，请检查 tmux、登录 shell 和宿主机 cgroup。'
  fi
  color=$(printf %s "$server" | cksum | awk '{print 17+$1%30}')
  tm set-option -t "$created" mouse on \
    ';' set-option -t "$created" status-style "bg=colour$color,fg=white" \
    ';' set-option -t "$created" status-left-length 90 \
    ';' set-option -t "$created" status-left " $server · $user " \
    ';' set-option -t "$created" status-right ' Ctrl-b d 离开 ' 2>/dev/null || :
  tm set-option -s set-clipboard external 2>/dev/null || :
  tm set-option -s 'terminal-features[99]' 'xterm*:clipboard' 2>/dev/null || :
fi
if [ "$mode" != attach ] && [ "$(owner)" != "$user" ]; then
  fail '同名会话属于其他用户，请换一个会话名。'
fi
[ "$mode" != ai ] || exit 0
exec tmux -u -L wharf attach-session -t "=$session"
