#!/bin/sh
# 此脚本由控制面授权后经 HostExec 运行。回滚由宿主机 systemd 定时器接管。
set -eu
umask 077
phase=$1
run=$2
shift 2
case "$run" in ''|*[!a-zA-Z0-9_-]*) exit 2;; esac
root=/var/lib/wharf/protection
units=/etc/systemd/system
case "$phase" in
  apply|confirm|rollback) ;;
  *) exit 2;;
esac
mkdir -p -- "$root"
[ ! -L "$root" ] || exit 2
dir=$root/$run
unit=wharf-protection-$run

disarm() {
  systemctl disable --now "$unit.timer" >/dev/null 2>&1 || :
  rm -f -- "$units/$unit.timer" "$units/$unit.service"
  systemctl daemon-reload
}

exec 9>"$root/lock"
flock -w 8 9

case "$phase" in
  confirm|rollback)
    if [ ! -d "$dir" ]; then
      [ "$phase" = rollback ] && exit 0
      echo "找不到可确认的宿主机变更" >&2
      exit 3
    fi
    if [ "$phase" = confirm ]; then
      [ -f "$dir/applied" ] && [ ! -f "$dir/rolled-back" ] || exit 3
      touch "$dir/confirmed"
    else
      /bin/sh "$dir/undo" locked
    fi
    disarm
    if [ "$phase" = confirm ] && [ -f "$dir/netns" ] && mountpoint -q "$dir/netns"; then
      umount "$dir/netns"
    fi
    exit 0
  ;;
esac

delay=$1
operation=$2
shift 2
command -v systemctl >/dev/null
[ -d "$units" ]
case "$delay" in ''|*[!0-9]*) exit 2;; esac
mkdir -- "$dir"
cd "$dir"
cat >undo <<'SH'
set -eu
dir=$(dirname "$0")
cd "$dir"
if [ "${1:-}" != locked ]; then
  exec 9>../lock
  flock -w 15 9
fi
[ ! -f rolled-back ] || exit 0
[ "${1:-}" = locked ] || [ ! -f confirmed ] || exit 0
SH

snapshot() {
  target=$1 label=$2
  [ ! -L "$target" ] || exit 3
  if [ -f "$target" ]; then
    cp -p -- "$target" "$label.old"
    printf "cp -p -- '%s.old' '%s.wharf-restore'\nmv -f -- '%s.wharf-restore' '%s'\n" "$label" "$target" "$target" "$target" >>undo
  else
    printf "rm -f -- '%s'\n" "$target" >>undo
  fi
}

install_file() {
  install -m "$3" -- "$1" "$2.wharf-new"
  mv -f -- "$2.wharf-new" "$2"
}

case "$operation" in
  ssh)
    user=$1
    disable=$2
    keys=$3
    connection=user=$user,host=localhost,addr=127.0.0.1
    getent passwd "$user" >/dev/null
    command -v ssh-keygen >/dev/null
    command -v sshd >/dev/null
    [ -d /etc/ssh/sshd_config.d ] && [ ! -L /etc/ssh/sshd_config.d ]
    service=sshd.service
    if ! systemctl is-active --quiet "$service"; then
      service=ssh.service
      systemctl is-active --quiet "$service"
    fi
    mkdir -m 755 -p /etc/ssh/wharf_authorized_keys
    [ ! -L /etc/ssh/wharf_authorized_keys ]
    keypath=/etc/ssh/wharf_authorized_keys/$user
    config=/etc/ssh/sshd_config.d/00-wharf-$user.conf
    snapshot "$keypath" keys
    snapshot "$config" config
    if [ -f config.old ] && grep -Eq '^ *PasswordAuthentication no$' config.old; then
      disable=1
    fi
    if [ "$disable" = 1 ]; then
      [ -n "$keys" ] || { echo "关闭密码登录时需要保留纳管公钥" >&2; exit 3; }
    fi
    printf 'sshd -t\nsystemctl reload %s\n' "$service" >>undo
    printf '%s\n' "$keys" >keys.new
    if [ -n "$keys" ]; then
      while IFS= read -r key; do
        printf '%s\n' "$key" >verify.key
        ssh-keygen -lf verify.key >/dev/null
      done <keys.new
    fi
    existing=$(sshd -T -C "$connection" | awk -v own="$keypath" '$1=="authorizedkeysfile" {for(i=2;i<=NF;i++)if($i!=own && $i!="none")printf " %s",$i}')
    [ -n "$existing" ]
    printf 'Match User %s\n  AuthorizedKeysFile%s %s\n' "$user" "$existing" "$keypath" >config.new
    if [ "$disable" = 1 ]; then
      printf '  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n' >>config.new
    fi
    printf 'Match all\n' >>config.new
  ;;
  firewall)
    command -v nft >/dev/null
    nft list tables >/dev/null
    if nft list table inet wharf_host_guard >firewall.old 2>/dev/null; then
      printf 'delete table inet wharf_host_guard\n' >firewall.new
    else
      : >firewall.old
      : >firewall.new
    fi
    cat >>undo <<'SH'
if nft list table inet wharf_host_guard >/dev/null 2>&1; then
  printf 'delete table inet wharf_host_guard\n' >firewall.restore
else
  : >firewall.restore
fi
cat firewall.old >>firewall.restore
nft -f firewall.restore
SH
    {
      printf 'table inet wharf_host_guard {\n chain input {\n  type filter hook input priority -10; policy accept;\n'
      printf '  iifname { "lo", "tailscale0" } accept\n'
      printf '  ct state { established, related } accept\n'
      for rule do
        printf '  %s saddr %s drop\n' "${rule%% *}" "${rule#* }"
      done
      printf ' }\n}\n'
    } >firewall.rules
    cat firewall.rules >>firewall.new
    nft -c -f firewall.new
    rules=$root/firewall.nft
    loader=$root/load-firewall
    firewall_unit=wharf-host-firewall.service
    snapshot "$rules" rules
    snapshot "$loader" loader
    snapshot "$units/$firewall_unit" firewall-unit
    if systemctl is-enabled --quiet "$firewall_unit"; then
      printf 'systemctl daemon-reload\nsystemctl enable %s\n' "$firewall_unit" >>undo
    else
      printf "rm -f -- '%s/multi-user.target.wants/%s'\nsystemctl daemon-reload\n" "$units" "$firewall_unit" >>undo
    fi
    cat >load.new <<'SH'
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp ./firewall.XXXXXX)
trap 'rm -f -- "$tmp"' EXIT
if nft list table inet wharf_host_guard >/dev/null 2>&1; then
  printf 'delete table inet wharf_host_guard\n' >"$tmp"
fi
cat firewall.nft >>"$tmp"
nft -f "$tmp"
SH
    cat >service.new <<UNIT
[Unit]
Description=Wharf managed input firewall
After=nftables.service
Before=network-pre.target
Wants=network-pre.target
[Service]
Type=oneshot
ExecStart=/bin/sh $loader
[Install]
WantedBy=multi-user.target
UNIT
  ;;
  isolate)
    id=$1
    isolate=$2
    project=$3
    command -v nft >/dev/null
    command -v nsenter >/dev/null
    [ "$(docker inspect --type container --format '{{index .Config.Labels "com.docker.compose.project"}}' -- "$id")" = "$project" ]
    caps=$(docker inspect --type container --format '{{.HostConfig.Privileged}} {{.HostConfig.PidMode}} {{json .HostConfig.CapAdd}}' -- "$id")
    case "$caps" in true*|*' host '*|*NET_ADMIN*|*SYS_ADMIN*|*'"ALL"'*)
      echo "容器能改动宿主机或自身网络规则，拒绝隔离" >&2
      exit 3
    ;; esac
    mounts=$(docker inspect --type container --format '{{range .Mounts}}{{println .Source}}{{end}}' -- "$id")
    if printf '%s\n' "$mounts" | grep -Eq '^(/|/var|/run|/var/run|/var/run/docker.sock|/run/docker.sock)$'; then
      echo "容器可访问宿主机 Docker 接口，拒绝隔离" >&2
      exit 3
    fi
    target=$(docker inspect --type container --format '{{.Id}} {{.State.Pid}} {{.HostConfig.NetworkMode}} {{.NetworkSettings.SandboxKey}}' -- "$id")
    set -- $target
    [ "$#" = 4 ] && [ "$2" -gt 1 ]
    case "$3" in host|none|container:*) exit 3;; esac
    case "$4" in /var/run/docker/netns/*|/run/docker/netns/*) ;; *) exit 3;; esac
    ns=$4
    [ "$(stat -Lc %i "$ns")" != "$(stat -Lc %i /proc/1/ns/net)" ]
    # Docker 的容器联网模式可能共享别人的命名空间。
    for peer in $(docker ps --no-trunc -q); do
      [ "$peer" = "$1" ] && continue
      peer_pid=$(docker inspect --format '{{.State.Pid}}' "$peer")
      if [ "$peer_pid" -gt 1 ] && [ "$(stat -Lc %i "/proc/$peer_pid/ns/net")" = "$(stat -Lc %i "$ns")" ]; then
        echo "容器共享网络命名空间，拒绝隔离" >&2
        exit 3
      fi
    done
    : >netns
    mount --bind "$ns" "$dir/netns"
    trap 'umount "$dir/netns" 2>/dev/null || :' EXIT
    printf '%s
' "$ns" >namespace
    stat -Lc %i "$ns" >namespace-inode
    if nsenter --net="$dir/netns" nft list table inet wharf_isolated >network.old 2>/dev/null; then
      printf 'delete table inet wharf_isolated\n' >network.new
    else
      : >network.old
      : >network.new
    fi
    cat >>undo <<'SH'
if ! mountpoint -q "$dir/netns"; then
  ns=$(cat namespace)
  [ "$(stat -Lc %i "$ns" 2>/dev/null || :)" = "$(cat namespace-inode)" ] || { touch rolled-back; exit 0; }
  mount --bind "$ns" "$dir/netns"
fi
if nsenter --net="$dir/netns" nft list table inet wharf_isolated >/dev/null 2>&1; then
  printf 'delete table inet wharf_isolated\n' >network.restore
else
  : >network.restore
fi
cat network.old >>network.restore
nsenter --net="$dir/netns" nft -f network.restore
umount "$dir/netns"
SH
    if [ "$isolate" = 1 ]; then
      cat >>network.new <<'NFT'
table inet wharf_isolated {
  chain input {
    type filter hook input priority -10; policy drop;
    iifname "lo" accept
  }
  chain output {
    type filter hook output priority -10; policy drop;
    oifname "lo" accept
  }
}
NFT
    fi
    nsenter --net="$dir/netns" nft -c -f network.new
  ;;
  *) exit 2;;
esac

cat >>undo <<SH
touch rolled-back
systemctl disable "$unit.timer" >/dev/null 2>&1 || :
rm -f -- "$units/$unit.timer" "$units/$unit.service"
systemctl daemon-reload
SH
deadline=$(($(date +%s) + delay))
[ ! -e "$units/$unit.service" ] && [ ! -e "$units/$unit.timer" ]
cat >"$units/$unit.service" <<UNIT
[Unit]
Description=Rollback unconfirmed Wharf configuration
[Service]
Type=oneshot
ExecStart=/bin/sh $dir/undo
Restart=on-failure
RestartSec=3s
UNIT
cat >"$units/$unit.timer" <<UNIT
[Unit]
Description=Rollback deadline for Wharf configuration
[Timer]
OnCalendar=@$deadline
Persistent=true
AccuracySec=1s
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now "$unit.timer"
systemctl is-active --quiet "$unit.timer"
trap 'if [ ! -f applied ]; then /bin/sh "$dir/undo" locked; fi' EXIT
case "$operation" in
  ssh)
    install_file keys.new "$keypath" 644
    install_file config.new "$config" 644
    sshd -t
    sshd -T -C "$connection" >effective
    grep -Fq -- "$keypath" effective
    if [ "$disable" = 1 ]; then
      grep -qx 'passwordauthentication no' effective
      grep -qx 'kbdinteractiveauthentication no' effective
      grep -qx 'pubkeyauthentication yes' effective
      grep -Eq '^authenticationmethods (any|publickey)$' effective
      if [ "$user" = root ]; then
        grep -Eq '^permitrootlogin (yes|prohibit-password|without-password)$' effective
      fi
    fi
    systemctl reload "$service"
  ;;
  firewall)
    nft -f firewall.new
    install_file firewall.rules "$rules" 600
    install_file load.new "$loader" 700
    install_file service.new "$units/$firewall_unit" 644
    systemctl daemon-reload
    systemctl enable "$firewall_unit"
  ;;
  isolate) nsenter --net="$dir/netns" nft -f network.new;;
esac
touch applied
