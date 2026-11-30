#!/usr/bin/env bash
# 在两个独立 DinD daemon 中演练。外层 daemon 只运行临时实验容器。
set -euo pipefail

mode=outer
if [[ ${1:-} == --inner ]]; then
  mode=inner
  shift
fi
scenario=${1:?direct、core-http、rollback、watchdog、force-fence、source-defaults、password 或 upgrade-rollback}
case "$scenario" in direct|core-http|rollback|watchdog|force-fence|source-defaults|password|upgrade-rollback) ;; *) exit 2 ;; esac
umask 077
if [[ $mode == outer ]]; then
  fixture=$(mktemp -d)
else
  fixture=${E2E_FIXTURE:?缺少演练临时目录}
fi
prefix="wharf-move-${fixture##*.}"
s1="$prefix-s1"
s2="$prefix-s2"
registry="$prefix-registry"
core_data=/var/lib/wharf-core
agent_data=/var/lib/wharf
caddyfile="$agent_data/projects/wharf-gw-edge/conf/Caddyfile"
app_url=https://app.localhost
scenario_timeout="${SCENARIO_TIMEOUT:-720}"
jobs=()

redact_diagnostics() {
  sed -E \
    -e '/(authorization|cookie|password|passphrase|([[:alnum:]_-]*token|private[_ -]?key|core[_ -]?key|setup[_ .-]?code)"?[[:space:]]*[:=]|BEGIN .*PRIVATE KEY|初始化码|设置码|令牌)/I s/.*/[已隐藏含凭据的日志行]/' \
    -e 's/[A-Za-z0-9+_\/-]{32,}={0,2}/[已脱敏]/g'
}

cleanup() {
  local rc=$?
  if (( rc )); then
    if (( rc == 124 )); then
      echo "场景 $scenario 超时（${scenario_timeout} 秒），退出码 $rc"
    else
      echo "场景 $scenario 失败，退出码 $rc"
    fi
    if [[ -s "$fixture/move.json" ]]; then
      jq -c '{phase, error: (.error.code // .code)}' "$fixture/move.json" || true
    fi
    local host container
    for host in "$s1" "$s2"; do
      timeout -k 5 10 docker exec "$host" docker ps -a --format '{{.Names}} {{.Status}}' || true
      for container in wharf-core wharf-agent; do
        echo "$host / $container（最后 300 行）"
        timeout -k 5 10 docker exec "$host" docker logs --timestamps --tail 300 "$container" 2>&1 |
          redact_diagnostics || true
      done
    done
    echo "wharf ops core move --status --json"
    if [[ -f "$fixture/cli.env" ]]; then
      (
        # shellcheck source=/dev/null
        source "$fixture/cli.env"
        export WHARF_TOKEN WHARF_CORE_KEY WHARF_URL
        timeout -k 5 20 docker exec -e WHARF_TOKEN -e WHARF_CORE_KEY -e WHARF_URL "$s2" \
          docker exec -e WHARF_TOKEN -e WHARF_CORE_KEY -e WHARF_URL wharf-cli \
          wharf ops core move --status --json 2>&1
      ) | redact_diagnostics || true
    fi
  fi
  timeout -k 5 30 docker rm -fv "$s1" "$s2" "$registry" >/dev/null 2>&1 || true
  timeout -k 5 15 docker network rm "$prefix" >/dev/null 2>&1 || true
  rm -rf "$fixture"
}

inner_cleanup() {
  for pid in "${jobs[@]}"; do kill "$pid" 2>/dev/null || true; done
}

if [[ $mode == outer ]]; then
  trap cleanup EXIT
  trap 'exit 143' TERM
  trap 'exit 130' INT
  rc=0
  E2E_FIXTURE="$fixture" timeout -k 10 "$scenario_timeout" bash "$0" --inner "$scenario" || rc=$?
  exit "$rc"
fi

trap inner_cleanup EXIT
trap 'echo "失败行号 $LINENO" >&2' ERR

save_cli_env() {
  printf 'WHARF_TOKEN=%q\nWHARF_CORE_KEY=%q\nWHARF_URL=%q\n' \
    "$WHARF_TOKEN" "$WHARF_CORE_KEY" "$WHARF_URL" > "$fixture/cli.env.tmp"
  mv -f "$fixture/cli.env.tmp" "$fixture/cli.env"
}

inner() { docker exec -i "$1" docker "${@:2}"; }
ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
fail() { echo "$*" >&2; exit 1; }
wait_for() {
  local end=$((SECONDS + $1))
  shift
  until "$@"; do
    (( SECONDS < end )) || return 1
    sleep 0.3
  done
}
passed() { printf '### %s 通过（%s 秒）\n' "$1" "$((SECONDS - $2))" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"; }
old_stopped() { [[ $(inner "$s1" inspect -f '{{.State.Status}}' wharf-core) == exited ]]; }
old_stop_scheduled() {
  timeout -k 5 10 docker exec "$s1" sh -c 'cat /var/lib/wharf/core-move-*.json' 2>/dev/null |
    jq -se 'any(.[]; .stop_at != null)' >/dev/null
}

cp "$(dirname "$0")/e2e-core-move-proxy.py" "$fixture/proxy.py"
docker network create "$prefix" >/dev/null
docker run -d --network "$prefix" --name "$registry" registry:2 >/dev/null
reg="$(ip "$registry"):5000"
for host in "$s1" "$s2"; do
  docker run -d --privileged --network "$prefix" --name "$host" \
    --mount "type=bind,src=$fixture,dst=/fixture" -e DOCKER_TLS_CERTDIR= \
    -e HTTP_PROXY -e HTTPS_PROXY -e NO_PROXY="${NO_PROXY:-},$reg,${reg%:*}" \
    docker:27-dind dockerd --host=unix:///var/run/docker.sock --insecure-registry "$reg" >/dev/null
  wait_for 60 inner "$host" info >/dev/null 2>&1
done
ip1=$(ip "$s1")
ip2=$(ip "$s2")
source_url="http://$ip1:17700"
public_url=https://core.localhost:18443
core_image="$reg/wharf-core"
agent_image="$reg/wharf-agent:move"

for image in core agent; do
  docker save "wharf-$image:move-test" | inner "$s1" load >/dev/null
  inner "$s1" tag "wharf-$image:move-test" "$reg/wharf-$image:move"
  inner "$s1" push -q "$reg/wharf-$image:move"
done
inner "$s1" tag "$core_image:move" "$core_image:latest"
inner "$s1" push -q "$core_image:latest"
inner "$s2" pull -q "$core_image:move"
inner "$s2" pull -q "$agent_image"
inner "$s2" pull -q traefik/whoami:v1.11
whoami=$(inner "$s2" image inspect -f '{{index .RepoDigests 0}}' traefik/whoami:v1.11)
inner "$s1" run --rm --entrypoint cat "$agent_image" /etc/ssl/certs/ca-certificates.crt > "$fixture/ca.pem"
printf '%s\n' "$(openssl rand -hex 24)" > "$fixture/password"
docker exec "$s1" apk add --no-cache python3 >/dev/null
docker exec -d "$s1" python3 /fixture/proxy.py "$ip1"
source_image="$core_image:move"
source_public_url=$public_url
if [[ $scenario == source-defaults ]]; then
  : "${CORE_MOVE_BUILD:?缺少测试镜像构建号}"
  source_image=wharf-core:move-test
  source_public_url=http://127.0.0.1:17700
  official_core="ghcr.io/wmgx/wharf-core:sha-$CORE_MOVE_BUILD"
  mirror_core="$reg/${official_core#ghcr.io/}"
  inner "$s1" tag "$source_image" "$mirror_core"
  inner "$s1" push -q "$mirror_core"
  inner "$s1" image inspect "$source_image" | jq -e '
    all(.[0].RepoDigests[]?; startswith("wharf-core@") | not)' >/dev/null
fi
inner "$s1" run -d --name wharf-core --network host --restart unless-stopped \
  -v "$core_data:$core_data" -e WHARF_LISTEN=127.0.0.1:17700 \
  -e WHARF_PUBLIC_URL="$source_public_url" -e WHARF_AGENT_IMAGE="$agent_image" \
  "$source_image" >/dev/null

http() { curl -sS --noproxy '*' --max-time 4 "$@"; }
https() {
  http --cacert "$fixture/root.crt" --connect-to "core.localhost:18443:$ip2:18443" \
    --connect-to "app.localhost:443:$ip2:18443" "$@"
}
wait_for 40 http -f "$source_url/healthz" >/dev/null 2>&1
export WHARF_TOKEN WHARF_CORE_KEY WHARF_URL="$source_url"
WHARF_TOKEN=$(inner "$s1" exec wharf-core cat "$core_data/admin.token")
WHARF_CORE_KEY=$(http -f "$source_url/api/session" | jq -er .core_key)
save_cli_env

inner "$s2" run -d --name wharf-cli --network host --entrypoint sleep \
  --add-host "core.localhost:$ip2" -v /fixture:/fixture:ro \
  -v /fixture/ca.pem:/etc/ssl/certs/ca-certificates.crt:ro \
  -e SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt -e XDG_CONFIG_HOME=/tmp/wharf-config \
  "$core_image:move" infinity >/dev/null
wharf() {
  timeout -k 10 "${WHARF_CLI_TIMEOUT:-720}" docker exec -i -e WHARF_TOKEN -e WHARF_CORE_KEY -e WHARF_URL "$s2" \
    docker exec -i -e WHARF_TOKEN -e WHARF_CORE_KEY -e WHARF_URL wharf-cli wharf "$@"
}
online() {
  wharf server show "${1:?}" --json 2>/dev/null | jq -e .online >/dev/null
}
both_online() { online s1 && online s2; }
plan_empty() {
  local plan
  plan=$(wharf plan --json)
  if ! jq -e '.items | length == 0' <<< "$plan" >/dev/null; then
    jq -c '[.items[] | {address, layer, action, reason}]' <<< "$plan"
    fail "plan 有差异"
  fi
}
core_on() {
  wharf ops core addresses --json | jq -e --arg server "$1" '.server == $server' >/dev/null ||
    fail "控制面所在服务器不是 $1"
}
exit_code() {
  local expected=$1 actual=0
  shift
  "$@" >/dev/null 2>&1 || actual=$?
  [[ $actual == "$expected" ]] || fail "退出码为 $actual，期望 $expected"
}
for host in "$s1" "$s2"; do
  name=${host##*-}
  export WHARF_JOIN_TOKEN
  WHARF_JOIN_TOKEN=$(wharf server add "$name" --core-url "$source_url" --json | jq -er .join_token)
  docker exec -i -e WHARF_JOIN_TOKEN -e WHARF_CORE_KEY "$host" docker run -d \
    --name wharf-agent --network host --add-host "core.localhost:$ip2" \
    -v /fixture/ca.pem:/etc/ssl/certs/ca-certificates.crt:ro \
    -e SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    -v /var/run/docker.sock:/var/run/docker.sock -v "$agent_data:$agent_data" -v /srv:/srv \
    -e WHARF_CORE_URL="$source_url" -e WHARF_JOIN_TOKEN -e WHARF_CORE_KEY \
    -e WHARF_PUBLIC_IP="$(ip "$host")" "$agent_image" >/dev/null
  unset WHARF_JOIN_TOKEN
  wait_for 45 online "$name"
done

if [[ $scenario == upgrade-rollback ]]; then
  begin=$SECONDS
  wait_for 30 core_on s1
  reported() {
    wharf server show "${1:?}" --json 2>/dev/null |
      jq -e '(.report.build // "") != ""' >/dev/null
  }
  wait_for 60 reported s1 || fail "s1 agent 未完成首次构建号上报"
  old_id=$(inner "$s1" inspect -f '{{.Id}}' wharf-core)
  old_image=$(inner "$s1" inspect -f '{{.Image}}' wharf-core)
  # 构造一个 create 成功但 start 必败的新控制面镜像推到原 tag，验证自动回滚并写操作记录/告警。
  printf 'FROM %s\nENTRYPOINT ["/nonexistent-wharf-core-binary"]\n' "$source_image" |
    inner "$s1" build -q -t "$source_image" - >/dev/null
  inner "$s1" push -q "$source_image" >/dev/null
  code=$(http --max-time 60 -o "$fixture/upgrade.json" -w '%{http_code}' \
    -X POST -H "Authorization: Bearer $WHARF_TOKEN" \
    -H 'Content-Type: application/json' -d '{"skip_snapshot":true}' \
    "$source_url/api/upgrade")
  if [[ $code != 200 ]] || ! jq -e '.started == true' "$fixture/upgrade.json" >/dev/null; then
    cat "$fixture/upgrade.json" >&2 || true
    fail "控制面升级未启动接班容器（HTTP $code）"
  fi
  helper_exited() {
    [[ $(inner "$s1" inspect -f '{{.State.Status}}' wharf-agent-upgrade 2>/dev/null || true) == exited ]]
  }
  wait_for 120 helper_exited || fail "接班容器未在超时内完成回滚退出"
  [[ $(inner "$s1" inspect -f '{{.State.ExitCode}}' wharf-agent-upgrade) != 0 ]] ||
    fail "新镜像 start 失败时接班容器意外返回 0"
  helper_logs=$(inner "$s1" logs wharf-agent-upgrade 2>&1 || true)
  grep -q '已恢复旧容器' <<< "$helper_logs" || {
    redact_diagnostics <<< "$helper_logs" || true
    fail "接班容器日志未记录已恢复旧容器"
  }
  wait_for 60 http -f "$source_url/healthz" >/dev/null 2>&1 ||
    fail "回滚后控制面健康检查未恢复"
  [[ $(inner "$s1" inspect -f '{{.Id}}' wharf-core) == "$old_id" ]] ||
    fail "回滚后 wharf-core 不是原旧容器"
  [[ $(inner "$s1" inspect -f '{{.Image}}' wharf-core) == "$old_image" ]] ||
    fail "回滚后 wharf-core 镜像与旧版本不一致"
  [[ $(inner "$s1" inspect -f '{{.State.Running}}' wharf-core) == true ]] ||
    fail "回滚后 wharf-core 未处于运行状态"
  ! inner "$s1" inspect wharf-core-old >/dev/null 2>&1 ||
    fail "回滚后仍残留 wharf-core-old"
  wait_for 45 online s1 || fail "回滚后 s1 agent 未重连"
  rollback_audited() {
    http -f -H "Authorization: Bearer $WHARF_TOKEN" "$source_url/api/audit" 2>/dev/null |
      jq -e 'any(.[]; .method == "upgrade_rollback" and (.detail // "" | contains("已自动回滚")))' >/dev/null
  }
  wait_for 45 rollback_audited || fail "控制面重启后未将升级回滚写入操作记录"
  rollback_alerted() {
    http -f -H "Authorization: Bearer $WHARF_TOKEN" "$source_url/api/alerts" 2>/dev/null |
      jq -e 'any(.history[]?; .source == "core_upgrade_rollback")' >/dev/null
  }
  wait_for 15 rollback_alerted || fail "控制面重启后未将升级回滚写入告警历史"
  passed "E9 / upgrade-rollback" "$begin"
  exit 0
fi

# 服务器宿主机设置走管理员页面的 plan/apply 授权。
inner "$s1" exec wharf-core cat "$core_data/setup.code" > "$fixture/setup"
jq -n --rawfile password "$fixture/password" --rawfile code "$fixture/setup" \
  '{username:"lab", password:($password|rtrimstr("\n")), code:($code|rtrimstr("\n"))}' |
  http -f --max-time 30 -c "$fixture/bootstrap-cookies" -H "Origin: $source_url" -H 'Content-Type: application/json' \
    --data-binary @- "$source_url/api/setup" >/dev/null
bootstrap_post() {
  http -f --max-time 30 -b "$fixture/bootstrap-cookies" -H "Origin: $source_url" -H 'Content-Type: application/json' \
    --data-binary @- "$source_url/api/$1"
}
network_plan=$(jq -n --arg s1 "$ip1" --arg s2 "$ip2" --arg scenario "$scenario" --arg reg "$reg" \
  '{changes: ({s1:$s1,s2:$s2} | to_entries | map({op:"update_server", name:.key,
     settings:({network_mode:"lan", private_addr:{ip:.value,network:"lan"}} +
       if $scenario == "source-defaults" and .key == "s2"
       then {registry_mirrors:{"ghcr.io":[$reg]}} else {} end)}))}' |
  bootstrap_post plan)
run_id=$(jq '{plan_id, confirm:(.needs_confirm // [])}' <<< "$network_plan" |
  bootstrap_post apply | jq -er .run_id)
wharf run wait "$run_id" >/dev/null

echo "两台 agent 已加入，部署 Caddy 和门禁业务"
wharf gateway add edge --server s2 --default --http-port 18080 --https-port 18443 --tls internal --apply >/dev/null
wharf route add core.localhost --upstream "$ip1:17700" --apply --confirm route/core.localhost >/dev/null
wharf service deploy whoami --server s2 --image "$whoami" --port http=80 --apply >/dev/null
wharf route add app.localhost --service whoami --apply --confirm route/app.localhost >/dev/null
wharf route sso app.localhost --mode gate --apply --confirm route/app.localhost >/dev/null
docker exec "$s2" cat /srv/wharf-gw-edge/data/caddy/pki/authorities/local/root.crt > "$fixture/root.crt"
cat "$fixture/root.crt" >> "$fixture/ca.pem"
wait_for 30 https -f "$public_url/healthz" >/dev/null 2>&1

# 网关准备好后，两台已加入的 agent 都走同一个 HTTPS 入口。
for host in "$s1" "$s2"; do
  inner "$host" stop wharf-agent >/dev/null
  docker exec "$host" sed -i "s|$source_url|$public_url|" "$agent_data/agent.json"
  inner "$host" start wharf-agent >/dev/null
done
export WHARF_URL="$public_url"
save_cli_env
if ! wait_for 45 both_online; then
  wharf server list || true
  fail "两台 agent 未通过 HTTPS 入口上线"
fi

jq -n --rawfile password "$fixture/password" \
  '{username:"lab", password:($password|rtrimstr("\n"))}' |
  https -f --max-time 30 -c "$fixture/cookies" -H "Origin: $public_url" -H 'Content-Type: application/json' \
    --data-binary @- "$public_url/api/login" >/dev/null
https -f -L -b "$fixture/cookies" -c "$fixture/cookies" -G \
  --data-urlencode "rd=$app_url/" "$public_url/gate/login" | grep '^Hostname:' >/dev/null
grep -Eq 'wharf_gate[[:space:]]' "$fixture/cookies"
if [[ $scenario != force-fence ]]; then
  echo "初始化 s2 上的控制面备份"
  wharf data backup core --to s2 < "$fixture/password"
fi
plan_empty

move=(ops core move --to s2 --listen 127.0.0.1:7700)
[[ $scenario == source-defaults ]] || move+=(--image "$core_image:move")
via=core-http
case "$scenario" in direct|rollback) via=direct ;; esac
move+=(--via "$via" --cutover-timeout 510)
apply=(--apply --confirm core-move/s2 --password-file /fixture/password)
begin=$SECONDS
echo "开始演练 $scenario"
wharf "${move[@]}" --json | jq -e --arg via "$via" --arg scenario "$scenario" \
  '.from == "s1" and .to == "s2" and .transfer == $via and ($scenario == "force-fence" or .backup_to == "s1")' >/dev/null
if [[ $scenario == source-defaults ]]; then
  wharf ops core addresses --json | jq -e --arg old "$source_public_url" '
    any(.addresses[]; .kind == "configured" and .url == $old)' >/dev/null
  wharf "${move[@]}" --json | jq -e --arg url "$public_url" --arg image "$official_core" '
    .core_url == $url and .image == $image' >/dev/null
fi
exit_code 2 wharf "${move[@]}" --apply
wharf ops core move --status --json | jq -e '. == null' >/dev/null

if [[ $scenario == password ]]; then
  state=/tmp/wharf-config/wharf/core-move-state.json
  exit_code 1 wharf "${move[@]}" --apply --confirm core-move/s2 </dev/null
  printf '%s\n' "$(openssl rand -hex 24)" > "$fixture/wrong-password"
  rc=0
  wharf "${move[@]}" --apply --confirm core-move/s2 --password-file /fixture/wrong-password --json \
    > "$fixture/wrong.json" || rc=$?
  [[ $rc == 1 ]]
  jq -e '.code == "Forbidden"' "$fixture/wrong.json" >/dev/null
  wharf ops core move --status --json | jq -e '. == null' >/dev/null
  https -f -b "$fixture/cookies" "$public_url/api/audit?status=200" |
    jq -e 'all(.[]; .path != "/api/core/move/freeze")' >/dev/null
  https -f -b "$fixture/cookies" -H "Origin: $public_url" \
    -X POST "$public_url/api/secrets/M4_WRITABLE/generate" >/dev/null
  inner "$s2" exec wharf-cli test ! -e "$state"

  # 两个阶段都用记录中的源机核验，当前 CLI 地址指向不可用的入口。
  for preparing in '{"to":"s2"}' null; do
    jq -n --arg url "$public_url" --argjson preparing "$preparing"       '{source_url:$url,target_url:$url,to:"s2"} + (if $preparing == null then {} else {preparing:$preparing} end)' |
      inner "$s2" exec -i wharf-cli sh -c 'mkdir -p "$(dirname "$1")"; cat > "$1"' _ "$state"
    WHARF_URL=http://127.0.0.1:1 wharf ops core move --rollback | grep -Fx '已清除本机残留的搬迁记录'
    inner "$s2" exec wharf-cli test ! -e "$state"
  done
fi

if [[ $scenario == force-fence ]]; then
  (
    wait_for 240 old_stop_scheduled
    inner "$s1" stop -t 0 wharf-agent >/dev/null
    inner "$s1" update --restart=no wharf-core >/dev/null
    inner "$s1" stop -t 0 wharf-core >/dev/null
  ) &
  fence=$!
  jobs+=("$fence")
  wharf "${move[@]}" "${apply[@]}" --force-fence --json > "$fixture/move.json"
  wait "$fence"
  jq -e '.phase == "done" and any(.warnings[]; contains("持久围栏"))' "$fixture/move.json" >/dev/null
  core_on s2
  [[ $(inner "$s1" inspect -f '{{.State.Running}}' wharf-core) == false ]]
  printf 'ok\n' | wharf secret set FORCE_FENCE_COMMITTED >/dev/null
  passed "M2 / force-fence" "$begin"
  exit 0
fi

if [[ $scenario == watchdog ]]; then
  docker exec "$s2" cat "$caddyfile" > "$fixture/caddy.before"
  (
    wait_for 240 old_stop_scheduled || fail "旧机未持久化停机计划"
    wait_for 20 docker exec "$s2" grep -q '127.0.0.1:7700' "$caddyfile" || fail "目标入口未切换"
    date +%s > "$fixture/fault-start"
    inner "$s2" stop -t 0 wharf-core >/dev/null
    [[ $(inner "$s2" inspect -f '{{.State.Running}}' wharf-core) == false ]]
    wait_for 20 old_stopped || fail "旧机看门狗未执行停机"
    # 在 CLI 的 600 秒切流预算耗尽前观察 agent 自动恢复旧机。
    while [[ $(inner "$s1" inspect -f '{{.State.Running}}' wharf-core) != true ]]; do
      (( $(date +%s) - $(cat "$fixture/fault-start") < 575 )) || fail "旧机未由看门狗自动恢复"
      sleep 2
    done
    date +%s > "$fixture/watchdog-recovered"
  ) &
  fault=$!
  jobs+=("$fault")
  rc=0
  wharf "${move[@]}" "${apply[@]}" > "$fixture/move.out" || rc=$?
  wait "$fault"
  (( rc != 0 )) || fail "注入故障后搬迁仍报告成功"
  [[ $(inner "$s1" inspect -f '{{.State.Running}}' wharf-core) == true ]]
  docker exec "$s2" cat "$caddyfile" | cmp -s "$fixture/caddy.before" -
  wait_for 20 both_online
  printf 'ok\n' | wharf secret set WATCHDOG_RECOVERED >/dev/null
  latency=$(( $(cat "$fixture/watchdog-recovered") - $(cat "$fixture/fault-start") ))
  (( latency <= 575 )) || fail "看门狗恢复耗时 ${latency} 秒"
  printf '### E6 通过（%s 秒）\n' "$latency" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  exit 0
fi

# 不跟随重定向，每次实际响应都必须是 200。
probe="$fixture/probe"
(
  while [[ ! -f "$fixture/probe-stop" ]]; do
    https -b "$fixture/cookies" -o /dev/null -w '%{http_code}\n' "$app_url/" >> "$probe" 2>/dev/null || true
    sleep 0.2
  done
) &
probe_pid=$!
jobs+=("$probe_pid")

if [[ $scenario == core-http ]]; then
  move+=(--bwlimit 64)
  touch "$fixture/interrupt"
  printf 'marker\n' | wharf secret set BEFORE_FREEZE >/dev/null
fi
wharf "${move[@]}" "${apply[@]}" --json > "$fixture/move.json" &
move_pid=$!
jobs+=("$move_pid")
if [[ $scenario == core-http ]]; then
  wait_for 200 test -f "$fixture/broken"
  frozen=$SECONDS
  code=$(https -b "$fixture/cookies" -H "Origin: $public_url" \
    -o "$fixture/busy.json" -w '%{http_code}' -X POST "$public_url/api/secrets/DURING_FREEZE/generate")
  [[ $code == 409 ]]
  jq -e '.code | ascii_downcase == "busy"' "$fixture/busy.json" >/dev/null
  touch "$fixture/continue"
fi
wait "$move_pid"
touch "$fixture/probe-stop"
wait "$probe_pid"
jq -e '.phase == "done"' "$fixture/move.json" >/dev/null
move_id=$(jq -er .move_id "$fixture/move.json")
docker exec "$s2" cat "$agent_data/core-move-$move_id.json" |
  jq -e '.acknowledged and .deadline == null and (.gateways | has("wharf-gw-edge"))' >/dev/null
[[ $(wc -l < "$probe") -ge 10 ]]
[[ $(grep -vc '^200$' "$probe" || true) == 0 ]] || fail "持续业务探测有非 200 响应"
printf '业务探测 %s 次，非 200 为 0\n' "$(wc -l < "$probe")"
if [[ $scenario == core-http ]]; then
  wharf secret show BEFORE_FREEZE --json | jq -e '.name == "BEFORE_FREEZE"' >/dev/null
  exit_code 1 wharf secret show DURING_FREEZE
  passed E2 "$frozen"
  awk 'NR == 1 {first = $1; next} $1 > 0 {resumed = 1} END {exit !(NR >= 2 && first == 0 && resumed)}' "$fixture/offsets"
  passed E3 "$begin"
fi
wait_for 45 both_online
core_on s2
plan_empty
redirect=$(https -H 'Accept: text/html' -o /dev/null -w '%{redirect_url}' "$app_url/")
[[ $redirect == "$public_url"/gate/login\?* ]] || fail "门禁登录跳转未保留网关 HTTPS 端口"
[[ $(inner "$s2" inspect -f '{{.HostConfig.Memory}}' wharf-core) == 268435456 ]] || fail "目标控制面内存上限不符"
wharf data backup core --json | jq -e '.to == "s1"' >/dev/null || fail "控制面备份未移到 s1"
wharf data backup core --verify-password < "$fixture/password"
if [[ $scenario == source-defaults ]]; then
  wharf ops core addresses --json | jq -e --arg old "$source_public_url" --arg url "$public_url" '
    all(.addresses[]; .url != $old) and any(.addresses[]; .url == $url)' >/dev/null
  official_id=$(inner "$s2" image inspect -f '{{.Id}}' "$official_core")
  inner "$s2" inspect wharf-core | jq -e --arg url "$public_url" --arg id "$official_id" '
    .[0].Config.Image == "ghcr.io/wmgx/wharf-core:latest" and .[0].Image == $id and (.[0].Config.Env | index("WHARF_PUBLIC_URL=" + $url) != null)' >/dev/null
  passed E7 "$begin"
  exit 0
fi
if [[ $scenario == password ]]; then
  passed E8 "$begin"
  exit 0
fi
wharf ops upgrade
[[ $scenario == rollback ]] || passed "E1 / $via" "$begin"

[[ $scenario != core-http ]] || exit 0

if [[ $scenario == direct ]]; then
  begin=$SECONDS
  retired=$(wharf data cleanup --server s1 --kind core_move_retired --json)
  if ! id=$(jq -er '.items[] | select(.target == "/var/lib/wharf-core" and .blocked and (.expired | not) and .size_bytes > 0) | .id' <<< "$retired"); then
    jq -c '{items, warnings, skipped_servers}' <<< "$retired"
    fail "旧控制面缺少保留期保护或目录大小"
  fi
  wharf data cleanup --id "$id" --apply --confirm "data-cleanup/$id" --json | jq -e --arg id "$id" \
    '.deleted == 0 and .blocked == 1 and .results[0].id == $id and (.results[0].reason | contains("保留期"))' >/dev/null
  old_stopped
  docker exec "$s1" test -s "$core_data/wharf.db"
  passed E4 "$begin"
  exit 0
fi

begin=$SECONDS
wharf ops core move --rollback --confirm core-move/rollback --json | jq -e '.phase == "unfrozen"' >/dev/null
wait_for 30 both_online
core_on s1
plan_empty
[[ $(inner "$s1" inspect -f '{{.State.Running}}' wharf-core) == true ]]
(( SECONDS - begin <= 60 )) || fail "手动回退超过 60 秒"
passed E5 "$begin"
