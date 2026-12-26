#!/usr/bin/env bash
# 端到端验证：在一台有 Docker 的机器上起控制面和 agent，用 CLI 操作，另核对接口状态码。
#
#   docker build -f deploy/Dockerfile --target core  -t wharf-core:dev .
#   docker build -f deploy/Dockerfile --target agent -t wharf-agent:dev .
#   scripts/e2e.sh
#
# 用到的东西都带 wharf-e2e 前缀，结束时清理。网关用 18080/18443，不占 80/443。
# token 只在变量里传递，不打印。
set -euo pipefail

CORE_IMAGE=${CORE_IMAGE:-wharf-core:dev}
AGENT_IMAGE=${AGENT_IMAGE:-wharf-agent:dev}
PORT=${PORT:-7700}
LOCAL_HTTP=http://127.0.0.1
HTTPS_PORT=${HTTPS_PORT:-18443}
HOST=who.localhost
AGENT_DATA=/var/lib/wharf-e2e
CORE=wharf-e2e-core
AGENT=wharf-e2e-agent

step() { printf '\n== %s\n' "$*"; }
fail() { printf '\n!! 失败：%s\n' "$*"; exit 1; }

cleanup() {
  step "清理"
  if [ -n "${PROBE:-}" ]; then
    kill "$PROBE" 2>/dev/null || true; wait "$PROBE" 2>/dev/null || true
  fi
  docker rm -f "$CORE" "$AGENT" wharf-e2e-registry >/dev/null 2>&1 || true
  for p in whoami app wharf-e2e-mock wharf-gw-edge wharf-try-whoami wharf-try-app wharf-try-wharf-e2e-mock; do
    docker ps -aq --filter "label=com.docker.compose.project=$p" | xargs -r docker rm -f >/dev/null
  done
  docker volume rm -f wharf-e2e-core >/dev/null 2>&1 || true
  docker run --rm --label wharf.temp=1 -v /srv:/srv -v /var/lib:/hostlib debian:bookworm-slim \
    rm -rf /srv/wharf-gw-edge /srv/whoami /srv/app /srv/wharf-e2e-mock /hostlib/wharf-e2e >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

step "启动控制面"
docker run -d --label wharf.system=core --name "$CORE" --network host \
  -v wharf-e2e-core:/var/lib/wharf-core \
  -e WHARF_LISTEN=127.0.0.1:$PORT -e WHARF_AGENT_IMAGE="$AGENT_IMAGE" \
  "$CORE_IMAGE" >/dev/null
for _ in $(seq 30); do
  curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null && break
  sleep 1
done
TOKEN=$(docker exec "$CORE" cat /var/lib/wharf-core/admin.token)
CORE_KEY=$(curl -sf "http://127.0.0.1:$PORT/api/session" | python3 -c 'import json,sys; print(json.load(sys.stdin)["core_key"])')

# 在控制面容器里执行 wharf。
wharf() {
  docker exec -e WHARF_URL="$LOCAL_HTTP:$PORT" -e WHARF_TOKEN="$TOKEN" -e WHARF_CORE_KEY="$CORE_KEY" "$CORE" wharf "$@"
}
# 从 JSON 里取字段：jget '<python 表达式，d 是解析后的对象>'
jget() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

step "登记服务器 s1，用 server add 给出的 docker 命令加入"
JOIN=$(wharf server add s1 --json)
JOIN_TOKEN=$(echo "$JOIN" | jget 'd["join_token"]')
echo "$JOIN" | jget 'd["commands"]["docker"]' | grep -q "docker run" || fail "没有 docker 加入命令"
docker run -d --label wharf.system=agent --name "$AGENT" --network host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$AGENT_DATA:$AGENT_DATA" -v /srv:/srv \
  -e WHARF_DATA_DIR="$AGENT_DATA" \
  -e WHARF_CORE_URL="http://127.0.0.1:$PORT" -e WHARF_JOIN_TOKEN="$JOIN_TOKEN" \
  -e WHARF_PUBLIC_IP=127.0.0.1 \
  "$AGENT_IMAGE" >/dev/null
for _ in $(seq 30); do
  [ "$(wharf server show s1 --json | jget 'd["online"]')" = True ] && break
  sleep 1
done
[ "$(wharf server show s1 --json | jget 'd["online"]')" = True ] || { docker logs "$AGENT" | tail; fail "agent 没有上线"; }
echo "agent 已上线"

step "加入凭据只能用一次"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT/agent/join" \
  -H 'content-type: application/json' \
  -d "{\"join_token\":\"$JOIN_TOKEN\",\"public_key\":\"$(printf '0%.0s' $(seq 64))\"}")
[ "$code" = 401 ] || fail "重复使用加入凭据返回 $code"

step "新建默认网关（caddy，${HTTPS_PORT} 端口）"
wharf gateway add edge --server s1 --default --http-port 18080 --https-port "$HTTPS_PORT" --apply

step "部署 whoami"
wharf service deploy whoami --image traefik/whoami --port http=80 --apply

step "加路由：没有 --confirm 时退出码是 2"
set +e
wharf route add "$HOST" --service whoami --apply >/dev/null 2>&1
code=$?
set -e
[ "$code" = 2 ] || fail "需要确认时退出码是 $code"
wharf route add "$HOST" --service whoami --apply --confirm "route/$HOST"

step "经过网关访问"
ok=
for _ in $(seq 20); do
  if curl -sk --resolve "$HOST:$HTTPS_PORT:127.0.0.1" "https://$HOST:$HTTPS_PORT/" | grep -q '^Hostname:'; then
    ok=1; break
  fi
  sleep 1
done
[ -n "$ok" ] || { wharf gateway logs edge --tail 30; fail "经网关访问 whoami 失败"; }
echo "https://$HOST:$HTTPS_PORT/ → whoami 正常"

step "服务端口不绑定 0.0.0.0"
docker ps --filter label=com.docker.compose.project=whoami --format '{{.Ports}}' | grep -q '0.0.0.0' \
  && fail "whoami 绑定了 0.0.0.0"
echo "只绑定了 127.0.0.1"

step "现实和配置一致时，plan 为空"
[ "$(wharf plan --json | jget 'len(d["items"])')" = 0 ] || { wharf plan; fail "plan 不为空"; }

step "制造漂移：停掉 whoami，plan 能发现并修复"
docker ps -q --filter label=com.docker.compose.project=whoami | xargs docker stop >/dev/null
wharf plan --json | jget '[i["reason"] for i in d["items"]]' | grep -q '漂移' || fail "没有发现漂移"
wharf plan --apply
[ "$(wharf plan --json | jget 'len(d["items"])')" = 0 ] || fail "修复后仍有差异"

step "过期计划：plan 之后改配置，旧计划 apply 退出码是 3"
OLD=$(wharf service deploy whoami --env A=1 --json | jget 'd["plan_id"]')
wharf service deploy whoami --env A=2 --apply >/dev/null
set +e
wharf apply "$OLD" >/dev/null 2>&1
code=$?
set -e
[ "$code" = 3 ] || fail "过期计划退出码是 $code"

probe_start() {
  : > /tmp/wharf-e2e-probe.log
  ( while :; do
      curl -sk -o /dev/null -w '%{http_code} %{time_total}\n' --max-time 20 \
        --resolve "$HOST:$HTTPS_PORT:127.0.0.1" "https://$HOST:$HTTPS_PORT/" >> /tmp/wharf-e2e-probe.log
      sleep 0.2
    done ) &
  PROBE=$!
}
probe_stop() {
  kill "$PROBE" 2>/dev/null || true; wait "$PROBE" 2>/dev/null || true
  bad=$(grep -vc '^200 ' /tmp/wharf-e2e-probe.log || true)
  [ "$bad" = 0 ] || { cat /tmp/wharf-e2e-probe.log; fail "部署期间有 $bad 次请求失败"; }
  [ "$(wc -l < /tmp/wharf-e2e-probe.log)" -ge 10 ] || fail "持续请求没有跑起来"
}

step "部署期间持续请求不失败"
probe_start
wharf service deploy whoami --env A=3 --apply >/dev/null
sleep 2
probe_stop

step "新版本起不来：线上的容器没有动"
BEFORE=$(docker ps -q --no-trunc --filter label=com.docker.compose.project=whoami)
probe_start
set +e
wharf service deploy whoami --image busybox:1.36 --apply >/tmp/wharf-e2e-bad.log 2>&1
code=$?
set -e
sleep 2
probe_stop
[ "$code" != 0 ] || fail "起不来的版本 apply 成功了"
grep -q '线上的容器没有动' /tmp/wharf-e2e-bad.log || { cat /tmp/wharf-e2e-bad.log; fail "试跑失败后旧容器未保留"; }
AFTER=$(docker ps -q --no-trunc --filter label=com.docker.compose.project=whoami)
[ "$BEFORE" = "$AFTER" ] || fail "试跑失败后旧容器被替换"
ok=
for _ in $(seq 20); do
  if curl -sk --resolve "$HOST:$HTTPS_PORT:127.0.0.1" "https://$HOST:$HTTPS_PORT/" | grep -q '^Hostname:'; then
    ok=1; break
  fi
  sleep 1
done
[ -n "$ok" ] || fail "换回上一版后经网关访问 whoami 失败"
# 配置还是 busybox，改回去，plan 回到空。
wharf service deploy whoami --image traefik/whoami --apply >/dev/null
[ "$(wharf plan --json | jget 'len(d["items"])')" = 0 ] || { wharf plan; fail "改回后 plan 不为空"; }
echo "试跑失败后旧容器未动，服务正常"

step "自动更新：有新版本就更新"
docker run -d --label wharf.temp=1 --name wharf-e2e-registry -p 127.0.0.1:5005:5000 registry:2 >/dev/null
for _ in $(seq 20); do
  curl -sf --max-time 2 --noproxy '*' http://127.0.0.1:5005/v2/ >/dev/null && break
  sleep 1
done
curl -sf --max-time 2 --noproxy '*' http://127.0.0.1:5005/v2/ >/dev/null || fail "临时镜像仓库没有就绪"
APP=127.0.0.1:5005/app:latest
docker tag traefik/whoami "$APP" && docker push -q "$APP"
wharf service deploy app --image "$APP" --port http=80 --apply
wharf service auto-update app --on --apply
wharf route add app.localhost --service app --apply --confirm route/app.localhost
HOST=app.localhost
printf 'FROM traefik/whoami\nENV E2E=2\n' | docker build -q -t "$APP" - >/dev/null && docker push -q "$APP"
before=$(docker ps -q --no-trunc --filter label=com.docker.compose.project=app)
probe_start
[ "$(wharf service auto-update-run --json | jget 'd[0]["status"]')" = updated ] || fail "自动更新没有成功"
sleep 2
probe_stop
after=$(docker ps -q --no-trunc --filter label=com.docker.compose.project=app)
[ "$before" != "$after" ] || fail "自动更新后容器没有换"
[ "$(wharf plan --json | jget 'len(d["items"])')" = 0 ] || { wharf plan; fail "自动更新后 plan 不为空"; }

step "自动更新：新版本起不来，线上不动，同一个版本不再重试"
printf 'FROM busybox:1.36\nCMD ["false"]\n' | docker build -q -t "$APP" - >/dev/null && docker push -q "$APP"
probe_start
set +e
OUT=$(wharf service auto-update-run --json)
code=$?
set -e
sleep 2
probe_stop
[ "$code" != 0 ] || fail "起不来的版本自动更新成功了"
[ "$(echo "$OUT" | jget 'd[0]["status"]')" = failed ] || fail "自动更新没有报失败"
[ "$(docker ps -q --no-trunc --filter label=com.docker.compose.project=app)" = "$after" ] || fail "自动更新失败后容器被换了"
[ "$(wharf service auto-update-run --json | jget 'd[0]["status"]')" = skipped ] || fail "同一个坏版本又重试了"
wharf service deploy app --image traefik/whoami --apply >/dev/null
wharf route rm app.localhost --apply
wharf service rm app --apply --confirm service/app
HOST=who.localhost

step "status 和 export"
wharf status
wharf export | grep -q 'traefik/whoami' || fail "export 里没有 whoami"

step "同一计划创建动作定义、模拟服务和绑定"
MOCK=$(cat <<'PY'
import hashlib
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote

size = 200 * 1024 * 1024

class Handler(BaseHTTPRequestHandler):
    def reply(self, code, result):
        data = json.dumps(result).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if code == 413:
            # 错误信息晚于响应头，提前关掉上游会丢失错误信息。
            time.sleep(0.1)
        self.wfile.write(data)

    def upload(self):
        if self.path == "/upload?mode=reject":
            return self.reply(413, {"success": False, "msg": "剩余空间不足"})
        boundary = b"--" + self.headers.get_boundary().encode()
        tail = b"\r\n" + boundary + b"--\r\n"
        prefix = b""
        while not (b'filename="input.bin"' in prefix and prefix.endswith(b"\r\n\r\n")):
            line = self.rfile.readline(4096)
            assert line and len(prefix) < 8192
            prefix += line
        assert prefix.startswith(boundary + b"\r\n") and b'name="file"' in prefix
        assert b'name="copies"\r\n\r\n3\r\n' in prefix
        assert int(self.headers["Content-Length"]) == len(prefix) + size + len(tail)
        digest = hashlib.sha256()
        # 只有模拟应用保存上传结果，供下一次下载。
        with open("/tmp/received", "wb") as dest:
            for offset in range(0, size, 1024 * 1024):
                if offset == size // 2 and self.path == "/upload?mode=cancel":
                    self.server.progress = "half"
                try:
                    block = self.rfile.read(1024 * 1024)
                except ConnectionResetError:
                    block = b""
                if not block:
                    self.server.progress = "closed"
                    return
                digest.update(block)
                dest.write(block)
        assert self.rfile.read(len(tail)) == tail
        self.reply(200, {"success": True, "sha256": digest.hexdigest()})

    def download(self):
        assert "Content-Length" not in self.headers
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + quote("资料/结果.bin", safe=""))
        self.end_headers()
        remaining = size // 2 if self.path == "/download/cut" else size
        with open("/tmp/received", "rb") as src:
            while remaining:
                block = src.read(min(1024 * 1024, remaining))
                assert block
                self.wfile.write(block)
                remaining -= len(block)
        if self.path == "/download/cut":
            self.server.progress = "cut"

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if self.path == "/progress":
            return self.reply(200, self.server.progress)
        if self.path.startswith(("/upload?", "/download/")):
            self.server.calls += 1
            if auth != "Bearer " + os.environ["DEMO_KEY"]:
                return self.reply(403, {"success": False})
            return self.upload() if self.command == "POST" else self.download()
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/count":
            result = self.server.calls
        else:
            self.server.calls += 1
            ok = self.path == "/traffic/alice?unit=2" and auth == "Bearer " + os.environ["DEMO_KEY"]
            result = {"success": ok, "msg": "模拟拒绝", "auth": auth, "obj": {
                "up": 42, "uuid": "hidden", "subId": "hidden"}}
        self.reply(200, result)

    do_POST = do_GET

server = ThreadingHTTPServer(("", 8080), Handler)
server.calls = 0
server.progress = "idle"
server.serve_forever()
PY
)
wharf secret set DEMO_KEY --generate
wharf secret restrict DEMO_KEY --services wharf-e2e-mock,whoami
define_actions() {
  cat <<TOML
[action_sets.demo]
about = "$1"
auth = { header = "Authorization", value = "Bearer {{secret}}" }
ok = { path = "success", equals = true }
error = "msg"
[action_sets.demo.actions.traffic]
about = "查看流量"
effect = "read"
request = "GET /traffic/{user}"
args.user = { type = "string", position = 1, required = true }
args.unit = { type = "int", to = "query.unit" }
returns = ["obj.up", "auth"]
[action_sets.demo.actions.reject]
about = "模拟写入失败"
effect = "write"
request = "POST /reject"
returns = []
[action_sets.demo.actions.upload]
about = "上传文件"
effect = "write"
request = "POST /upload"
args.file = { type = "file", to = "form.file", position = 1, required = true }
args.copies = { type = "int", to = "form.copies", default = 3 }
args.mode = { type = "string", to = "query.mode", default = "full" }
returns = ["sha256"]
[action_sets.demo.actions.download]
about = "下载文件"
effect = "read"
request = "GET /download/{id}"
args.id = { type = "string", position = 1, required = true }
response = "file"
TOML
}
apply_actions() {
  docker exec -i "$CORE" sh -c 'cat > /tmp/actions.toml'
  wharf plan -f /tmp/actions.toml --partial --apply
}
{
  define_actions "测试"
  cat <<TOML
[services.wharf-e2e-mock]
server = "s1"
source = { image = "python:3-alpine" }
env = { DEMO_KEY = "[[DEMO_KEY]]" }
ports = [{ name = "api", container = 8080 }]
command = ["python", "-c", '''$MOCK''']
actions = { set = "demo", secret = "DEMO_KEY", defaults = { unit = 2 } }
TOML
} | apply_actions
[ "$(wharf x wharf-e2e-mock traffic alice --fields obj.up | jget 'd["obj"]["up"]')" = 42 ] || fail "联合创建后不能直接调用"
echo "联合创建后调用成功"
mock_port=$(wharf service show wharf-e2e-mock --json | jget 'd["host_ports"]["api"]')
mock_count() { curl -fsS --max-time 5 "$LOCAL_HTTP:$mock_port/count"; }
mock_started() {
  docker inspect -f '{{.State.StartedAt}}' "$(docker ps -q --filter label=com.docker.compose.project=wharf-e2e-mock)"
}
started=$(mock_started)
wharf service actions whoami --set demo --secret DEMO_KEY --apply
wharf service actions wharf-e2e-mock --set demo --port api --secret DEMO_KEY --default unit=1 --apply
wharf service actions wharf-e2e-mock --set demo --port api --secret DEMO_KEY --default unit=2 --apply
[ "$(mock_started)" = "$started" ] || fail "改绑定重启了容器"
define_actions "流量" | apply_actions
[ "$(mock_started)" = "$started" ] || fail "改定义重启了容器"
[ "$(wharf plan --json | jget 'len(d["items"])')" = 0 ] || fail "改动作后计划仍有差异"
echo "改绑定、改定义后容器启动时间未变，计划无差异"

step "没有显式 use 的管理员也能调用"
admin_only=$(wharf ops token create old-admin --perms admin --json | jget 'd["token"]')
TOKEN="$admin_only" wharf x wharf-e2e-mock traffic alice --json >/dev/null

step "read 和 exec 只能查看动作，不能调用"
exec_token=$(wharf ops token create exec-only --perms read,exec --json | jget 'd["token"]')
TOKEN="$exec_token" wharf x wharf-e2e-mock --json >/dev/null
before=$(mock_count)
if error=$(TOKEN="$exec_token" wharf x wharf-e2e-mock traffic alice 2>&1); then fail "exec 越权调用"; fi
[[ "$error" == *Forbidden* ]] && [ "$(mock_count)" = "$before" ] || fail "exec 调用未被权限拦截"
echo "read 和 exec 调用返回 Forbidden，模拟服务收到 0 次请求"

step "只有 use 且限服务时，清单和调用只返回允许的内容"
use_token=$(wharf ops token create scoped-use --perms use --services wharf-e2e-mock --json | jget 'd["token"]')
use_cli() { TOKEN="$use_token" wharf x "$@"; }
[ "$(use_cli --json | jget '[(v["name"], v["about"]) for v in d] == [("wharf-e2e-mock", "流量")]')" = True ] || fail "动作清单范围或定义不对"
[ "$(use_cli wharf-e2e-mock --json | jget '"traffic" in d["actions"] and "DEMO_KEY" not in str(d)')" = True ] || fail "动作清单缺失或泄露密钥名"
[ "$(use_cli wharf-e2e-mock traffic alice --json | jget 'd == {"obj": {"up": 42}, "auth": "Bearer ***"}')" = True ] || fail "流量字段筛选或认证头脱敏不正确"
echo "认证头精确匹配，回显已脱敏，流量仅返回 obj.up"

expect_forbidden() {
  local path=$1 code
  shift
  code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 -H @- -H 'Content-Type: application/json' \
    "$LOCAL_HTTP:$PORT/api/$path" "$@" <<<"Authorization: Bearer $use_token")
  [ "$code" = 403 ] || fail "$path 返回了 $code，应为 403"
  echo "$path → 403"
}
deploy_plan=$(wharf service deploy wharf-e2e-mock --env BLOCKED=1 --json | jget 'd["plan_id"]')
expect_forbidden services/wharf-e2e-mock
expect_forbidden services/wharf-e2e-mock/logs
expect_forbidden 'services/wharf-e2e-mock/files/download?path=data'
expect_forbidden secrets
expect_forbidden ip-acl/leases
expect_forbidden plan -d '{}'
expect_forbidden apply -d "{\"plan_id\":\"$deploy_plan\"}"
expect_forbidden services/whoami/actions
expect_forbidden services/whoami/actions/traffic -d '{"args":{"user":"alice"}}'
for action in upload/upload download; do
  expect_forbidden "services/whoami/actions/$action" -d '{}'
  use_token="$exec_token" expect_forbidden "services/wharf-e2e-mock/actions/$action" -d '{}'
done

step "只有 use 且不限服务时，仍不能读取配置、导出、密钥和任务"
unscoped_use=$(wharf ops token create unscoped-use --perms use --json | jget 'd["token"]')
for path in services/wharf-e2e-mock export secrets tasks; do
  use_token="$unscoped_use" expect_forbidden "$path"
done

step "HTTP 200 但业务失败，写入只发一次"
before=$(mock_count)
if error=$(use_cli wharf-e2e-mock reject 2>&1); then fail "业务失败时退出码为零"; fi
[[ "$error" == *模拟拒绝* ]] || fail "没有返回应用错误"
[ "$(mock_count)" = "$((before + 1))" ] || fail "请求次数不等于 1"
echo "业务失败退出非零，模拟服务收到 1 次请求"
step "拒绝跨路径的用户名"
before=$(mock_count)
if use_cli wharf-e2e-mock traffic ../../server/getDb >/dev/null 2>&1; then fail "接受了跨路径参数"; fi
[ "$(mock_count)" = "$before" ] || fail "跨路径请求到达了模拟服务"
echo "模拟服务收到 0 次请求"

step "限定服务的 use 令牌上传下载，验证中断、内存和应用提前返回"
# 在 CI 宿主机运行镜像里的同版 CLI，直接杀它的进程，测试文件不计入控制面内存。
WHARF_URL="$LOCAL_HTTP:$PORT" WHARF_TOKEN="$use_token" WHARF_CORE_KEY="$CORE_KEY" \
  python3 -u - "$CORE" "$AGENT" "$LOCAL_HTTP:$mock_port" <<'PY'
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time
from urllib.request import urlopen

core, agent, mock = sys.argv[1:]
start = time.monotonic()
mib = 1024 * 1024

def cgroup(name):
    pid = sp.check_output(["docker", "inspect", "-f", "{{.State.Pid}}", name], text=True, timeout=5).strip()
    group = Path(f"/proc/{pid}/cgroup").read_text().split("0::", 1)[1].strip()
    return Path("/sys/fs/cgroup") / group.lstrip("/")

def memory(group):
    # 和 docker stats 一样，扣除可回收的非活跃文件缓存。
    current = int((group / "memory.current").read_text())
    stats = dict(row.split() for row in (group / "memory.stat").read_text().splitlines())
    return current - int(stats["inactive_file"])

def digest(path):
    return sp.check_output(["sha256sum", path], text=True, timeout=10).split()[0]

def state(path="progress"):
    with urlopen(f"{mock}/{path}", timeout=1) as response:
        return json.load(response)

with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    os.environ["HOME"] = tmp
    sp.run(["docker", "cp", core + ":/usr/local/bin/wharf", "./wharf"], check=True, timeout=10)
    with open("input.bin", "wb") as dest:
        sp.run(["head", "-c", "200M", "/dev/urandom"], stdout=dest, check=True, timeout=10)
    expected = digest("input.bin")
    cli = ["./wharf", "x", "wharf-e2e-mock"]
    upload = cli + ["upload", "input.bin", "--json"]
    groups = {name: cgroup(name) for name in (core, agent)}
    idle = {name: memory(group) for name, group in groups.items()}
    peak = idle.copy()
    for mode in ("cancel", "full", "download"):
        command = cli + ["download", "full"] if mode == "download" else upload + ["--mode", mode]
        with sp.Popen(command, stdout=sp.PIPE) as proc:
            deadline = time.monotonic() + 60
            try:
                while proc.poll() is None:
                    assert time.monotonic() < deadline, "传输超时"
                    for name, group in groups.items():
                        peak[name] = max(peak[name], memory(group))
                    if mode == "cancel" and state() == "half":
                        killed = time.monotonic()
                        proc.kill()
                        proc.wait(timeout=5)
                        while state() != "closed":
                            assert time.monotonic() - killed < 10, "应用连接未关闭"
                            time.sleep(0.05)
                        elapsed = time.monotonic() - killed
                        assert elapsed <= 10
                        print(f"上传 100 MiB 后杀掉 CLI，应用在 {elapsed:.3f} 秒内看到断开")
                        break
                    time.sleep(0.02)
                else:
                    assert mode != "cancel" and proc.returncode == 0, "传输过早结束或失败"
                    if mode == "full":
                        assert json.load(proc.stdout)["sha256"] == expected
                        print("重传 200 MiB 成功，应用 SHA-256", expected)
                    else:
                        assert digest("结果.bin") == expected
                        print("下载 200 MiB 到 结果.bin 成功，SHA-256", expected)
            finally:
                if proc.poll() is None:
                    proc.kill()
        if mode == "cancel":
            continue
        direction = "下载" if mode == "download" else "上传"
        for name in groups:
            growth = peak[name] - idle[name]
            print(f"{name} 空闲 {idle[name]/mib:.2f}，{direction}峰值 {peak[name]/mib:.2f}，增加 {growth/mib:.2f} MiB")
            assert growth <= 50 * mib, f"{direction}内存增长超过 50 MiB"
        peak = idle.copy()

    existing = Path("existing.bin")
    existing.write_bytes(b"original")
    before = state("count")
    conflict = sp.run(cli + ["download", "full", "-o", existing], timeout=10)
    assert conflict.returncode != 0 and existing.read_bytes() == b"original"
    assert state("count") == before, "目标文件已存在时仍请求了应用"
    print("已有目标文件未改变，模拟服务收到 0 次请求")
    cut = sp.run(cli + ["download", "cut", "-o", "cut.bin"], timeout=30)
    assert state() == "cut" and cut.returncode != 0 and not Path("cut.bin").exists()
    print("应用下载至 100 MiB 后中断，CLI 退出码", cut.returncode, "未生成目标文件")
    early = sp.run(upload + ["--mode", "reject"], text=True, capture_output=True, timeout=30)
    error = early.stdout + early.stderr
    assert early.returncode != 0 and "413" in error and "剩余空间不足" in error, error
    print(f"提前返回 413 时收到应用错误，文件验收共 {time.monotonic()-start:.1f} 秒")
PY
# 传输结束后异步记账，等最后一条落库。
for _ in $(seq 10); do
  records=$(wharf inspect audit --actor scoped-use --target service/wharf-e2e-mock --json)
  [ "$(jget 'sum("/actions/upload" in r["path"] or "/actions/download" in r["path"] for r in d)' <<<"$records")" -ge 5 ] && break
  sleep 0.2
done
python3 -c '
import json, sys
rows = json.load(sys.stdin)
for action, count in (("upload", 3), ("download", 2)):
    calls = [r for r in rows if "/actions/" + action in r["path"]]
    assert len(calls) == count and sum(200 <= r["status"] < 300 for r in calls) == 1, action
    # 最近一次分别是应用拒绝上传、下载中途断流。
    assert calls[0]["status"] == 502, action
    assert "input.bin" not in str(calls) and "sha256" not in str(calls)
    print(action, "操作记录状态码", [r["status"] for r in calls])
' <<<"$records"
wharf service actions whoami --off --apply
wharf service rm wharf-e2e-mock --apply --confirm service/wharf-e2e-mock

step "删除路由、服务、网关"
wharf route rm "$HOST" --apply
wharf service rm whoami --apply --confirm service/whoami
wharf gateway rm edge --apply
[ -z "$(docker ps -aq --filter label=com.docker.compose.project=whoami)" ] || fail "whoami 容器还在"
[ -z "$(docker ps -aq --filter label=com.docker.compose.project=wharf-gw-edge)" ] || fail "网关容器还在"
[ "$(wharf plan --json | jget 'len(d["items"])')" = 0 ] || fail "删除后 plan 不为空"
[ -z "$(docker ps -aq --filter label=wharf.trial)" ] || fail "试跑容器仍有残留"

step "全部通过"
