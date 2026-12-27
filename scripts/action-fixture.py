"""CI 专用。控制面、Agent、前端和假服务均只监听隔离网络里的回环地址。"""
import json
import os
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.request
from contextlib import ExitStack, closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"
CANARY = "WHARF_CANARY_LINK_9f3a7c"
ARG = "WHARF_CANARY_ARG_9f3a7c"
CATALOG = {
    "about": "示例面板",
    "ok": {"path": "success", "equals": True},
    "actions": {
        "items": {"about": "查看服务器列表", "effect": "read", "request": "GET /mock/items", "returns": ["items"]},
        "links": {
            "about": "查看连接", "effect": "read", "request": "GET /mock/links/{user}",
            "args": {"user": {"type": "string", "required": True, "position": 1}},
            "returns": ["link"],
        },
        "lookup": {
            "about": "查找用户", "effect": "read", "request": "GET /mock/lookup/{name}",
            "args": {"name": {"type": "string", "required": True, "position": 1}},
        },
        "write": {"about": "同步配置", "effect": "write", "request": "POST /mock/write"},
        "upload": {
            "about": "上传文件", "effect": "read", "request": "POST /mock/upload",
            "args": {"file": {"type": "file", "to": "form.file"}},
        },
        "download": {
            "about": "下载文件", "effect": "read", "request": "GET /mock/download/{id}",
            "args": {"id": {"type": "int", "position": 1, "required": True, "default": 1}},
            "response": "file",
        },
    },
}


def seed(db, port):
    now = int(time.time() * 1000)
    spec = {
        "server": "s1", "source": {"image": "fixture:local"},
        "ports": [{"name": "api", "host": port, "container": 8080}],
        "actions": {"set": "demo", "defaults": {"user": "alice"}},
    }
    instance = "svc_0123456789abcdef"
    meta = {"instance_id": instance, "host_ports": {"api": port}}
    with db:
        for kind, name, body, info in (("action_set", "demo", CATALOG, {}), ("service", "app", spec, meta)):
            db.execute("INSERT INTO resources(kind,name,spec,meta,version,created_at,updated_at) VALUES (?,?,?,?,1,?,?)",
                       (kind, name, json.dumps(body), json.dumps(info), now, now))
        db.execute("""INSERT INTO deployments(service,server,run_id,hash,compose,images,created_at,spec,instance_id)
                    VALUES ('app','s1','ci','fixture','services: {}','[]',?,?,?)""",
                   (now, json.dumps(spec), instance))


class Mock(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, data):
        content = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        if self.path == "/stats":
            return self.reply({"count": len(self.server.calls)})
        self.server.calls.append(self.path)
        if self.path == "/mock/links/alice":
            return self.reply(dict(success=True, link="vless://" + CANARY + "@example.test:443"))
        if self.path == "/mock/items":
            return self.reply(dict(success=True, items=[dict(name="alpha", count=2), dict(name="beta", count=3)]))
        self.reply(dict(success=False))

    def do_POST(self):
        self.server.calls.append(self.path)
        self.reply(dict(success=False))


def verify(db, logs, calls):
    assert calls == ["/mock/items", "/mock/items", "/mock/links/alice", "/mock/items"]
    print("假服务总请求数", len(calls))
    needles = [CANARY, ARG]
    for log in logs:
        n = sum(log.read_bytes().count(key.encode()) for key in needles)
        print(log.name, "canaries", n)
        assert n == 0
    tables = db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    rows = db.execute("SELECT count(*) FROM audit_log WHERE path LIKE '/api/services/app/actions/%'").fetchone()[0]
    print("动作审计条数", rows)
    assert rows == len(calls) + 1  # 另有一次控制面拒绝的过期自动查询
    total = 0
    for (table,) in tables:
        hits = sum(str(row).count(key) for row in db.execute('SELECT * FROM "' + table.replace('"', '""') + '"')
                   for key in needles)
        if hits or table == "audit_log":
            print(table, "canaries", hits)
        total += hits
    print("SQLite tables", len(tables), "canaries", total)
    assert total == 0


def free_port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def stop(process):
    process.terminate()
    try:
        process.wait(10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def wait_ready(process, probe):
    for _ in range(180):
        if process.poll() is not None:
            raise RuntimeError(f"{process.args[0]} 提前退出")
        try:
            if probe():
                return
        except OSError:
            pass
        time.sleep(0.25)
    raise RuntimeError(f"{process.args[0]} 未就绪")


def run():
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        root = Path(directory)
        logs = []

        def start(name, **env):
            log = root / f"{name}.log"
            logs.append(log)
            with log.open("wb") as out:
                p = subprocess.Popen([f"target/debug/wharf-{name}"], stdout=out, stderr=out,
                                     env=dict(os.environ, WHARF_DATA_DIR=str(root / name), **env))
            stack.callback(stop, p)
            return p

        server = stack.enter_context(ThreadingHTTPServer((HOST, 0), Mock))
        server.calls = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)
        address = f"{HOST}:{free_port()}"
        core_url = f"http://{address}"
        core = start("core", WHARF_LISTEN=address, WHARF_SAFE_MODE="true")
        wait_ready(core, lambda: urllib.request.urlopen(core_url + "/healthz", timeout=2).status == 200)
        token = (root / "core/admin.token").read_text().strip()

        def api(path, data=None):
            req = urllib.request.Request(core_url + "/api/" + path, None if data is None else json.dumps(data).encode(),
                                         {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as response:
                return json.load(response)

        join = api("servers", {"name": "s1"})
        agent = start("agent", WHARF_CORE_URL=core_url, WHARF_JOIN_TOKEN=join["join_token"],
                      WHARF_DOCKER="/bin/false", WHARF_PUBLIC_IP=HOST, WHARF_PROBE_PORT=str(free_port()))
        wait_ready(agent, lambda: api("servers/s1")["online"])
        db = stack.enter_context(closing(sqlite3.connect(root / "core/wharf.db", timeout=10)))
        seed(db, server.server_port)
        summary, = api("actions")
        assert {key: summary[key] for key in ("name", "set", "about", "actions")} == {
            "name": "app", "set": "demo", "about": CATALOG["about"], "actions": sorted(CATALOG["actions"]),
        }
        items = {row["name"]: row for row in summary["items"]}
        assert sorted(items) == summary["actions"]
        assert {name for name, row in items.items() if row["needs_input"]} == {"lookup"}
        assert {name for name, row in items.items() if row["has_file_arg"]} == {"upload"}
        assert "alice" not in json.dumps(items) and "/mock/" not in json.dumps(items)
        print("旧字段、动作和绑定默认值、文件参数标志、摘要脱敏通过", flush=True)

        legacy = subprocess.run(["target/debug/wharf", "x"], env=dict(os.environ,
            WHARF_URL=core_url, WHARF_TOKEN=token, WHARF_CORE_KEY=api("session")["core_key"]),
            capture_output=True, timeout=30, text=True, check=True)
        assert legacy.stdout.strip() == "  ".join([summary["name"], summary["set"], summary["about"],
                                                  "、".join(summary["actions"])])
        print("legacy_wharf_x 原版 CLI 列表与旧四字段完全一致", flush=True)

        web_port = free_port()
        web_url = f"http://{HOST}:{web_port}"
        logs.append(root / "vite.log")
        with logs[-1].open("wb") as out:
            web = subprocess.Popen(["node", "node_modules/vite/bin/vite.js", "--host", HOST, "--port", str(web_port),
                                    "--strictPort"], cwd="web", env=dict(os.environ, WHARF_URL=core_url),
                                   stdout=out, stderr=out)
        stack.callback(stop, web)
        wait_ready(web, lambda: urllib.request.urlopen(web_url, timeout=2).status == 200)
        print("临时控制面、Agent、Vite dev 和回环假服务就绪", flush=True)
        result = subprocess.run(["node", "web/scripts/action-browser.mjs"], timeout=360,
                                env=dict(os.environ, CORE_URL=core_url, WEB_URL=web_url,
                                         SETUP_CODE=(root / "core/setup.code").read_text().strip(),
                                         MOCK_URL=f"http://{HOST}:{server.server_port}"))
        stop(web)
        stop(agent)
        stop(core)
        result.check_returncode()
        verify(db, logs, server.calls)


if __name__ == "__main__":
    run()
