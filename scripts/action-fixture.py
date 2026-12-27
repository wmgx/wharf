"""仅在 CI 的回环网络中运行，在临时库里准备清单与部署记录。"""
import hashlib
import json
import os
import socket
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request
from contextlib import ExitStack, closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"
CANARY = "WHARF_CANARY_LINK_9f3a7c"
ARG = "WHARF_CANARY_ARG_9f3a7c"
ERROR = "WHARF_CANARY_ERROR_9f3a7c"
SIZE = 20 * 1024 * 1024
SHA = hashlib.sha256(b"a" * SIZE).hexdigest()
ITEMS = [{"name": "alpha", "count": 2}, {"name": "beta", "count": 3}]
LINKS = {
    "link": "vless://" + CANARY + "@example.test:443",
    "url": "https://share.example.test/d/" + CANARY + "?sig=abc",
    "site": "https://example.test/",
    "html": "<img src=x onerror=window.__xss=1><script>window.__xss=1</script>",
    "script": "javascript:alert(1)",
    "data": "data:text/html,<script>window.__xss=1</script>",
    "items": ITEMS,
}
CATALOG = {
    "about": "示例面板",
    "ok": {"path": "success", "equals": True},
    "error": "msg",
    "actions": {
        "links": {
            "about": "查看连接", "effect": "read", "request": "GET /mock/links/{user}",
            "args": {"user": {"type": "string", "required": True, "position": 1, "default": "alice"}},
            "returns": list(LINKS),
        },
        "items": {"about": "查看列表", "effect": "read", "request": "GET /mock/items", "returns": ["items"]},
        "empty": {"about": "查看空列表", "effect": "read", "request": "GET /mock/empty", "returns": ["items"]},
        "invalid": {"about": "查看异常响应", "effect": "read", "request": "GET /mock/invalid", "returns": ["items"]},
        "write": {
            "about": "修改用户", "effect": "write", "request": "POST /mock/write/{user}",
            "args": {
                "user": {"type": "string", "required": True, "position": 1, "about": "用户名"},
                "password": {"type": "string", "to": "header.X-Access", "required": True, "about": "访问密码"},
                "unit": {"type": "int", "to": "query.unit", "default": 1, "about": "分组"},
                "quota": {"type": "bytes", "to": "json.quota", "default": "50GiB", "about": "流量"},
                "expires": {"type": "time_ms", "to": "json.expires", "default": "2026-12-31", "about": "截止日期"},
                "ids": {"type": "int", "to": "json.ids", "repeat": True, "default": [3], "about": "编号"},
            },
        },
        "upload": {
            "about": "上传文件", "effect": "write", "request": "POST /mock/upload",
            "args": {
                "file": {"type": "file", "to": "form.file", "required": True, "position": 1},
                "copies": {"type": "int", "to": "form.copies", "default": 3},
            },
            "returns": ["sha256"],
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
        "actions": {"set": "demo", "defaults": {"unit": 2}},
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


def new_stats(mode):
    return dict(mode=mode, count=0, valid=False, disconnected=False, sha256="")


class Mock(BaseHTTPRequestHandler):
    timeout = 60

    def log_message(self, *args):
        pass

    def reply(self, data, code=200, headers=None, extra=0):
        if isinstance(data, bytes):
            mime = "application/octet-stream"
        else:
            mime = "application/json"
            data = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data) + extra))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/mode/"):
            self.server.stats = new_stats(self.path.split("/")[-1])
            self.server.history.append(self.server.stats)
            return self.reply(self.server.stats)
        if self.path == "/stats":
            return self.reply(self.server.stats)
        if self.path.startswith("/mock/links/"):
            return self.reply(dict(success=True, **LINKS))
        if self.path == "/mock/items":
            return self.reply(dict(success=True, items=ITEMS))
        if self.path == "/mock/empty":
            return self.reply(dict(success=True))
        if self.path == "/mock/invalid":
            return self.reply(("<html><script>window.__xss=1</script>" + ERROR + "</html>").encode())
        if self.path.startswith("/mock/download/"):
            s = self.server.stats
            s["count"] += 1
            s.update(kind="download", valid=self.path == "/mock/download/1")
            if s["mode"] == "error_download":
                return self.reply(dict(success=False, msg="下载被拒绝", raw=ERROR), 403)
            return self.reply(b"fixture download", headers={"Content-Disposition": "attachment; filename*=UTF-8''demo.txt"},
                              extra=100 if s["mode"] == "drop_download" else 0)
        return self.reply({}, 404)

    def do_POST(self):
        s = self.server.stats
        s["count"] += 1
        mode = s["mode"]
        size = int(self.headers["Content-Length"])
        if self.path == "/mock/upload":
            s["kind"] = "upload"
            try:
                data = self.rfile.read(size)
            except ConnectionError:
                s["disconnected"] = True
                return
            if len(data) < size:
                s["disconnected"] = True
                return
            marker = b"--" + self.headers["Content-Type"].split("boundary=")[1].encode()
            fields = data.split(marker)
            file = fields[2].split(b"\r\n\r\n", 1)[1][:-2]
            s["sha256"] = hashlib.sha256(file).hexdigest()
            s["valid"] = (b'name="copies"\r\n\r\n3\r\n' in fields[1] and b'name="file"; filename=' in fields[2]
                          and len(file) == SIZE and s["sha256"] == SHA)
            return self.reply(dict(success=s["valid"], sha256=s["sha256"]))
        s["kind"] = "write"
        payload = json.loads(self.rfile.read(size))
        s["valid"] = (self.path == "/mock/write/alice?unit=2" and self.headers.get("X-Access") == ARG and payload == {
            "quota": 50 * 1024**3, "expires": int(datetime(2026, 12, 31, tzinfo=timezone.utc).timestamp() * 1000),
            "ids": [3, 4],
        })
        if mode == "delay_35s":
            time.sleep(35)
        elif mode == "drop_after_receive":
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            return
        elif mode == "cancel":
            try:
                s["disconnected"] = self.rfile.read(1) == b""
            except ConnectionError:
                s["disconnected"] = True
            return
        elif mode == "app_error":
            return self.reply(dict(success=False, msg="模拟拒绝", raw=ERROR))
        elif mode == "redirect" and s["count"] == 1:
            return self.reply(dict(success=False, msg="重定向"), 307, {"Location": "/mock/write/alice?unit=2"})
        try:
            self.reply(dict(success=True))
        except ConnectionError:
            s["disconnected"] = True


def verify(db, logs, history):
    for s in history:
        if s["count"]:
            print(f"{s['kind']} {s['mode']} received_count={s['count']} valid={s['valid']} "
                  f"disconnected={s['disconnected']} sha256={s['sha256']}", flush=True)
            assert s["count"] == 1
            if s["mode"] == "ok":
                assert s["valid"]
            if s["mode"] == "cancel_upload":
                assert s["disconnected"]
    needles = [CANARY, ARG, ERROR]
    for log in logs:
        n = sum(log.read_bytes().count(key.encode()) for key in needles)
        print(log.name, "canaries", n)
        assert n == 0
    tables = db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    rows = db.execute("SELECT count(*) FROM audit_log WHERE path LIKE '/api/services/app/actions/%'").fetchone()[0]
    print("动作审计条数", rows)
    assert rows > 0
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
        server.stats = new_stats("ok")
        server.history = [server.stats]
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
        assert api("services/app/actions")["actions"]["write"]["args"]["unit"]["default"] == 2
        print("临时控制面、Agent、动作清单就绪", flush=True)
        result = subprocess.run(["node", "web/scripts/action-browser.mjs"], timeout=480,
                                env=dict(os.environ, CORE_URL=core_url, SETUP_CODE=(root / "core/setup.code").read_text().strip(),
                                         MOCK_URL=f"http://{HOST}:{server.server_port}"))
        stop(agent)
        stop(core)
        verify(db, logs, server.history)
        result.check_returncode()


if __name__ == "__main__":
    run()
