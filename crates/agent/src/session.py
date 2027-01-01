# 在宿主机运行一次。只在查找、创建、停止会话时持有目录锁，等待输出不占锁。
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import time

server, login, pipe = sys.argv[1:]
request = json.load(sys.stdin)
action = request["action"]
base = Path("/run") if os.getuid() == 0 else Path(os.environ["TMUX_TMPDIR"])
root = base / "wharf-ai"
os.umask(0o077)
root.mkdir(mode=0o700, exist_ok=True)


def reply(data):
    output = data.pop("output", "") if isinstance(data, dict) else ""
    sys.stdout.buffer.write(output.encode())
    print(json.dumps(data, ensure_ascii=False), file=sys.stderr)
    sys.exit(int(isinstance(data, dict) and "code" in data))


def fail(code, message, hint):
    reply(dict(code=code, message=message, hint=hint))


def tm(*args, check=True):
    return subprocess.run(["tmux", "-u", "-L", "wharf", *args], timeout=10,
                          stdin=subprocess.DEVNULL, capture_output=True, check=check)


def sessions():
    if not shutil.which("tmux"):
        return {}
    result = tm("list-sessions", "-F",
                "#{session_name}\t#{session_created}\t#{@wharf-user}\t#{@wharf-ai}", check=False)
    if result.returncode and not any(s in result.stderr for s in
                                     (b"no server running", b"No such file", b"no sessions")):
        raise OSError()
    rows = {}
    for line in result.stdout.decode().splitlines():
        fields = line.split("\t")
        if len(fields) == 4 and re.fullmatch(r"ai-[a-zA-Z0-9_-]+", fields[0]):
            name, created, user, tag = fields
            rows[name] = (int(created), user, tag)
    return rows


def start(name, user):
    # 复用交互终端的登录 shell、状态栏和 cgroup。
    tag = secrets.token_hex(12)
    result = subprocess.run(["/bin/sh", "-c", login, "wharf", name, user, server, "ai", tag],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=150)
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip().splitlines()
        fail("AgentFailed", detail[-1] if detail else "会话创建失败",
             "请检查服务器用户、tmux 和宿主机 cgroup")
    folder = root / name
    try:
        folder.mkdir(mode=0o700)
        script = folder / "pipe.py"
        script.write_text(pipe, encoding="utf-8")
        pane = tm("display-message", "-p", "-t", "=" + name + ":", "#{pane_id}").stdout.decode().strip()
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as ready:
            ready.settimeout(10)
            ready.bind(str(folder / "ready"))
            cmd = shlex.join(["exec", "python3", "-I", str(script), pane, user, tag])
            tm("set-option", "-t", "=" + name + ":", "@wharf-ai", tag, ";",
               "pipe-pane", "-O", "-t", pane, cmd)
            ready.recv(1)
        return sessions()[name]
    except Exception:
        tm("kill-session", "-t", "=" + name, check=False)
        shutil.rmtree(folder, ignore_errors=True)
        raise


def main():
    lock = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    if os.fstat(lock).st_uid != os.getuid() or os.fstat(lock).st_mode & 0o077:
        fail("Forbidden", "会话目录权限不安全", "请让宿主机管理员检查 /run/wharf-ai 的属主和权限")
    fcntl.flock(lock, fcntl.LOCK_EX)
    rows = sessions()
    if action in ("list", "start"):
        # 给退出后的 read 留十分钟，同名重建在下面单独清理。
        cutoff = time.time() - 600
        for path in root.glob("ai-*"):
            if path.name not in rows and path.stat().st_mtime <= cutoff:
                shutil.rmtree(path, ignore_errors=True)
    if action == "list":
        reply([dict(server=server, name=n, created=c, user=u, running=(root / n / "busy").exists())
               for n, (c, u, tag) in rows.items() if tag])

    name = request.get("name") or secrets.token_hex(6)
    if not name.startswith("ai-"):
        name = "ai-" + name
    folder = root / name
    if action == "start":
        user = request.get("user") or "root"
        if name not in rows:
            if folder.exists():
                shutil.rmtree(folder)
            rows[name] = start(name, user)
        if rows[name][1] != user:
            fail("Conflict", "同名会话属于其他用户", "请换一个名字或指定创建时的用户")
    if name not in rows:
        if action == "stop":
            shutil.rmtree(folder, ignore_errors=True)
            reply(dict(name=name, stopped=True))
        if action == "read" and (folder / "end").is_file():
            # 会话退出后不再有接收进程。
            state = json.loads((folder / "end").read_text())
            with (folder / "output").open("rb") as log:
                reply(read_output(log, request["since"], state))
        fail("NotFound", "会话不存在或已结束", "请用 wharf session start 创建会话")
    created, user, tag = rows[name]
    if not re.fullmatch("[0-9a-f]{24}", tag) or (action != "stop" and not (folder / tag).is_socket()):
        fail("Conflict", "该会话不属于 AI 或输出通道已关闭", "请通过 wharf shell --session 查看会话")
    if action == "start":
        reply(dict(name=name, user=user, created=created))
    if action == "stop":
        tm("kill-session", "-t", "=" + name)
        shutil.rmtree(folder, ignore_errors=True)
        reply(dict(name=name, stopped=True))

    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(request.get("timeout", request.get("wait", 0)) + 20)
        client.connect(str(folder / tag))
        os.close(lock)
        client.sendall(json.dumps(request, ensure_ascii=False).encode() + b"\n")
        data = json.loads(client.makefile("rb").readline())
        if data.get("running"):
            data["hint"] = f"请用 wharf session read {server} {name} --since {data['cursor']} --wait 30 继续读取"
        reply(data)


try:
    # 读取退出后的日志也沿用相同的游标处理。
    exec(compile(pipe, "session_pipe.py", "exec"), globals())
    main()
except (OSError, ValueError, KeyError, subprocess.SubprocessError):
    fail("AgentFailed", "会话操作失败或会话已结束", "请用 wharf session list 检查会话和服务器环境")
