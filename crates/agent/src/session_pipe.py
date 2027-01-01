# tmux pipe-pane 的输入是原始 PTY 字节流。每个会话一个接收进程，由 tmux 持有。
import asyncio
import codecs
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import signal
import socket
import subprocess
import sys
import tempfile

CAPACITY = 8 * 1024 * 1024
LIMIT = 64 * 1024


def read_output(folder, since, state):
    end = state["cursor"]
    first = max(0, end - CAPACITY)
    pos = min(end, max(first, since))
    size = min(LIMIT, end - pos)
    with (folder / "output").open("rb") as log:
        log.seek(pos % CAPACITY)
        data = log.read(size)
        if len(data) < size:
            log.seek(0)
            data += log.read(size - len(data))
    # 环首和单次返回的末尾都可能落在 UTF-8 字符中间。
    i = 0
    while i < len(data) and data[i] & 0xc0 == 0x80:
        i += 1
    output = data[i:].decode("utf-8", errors="ignore")
    cursor = pos + i + len(output.encode())
    result = dict(state, output=output, cursor=cursor, truncated=since < first or cursor < end)
    if result["ended"]:
        result["hint"] = "登录 shell 已退出，请用 wharf session start 重新创建"
    return result


def error(code, message, hint):
    return dict(code=code, message=message, hint=hint)


class Pipe:
    def __init__(self, folder, pane, user, tag):
        self.base = folder.parent.parent
        self.folder = Path(".")
        # 固定在本代目录，stop 后同名重建不会让旧进程写入新日志。
        os.chdir(folder)
        self.pane = pane
        self.tag = tag
        self.uid = pwd.getpwnam(user).pw_uid
        self.log = (self.folder / "output").open("wb", buffering=0)
        self.cursor = 0
        self.code = None
        self.ended = False
        self.command = None
        self.changed = asyncio.Event()
        self.pending = b""
        self.decoder = codecs.getincrementaldecoder("utf8")("replace")
        self.escape = ""
        self.script = None

    def notify(self):
        self.changed.set()
        self.changed = asyncio.Event()

    def state(self):
        return dict(cursor=self.cursor, running=self.command is not None,
                    exit_code=self.code, ended=self.ended)

    def write(self, data):
        # 跨块识别 CSI、OSC、DCS 等控制序列；回车换行只保留换行。
        text = []
        for c in self.decoder.decode(data):
            if self.escape == "esc":
                self.escape = "csi" if c == "[" else "str" if c in "]PX^_" else ""
            elif self.escape == "csi":
                if "@" <= c <= "~":
                    self.escape = ""
            elif self.escape == "str":
                if c in "\x07\x9c":
                    self.escape = ""
                elif c == "\x1b":
                    self.escape = "st"
            elif self.escape == "st":
                self.escape = "" if c == "\\" else "str"
            elif c == "\x1b":
                self.escape = "esc"
            elif c in "\n\t" or (c >= " " and not "\x7f" <= c <= "\x9f"):
                text.append(c)
        block = "".join(text).encode()
        if block:
            offset = self.cursor % CAPACITY
            self.log.seek(offset)
            self.log.write(block[:CAPACITY - offset])
            if offset + len(block) > CAPACITY:
                self.log.seek(0)
                self.log.write(block[CAPACITY - offset:])
            self.cursor += len(block)
            self.notify()

    def remove_script(self):
        if self.script:
            self.script.unlink(missing_ok=True)
            self.script = None

    def finish(self, code, ended=False):
        self.remove_script()
        self.ended = ended
        self.code = code
        done, self.command = self.command, None
        (self.folder / "busy").unlink(missing_ok=True)
        if done:
            done.set_result(self.state())
        self.notify()

    def feed(self, data):
        # 只识别本次随机生成的完整 OSC 帧。保留跨块的半帧，不吞掉无换行结尾。
        if not self.command:
            return
        data = self.pending + data
        self.pending = b""
        if self.begin:
            before, found, data = data.partition(self.begin)
            if not found:
                self.pending = before[-len(self.begin):]
                return
            self.begin = None
            self.remove_script()
        match = self.end.search(data)
        if match:
            self.write(data[:match.start()])
            self.finish(int(match[2]), match[1] == b"X")
        else:
            i = data.rfind(b"\x1b", max(0, len(data) - 48))
            if i >= 0 and (self.prefix.startswith(data[i:]) or data[i:].startswith(self.prefix)):
                self.pending = data[i:]
                data = data[:i]
            self.write(data)

    def keys(self, *args, text=None):
        # 使用固定 pane，不跟随人切换窗口。内容通过 stdin 交给 tmux。
        cmd = ["tmux", "-u", "-L", "wharf"]
        if text is not None:
            cmd.extend(["load-buffer", "-b", self.tag, "-", ";",
                        "paste-buffer", "-r", "-d", "-b", self.tag, "-t", self.pane])
        else:
            cmd.extend(["send-keys", "-t", self.pane, *args])
        subprocess.run(cmd, check=True, timeout=5, input=(text or "").encode(),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def run(self, command):
        nonce = secrets.token_hex(16)
        self.prefix = b"\x1b]9;" + nonce.encode()
        self.begin = self.prefix + b"B\x07"
        self.end = re.compile(re.escape(self.prefix) + rb"([EX])([0-9]{1,3})\x07")
        self.pending = b""
        self.escape = ""
        self.decoder.reset()
        self.command = asyncio.get_running_loop().create_future()
        self.code = None
        # 用当前 shell 的点命令加载。终端只输入一个短路径，不受规范模式行长、
        # zsh 粘贴编辑、历史展开和多行引号影响。命令文件只给登录用户读，打开即删。
        prefix = r"\033]9;" + nonce
        script = f"""printf '{prefix}B\\007'
trap 'printf "{prefix}X%d\\007" "$?"' EXIT
trap 'printf "{prefix}E130\\007"' INT
eval {shlex.quote(command)}
printf '{prefix}E%d\\007' "$?"
trap - EXIT INT
"""
        try:
            (self.folder / "busy").touch()
            with tempfile.NamedTemporaryFile(dir=self.base, delete=False) as f:
                self.script = Path(f.name)
                f.write(script.encode())
                os.fchmod(f.fileno(), 0o400)
                os.fchown(f.fileno(), self.uid, -1)
            self.keys("-l", "--", ". " + shlex.quote(str(self.script)))
            self.keys("Enter")
        except Exception:
            self.finish(None)
            raise

    async def handle(self, req):
        action = req["action"]
        if action in ("run", "send"):
            # 注入输入与 stop 互斥。即使 tmux 重启后复用了 pane 编号，也要核对这一代。
            lock = os.open("..", os.O_DIRECTORY)
            try:
                fcntl.flock(lock, fcntl.LOCK_SH)
                if not Path(self.tag).is_socket():
                    return error("NotFound", "会话已结束", "请重新创建会话")
                if action == "send":
                    return self.send(req)
                if self.command:
                    return error("Busy", "会话中已有命令在运行", "请用 wharf session read 查看输出，或 send --key C-c 中断")
                since = self.cursor
                self.run(req["command"])
            finally:
                os.close(lock)
            try:
                state = await asyncio.wait_for(asyncio.shield(self.command), req["timeout"])
            except asyncio.TimeoutError:
                state = self.state()
        else:
            since = req["since"]
            if req["wait"] and self.command and self.cursor <= since:
                try:
                    await asyncio.wait_for(self.changed.wait(), req["wait"])
                except asyncio.TimeoutError:
                    pass
            state = self.state()
        return read_output(self.folder, since, state)

    def send(self, req):
        if not self.command:
            return error("Conflict", "当前没有运行中的命令", "请先用 wharf session run 启动命令")
        if req.get("text") is not None:
            self.keys(text=req["text"])
        else:
            self.keys(req["key"])
        return dict(sent=True)

    async def client(self, reader, writer):
        try:
            req = json.loads(await asyncio.wait_for(reader.readline(), 5))
            result = await self.handle(req)
        except (OSError, ValueError, subprocess.SubprocessError):
            result = error("AgentFailed", "会话输入或输出失败", "请用 wharf session list 检查会话")
        try:
            writer.write(json.dumps(result, ensure_ascii=False).encode() + b"\n")
            await asyncio.wait_for(writer.drain(), 5)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()

    async def listen(self):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        clients = set()

        def accept(reader, writer):
            task = asyncio.create_task(self.client(reader, writer))
            clients.add(task)
            task.add_done_callback(clients.discard)

        listener = await asyncio.start_unix_server(accept, str(self.folder / self.tag), limit=512 * 1024)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as ready:
            ready.sendto(b"1", str(self.folder / "ready"))
        loop = asyncio.get_running_loop()
        eof = loop.create_future()

        def receive():
            data = os.read(0, 65536)
            if data:
                self.feed(data)
            else:
                loop.remove_reader(0)
                eof.set_result(None)

        loop.add_reader(0, receive)
        async with listener:
            await eof
        if self.command and not self.begin:
            self.write(self.pending)
        self.finish(self.code, True)
        if Path(self.tag).is_socket():
            (self.folder / "end").write_text(json.dumps(self.state()))
        if clients:
            await asyncio.gather(*clients, return_exceptions=True)
        self.log.close()


if sys.argv[0] != "-c":
    os.umask(0o077)
    asyncio.run(Pipe(Path(__file__).parent, *sys.argv[1:]).listen())
