import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
import unittest


SRC = Path(__file__).resolve().parents[1] / "crates/agent/src"


@unittest.skipUnless(shutil.which("tmux") and os.getuid() != 0, "需要 tmux 和普通用户以隔离宿主机")
class ShellSession(unittest.TestCase):
    def setUp(self):
        user = pwd.getpwuid(os.getuid())
        if Path(user.pw_shell).name != "bash":
            self.skipTest("需要 bash 登录用户")
        self.user = user.pw_name
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.env = dict(os.environ, TMUX_TMPDIR=temp.name, TERM="xterm-256color")
        self.env.pop("TMUX", None)
        self.addCleanup(self.close, temp.name)
        self.login = (SRC / "host_shell.sh").read_text()
        self.name = "ai-test"

    def close(self, folder):
        subprocess.run(["tmux", "-L", "wharf", "kill-server"],
                       env=self.env, timeout=5, capture_output=True)
        # tmux 退出后，接收进程还会写完 end 再结束。等它们退出才能删除临时目录。
        deadline = time.monotonic() + 10
        while subprocess.run(["pgrep", "-f", folder], stdout=subprocess.DEVNULL).returncode == 0:
            self.assertLess(time.monotonic(), deadline, "会话接收进程没有退出")
            time.sleep(0.05)

    def call(self, action, **args):
        result = subprocess.run(
            [sys.executable, "-I", "-c", (SRC / "session.py").read_text(), "s1",
             self.login, (SRC / "session_pipe.py").read_text()],
            input=json.dumps(dict(action=action, name=self.name, **args)), env=self.env,
            text=True, capture_output=True, timeout=25)
        data = json.loads(result.stderr.strip().splitlines()[-1])
        if action == "list":
            self.assertEqual(result.returncode, 0, result.stderr)
            return data
        self.assertEqual(result.returncode, int(data.get("code") == "Busy"), result.stderr)
        return dict(data, output=result.stdout)

    def test_prompt(self):
        for shell in ("bash", "zsh", "dash"):
            with self.subTest(shell=shell):
                # 只替换普通用户测试入口的登录程序，不修改 runner 的 passwd。
                self.login = (SRC / "host_shell.sh").read_text().replace(
                    'exec "$SHELL" -l', f'exec {shutil.which(shell)} -i')
                self.name = "ai-" + shell
                self.call("start", user=self.user)
                tm = ["tmux", "-L", "wharf"]
                setup = {"bash": "PROMPT_COMMAND=(':' 'true')", "zsh": "precmd() { :; }",
                         "dash": "PS1='test> '"}[shell]
                show = {"bash": "declare -p PROMPT_COMMAND", "zsh": "typeset -f precmd",
                        "dash": 'echo "$PS1"'}[shell]
                folder = Path(self.env["TMUX_TMPDIR"])

                def snapshot(label, init=""):
                    cmd = (f"{init} {{ trap; {show}; set | grep '^_wharf_'; }} > {folder}/{label}; "
                           f"tmux wait-for -S {label}")
                    subprocess.run([*tm, "send-keys", "-t", self.name, cmd, "Enter",
                                    ";", "wait-for", label], env=self.env, timeout=8, check=True)
                    return (folder / label).read_text()

                before = snapshot("before", f"{setup}; trap ':' INT; trap 'true' EXIT;")
                result = self.call("run", command="sleep 5; echo DANGER", timeout=1)
                self.assertTrue(result["running"], result)
                self.call("send", key="C-c")
                after = self.call("read", since=0, wait=6)
                self.assertEqual(after["exit_code"], 130, after)
                self.assertNotIn("DANGER", after["output"])
                for command, expected in (("cd /tmp; export SAVED=ok", 0), ("return 3", 3),
                                          ("if )", None), ("unset X; : ${X:?boom}", None)):
                    result = self.call("run", command=command, timeout=5)
                    self.assertFalse(result["running"] or result["ended"], result)
                    if expected is None:
                        self.assertTrue(result["exit_code"], result)
                    else:
                        self.assertEqual(result["exit_code"], expected, result)
                result = self.call("run", command='printf "%s:%s" "$PWD" "$SAVED"', timeout=5)
                self.assertEqual(result["output"], "/tmp:ok", result)
                self.assertEqual(snapshot("after"), before)
                result = self.call("run", command="printf last; exit 7", timeout=5)
                self.assertTrue(result["ended"], result)
                self.assertEqual(result["exit_code"], 7, result)
                self.assertEqual(result["output"], "last")

    def test_bash_tmux(self):
        self.call("start", user=self.user)
        first = self.call("run", command="cd /tmp\nexport X=\"中'文\"", timeout=5)
        self.assertEqual(first["exit_code"], 0, first)
        result = self.call("run", command=r"""printf '\033[32m%s:%s__WHARF_EXIT_1__\033[0m' "$PWD" "$X"; false""", timeout=5)
        self.assertEqual(result["output"], "/tmp:中'文__WHARF_EXIT_1__")
        self.assertEqual(result["exit_code"], 1)
        progress = self.call("run", command=r"printf '\033(Ba\rb\nc'", timeout=5)
        self.assertEqual(progress["output"], "a\nb\nc")
        # 穿过环形日志上限，丢弃最早 3 字节，单次返回仍有上限。
        large = self.call("run", command="printf old; printf '%8388608s' x | tr ' ' x", timeout=20)
        self.assertEqual(large["output"][:3], "xxx")
        self.assertEqual(len(large["output"]), 65536)
        self.assertTrue(large["truncated"])
        end = self.call("run", command="printf tail; exit 7", timeout=5)
        self.assertTrue(end["ended"])
        self.assertEqual(self.call("list"), [])
        self.name = "ai-other"
        self.call("start", user=self.user)
        self.name = "ai-test"
        self.assertEqual(self.call("read", since=end["cursor"] - 4, wait=0)["output"], "tail")
        self.call("start", user=self.user)
        self.assertEqual(self.call("read", since=0, wait=0)["cursor"], 0)

    def test_busy_and_resume(self):
        self.call("start", user=self.user)
        result = self.call("run", command="stty -echo; read value; printf 'got=%s' \"$value\"; sleep 1; false", timeout=1)
        self.assertTrue(result["running"])
        self.assertIn("wharf session read s1 ai-test", result["hint"])
        self.assertEqual(self.call("run", command="true", timeout=1)["code"], "Busy")
        self.call("send", text="abc")
        self.call("send", key="Enter")
        result = self.call("read", since=result["cursor"], wait=5)
        self.assertIn("got=abc", result["output"])
        self.assertEqual(result["exit_code"], 1)
        with ThreadPoolExecutor() as pool:
            run = pool.submit(self.call, "run", command="printf partial; sleep 15", timeout=10)
            # 等待命令确实开始，再让 read 和 run 同时跨越 stop。
            time.sleep(0.5)
            read = pool.submit(self.call, "read", since=result["cursor"], wait=10)
            time.sleep(0.5)
            self.call("stop")
            for pending in (run, read):
                reply = pending.result()
                self.assertTrue(reply["ended"], reply)
                self.assertEqual(reply["output"], "partial")
        self.assertFalse((Path(self.env["TMUX_TMPDIR"]) / "wharf-ai/ai-test").exists())
