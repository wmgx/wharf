import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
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
        self.addCleanup(subprocess.run, ["tmux", "-L", "wharf", "kill-server"],
                        env=self.env, timeout=5, capture_output=True)
        self.call("start", user=self.user)

    def call(self, action, **args):
        result = subprocess.run(
            [sys.executable, "-I", "-c", (SRC / "session.py").read_text(), "s1",
             (SRC / "host_shell.sh").read_text(), (SRC / "session_pipe.py").read_text()],
            input=json.dumps(dict(action=action, name="ai-test", **args)), env=self.env,
            text=True, capture_output=True, timeout=25)
        data = json.loads(result.stderr.strip().splitlines()[-1])
        self.assertEqual(result.returncode, int(data.get("code") == "Busy"), result.stderr)
        return dict(data, output=result.stdout)

    def test_bash_tmux(self):
        self.call("start", user=self.user)
        first = self.call("run", command="cd /tmp\nexport X=\"中'文\"", timeout=5)
        self.assertEqual(first["exit_code"], 0, first)
        result = self.call("run", command=r"""printf '\033[32m%s:%s__WHARF_EXIT_1__\033[0m' "$PWD" "$X"; false""", timeout=5)
        self.assertEqual(result["output"], "/tmp:中'文__WHARF_EXIT_1__")
        self.assertEqual(result["exit_code"], 1)
        # 穿过环形日志上限，丢弃最早 3 字节，单次返回仍有上限。
        large = self.call("run", command="printf old; printf '%8388608s' x | tr ' ' x", timeout=20)
        self.assertEqual(large["output"][:3], "xxx")
        self.assertEqual(len(large["output"]), 65536)
        self.assertTrue(large["truncated"])
        self.assertTrue(self.call("run", command="exit 7", timeout=5)["ended"])

    def test_busy_and_resume(self):
        result = self.call("run", command="stty -echo; read value; printf 'got=%s' \"$value\"; false", timeout=1)
        self.assertTrue(result["running"])
        self.assertIn("wharf session read s1 ai-test", result["hint"])
        self.assertEqual(self.call("run", command="true", timeout=1)["code"], "Busy")
        self.call("send", text="abc")
        self.call("send", key="Enter")
        result = self.call("read", since=result["cursor"], wait=5)
        self.assertIn("got=abc", result["output"])
        if result["running"]:
            result = self.call("read", since=result["cursor"], wait=5)
        self.assertEqual(result["exit_code"], 1)
        self.call("stop")
        self.assertFalse((Path(self.env["TMUX_TMPDIR"]) / "wharf-ai/ai-test").exists())
