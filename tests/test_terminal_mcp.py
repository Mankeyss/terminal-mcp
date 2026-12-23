"""Run from the project folder:  python -m unittest discover -s tests -v

Approvals are answered by the test itself; no windows open and your real settings are not used.
"""
import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp import Client  # noqa: E402

import policy as policy_module  # noqa: E402
import server  # noqa: E402
from config import Settings  # noqa: E402

WINDOWS = os.name == "nt"


class Base(unittest.TestCase):
    env: dict = {}
    limit = False

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        base = Path(os.path.realpath(self.temp.name))
        self.inside, self.outside = base / "in", base / "out"
        self.inside.mkdir()
        self.outside.mkdir()
        env = {"TERMINAL_MCP_POWERSHELL": os.environ.get("TERMINAL_MCP_POWERSHELL", ""), **self.env}
        if self.limit:
            env["TERMINAL_MCP_ALLOWED_DIRS"] = str(self.inside)
        self.settings = Settings.load(env)
        self.settings.state = base / "state"
        self.settings.log_file = self.settings.state / "commands.log"
        self.settings.home = base
        self.answer, self.asked = True, []
        self.mcp, self.close = server.create(self.settings, self.ask)

    def tearDown(self):
        self.close()
        self.temp.cleanup()

    def ask(self, title, text):
        self.asked.append((title, text))
        return self.answer(title, text) if callable(self.answer) else self.answer

    def call(self, tool, **args):
        async def go():
            async with Client(self.mcp) as client:
                result = await client.call_tool(tool, args)
                return result.is_error, result.content[0].text
        return asyncio.run(go())

    def ok(self, tool, **args):
        error, text = self.call(tool, **args)
        self.assertFalse(error, text)
        return text

    def refused(self, tool, **args):
        error, text = self.call(tool, **args)
        self.assertTrue(error, text)
        return text

    def tools(self):
        async def go():
            async with Client(self.mcp) as client:
                return {t.name for t in (await client.list_tools()).tools}
        return asyncio.run(go())


class Commands(Base):
    def test_safe_command_needs_no_window(self):
        self.assertIn("exit code 0", self.ok("run_command", command="Get-Date | Format-List"))
        self.assertEqual(self.asked, [])

    def test_other_commands_ask_and_no_means_no(self):
        self.answer = False
        marker = self.outside / "made.txt"
        self.refused("run_command", command=f"Set-Content '{marker}' x")
        self.assertFalse(marker.exists())
        self.assertIn(str(marker), self.asked[0][1])

    def test_secret_variables_do_not_reach_commands(self):
        os.environ["DATABASE_URL"] = "hunter2"
        self.addCleanup(os.environ.pop, "DATABASE_URL")
        self.assertNotIn("hunter2", self.ok("run_command", command='"[$env:DATABASE_URL]"'))

    def test_accidents_and_protected_names(self):
        for command in ["Remove-Item C:/ -Recurse", r"rm -r C:\Users\alice", r"rm C:\Windows\System32",
                        "format /q C:", r"reg delete HKCR\x /f", "Get-Content ~/.claude.json"]:
            self.refused("run_command", command=command)
        self.assertEqual(self.asked, [])

    def test_background_processes_stop(self):
        flag = self.outside / "late.txt"
        child = f"Start-Sleep 4; Set-Content '{flag}' x"
        import base64
        data = base64.b64encode(child.encode("utf-16-le")).decode()
        exe = "(Get-Process -Id $PID).Path"
        self.ok("run_command", command=f"Start-Process ({exe}) -ArgumentList '-NoProfile','-EncodedCommand','{data}'; Start-Sleep 30",
                timeout_seconds=3)
        self.ok("stop_command", session_id=1)
        time.sleep(5)
        self.assertFalse(flag.exists())

    def test_input(self):
        self.ok("run_command", command='$x = [Console]::In.ReadLine(); "got $x"', interactive=True, timeout_seconds=1)
        self.refused("send_input", session_id=1, text="Get-Content ~/.terminal-mcp/x")
        self.assertIn("got hello", self.ok("send_input", session_id=1, text="hello"))
        self.assertNotIn("hello", self.settings.log_file.read_text())


class Shell(Base):
    env = {"TERMINAL_MCP_SHELL_IDLE_SECONDS": "10"}

    def test_state_errors_timeout_and_idle(self):
        self.assertIn("No shell", self.ok("shell_close"))
        self.ok("shell_run", command="$v = 41")
        time.sleep(3)  # the shell must survive a pause between calls
        self.assertIn("42 \u00e5", self.ok("shell_run", command='"$($v + 1) ' + "\u00e5" + '"'))
        self.assertIn("exit code 1", self.ok("shell_run", command="Get-Item /nope-nope; return"))
        self.assertIn("exit code 0", self.ok("shell_run", command="return 5"))
        self.assertIn("timed out", self.ok("shell_run", command="Start-Sleep 30", timeout_seconds=2))
        self.assertIn("exited", self.ok("shell_run", command="exit"))
        self.ok("shell_run", command="1")
        time.sleep(12)
        self.assertIn("No shell", self.ok("shell_close"))


class FileTools(Base):
    def test_full_change_is_shown(self):
        path = str(self.inside / "a.txt")
        self.ok("write_file", path=path, content="x" * 5000 + "\nHIDDEN-TAIL\n")
        self.assertIn("HIDDEN-TAIL", self.asked[-1][1])
        self.ok("edit_file", path=path, old_text="HIDDEN-TAIL", new_text="y" * 900 + "END")
        self.assertIn("END", self.asked[-1][1])

    def test_undo_and_crlf(self):
        path = self.inside / "a.txt"
        path.write_bytes(b"one\r\ntwo\r\n")
        self.ok("edit_file", path=str(path), old_text="one\ntwo", new_text="1\n2")
        self.assertEqual(path.read_bytes(), b"1\r\n2\r\n")
        backup = self.ok("list_backups").split()[0]
        self.ok("restore_backup", backup_id=backup)
        self.assertEqual(path.read_bytes(), b"one\r\ntwo\r\n")

    def test_change_during_approval_is_not_overwritten(self):
        path = self.inside / "a.txt"
        path.write_text("old")

        def meddle(title, text):
            if title.startswith("Write"):
                path.write_text("someone else")
            return True

        self.answer = meddle
        self.assertIn("changed", self.refused("write_file", path=str(path), content="new", overwrite=True))
        self.assertEqual(path.read_text(), "someone else")

    def test_records_are_off_limits(self):
        self.settings.state.mkdir()
        (self.settings.state / "rules.json").write_text("{}")
        self.refused("read_file", path=str(self.settings.state / "rules.json"))
        self.assertNotIn("rules.json", self.ok("search_files", query="{}", path=str(self.settings.home)))

    def test_server_cannot_be_changed(self):
        self.refused("write_file", path=str(ROOT / "server.py"), content="x", overwrite=True)

    def test_trust_refused(self):
        self.answer = False
        (self.inside / "a.txt").write_text("secret")
        self.assertNotIn("secret\n", self.refused("read_file", path=str(self.inside / "a.txt")))


class Limited(Base):
    limit = True

    def test_outside_is_blocked_without_revealing_anything(self):
        (self.outside / "s.txt").write_text("needle")
        os.environ["MY_TOKEN"] = "hunter2"
        self.addCleanup(os.environ.pop, "MY_TOKEN")
        for path in [str(self.outside / "s.txt"), str(self.inside / ".." / "out" / "s.txt"), "/%MY_TOKEN%"]:
            self.assertNotIn("hunter2", self.refused("read_file", path=path))
        real_one = self.refused("run_command", command="Get-Date", cwd=str(self.outside))
        missing = self.refused("run_command", command="Get-Date", cwd=str(self.outside / "nope"))
        self.assertEqual(real_one, missing)
        self.assertNotIn("shell_run", self.tools())

    def test_links_do_not_escape(self):
        (self.outside / "s.txt").write_text("needle")
        link = self.inside / "link"
        if WINDOWS:
            subprocess.run([os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe"), "/c", "mklink", "/J",
                            str(link), str(self.outside)], check=True, capture_output=True)
            self.addCleanup(os.rmdir, link)
        else:
            link.symlink_to(self.outside)
        self.refused("read_file", path=str(link / "s.txt"))
        self.assertEqual("No matches.", self.ok("search_files", query="needle", path=str(self.inside)))


class ReadOnly(Base):
    env = {"TERMINAL_MCP_READ_ONLY": "1"}

    def test_only_looking(self):
        self.assertFalse({"delete_path", "move_path", "stop_process", "open_path", "write_file", "edit_file", "restore_backup", "shell_run", "send_input"} & self.tools())
        self.ok("run_command", command="Get-Date")
        for command in ["Get-Date; hostname", "Get-Process (hostname)", "hostname > x", "Get-Date\nhostname",
                        "Get-Service -ComputerName pc"]:
            self.refused("run_command", command=command)


class ReadOnlyRules(Base):
    env = {"TERMINAL_MCP_READ_ONLY": "1"}

    def test_allow_rules_do_not_apply(self):
        self.settings.state.mkdir()
        (self.settings.state / "rules.json").write_text('{"allow": ["echo hi"]}')
        self.refused("run_command", command="echo hi")


class Rules(Base):
    def test_allow_deny_and_shell_does_not_grant_trust(self):
        self.settings.state.mkdir()
        (self.settings.state / "rules.json").write_text('{"allow": ["echo hi"], "deny": ["forbidden"]}')
        self.ok("run_command", command="echo hi")
        self.assertEqual(self.asked, [])
        self.refused("run_command", command="echo forbidden")
        self.ok("shell_run", command="1")
        self.assertFalse((self.settings.state / "trusted.json").exists())
        for command in ["format /q d:", "format d:"]:
            self.refused("run_command", command=command)


class EverydayTools(Base):
    def test_create_rename_copy_delete(self):
        folder = self.inside / "project"
        self.ok("create_folder", path=str(folder / "sub"))
        self.ok("write_file", path=str(folder / "sub" / "a.txt"), content="hi")
        self.ok("move_path", source=str(folder / "sub" / "a.txt"), destination=str(folder / "sub" / "b.txt"))
        self.ok("copy_path", source=str(folder), destination=str(self.inside / "copy"))
        self.assertEqual((self.inside / "copy" / "sub" / "b.txt").read_text(), "hi")
        self.refused("copy_path", source=str(folder), destination=str(self.inside / "copy"))
        self.refused("move_path", source=str(folder), destination=str(folder / "inside-itself"))
        self.ok("delete_path", path=str(folder))
        self.assertFalse(folder.exists())
        self.assertIn("b.txt", self.asked[-1][1])

    def test_no_means_nothing_happens(self):
        path = self.inside / "a.txt"
        path.write_text("x")
        self.answer = lambda title, text: title.startswith("Do you trust")
        self.refused("delete_path", path=str(path))
        self.refused("move_path", source=str(path), destination=str(self.inside / "b.txt"))
        self.assertTrue(path.exists())

    def test_vital_and_protected_places(self):
        self.settings.state.mkdir()
        for path in [str(self.settings.home), str(self.settings.state), str(ROOT), "/"]:
            self.refused("delete_path", path=path)
        self.refused("move_path", source=str(ROOT.parent), destination=str(self.inside / "x"))
        self.assertEqual(self.asked, [])

    def test_links_are_not_followed(self):
        (self.outside / "keep.txt").write_text("keep")
        folder = self.inside / "f"
        folder.mkdir()
        if WINDOWS:
            subprocess.run([os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe"), "/c", "mklink", "/J",
                            str(folder / "link"), str(self.outside)], check=True, capture_output=True)
            self.addCleanup(os.rmdir, folder / "link")
        else:
            (folder / "link").symlink_to(self.outside)
        self.refused("delete_path", path=str(folder / "link"))
        self.refused("delete_path", path=str(folder))
        self.refused("copy_path", source=str(folder), destination=str(self.inside / "c"))
        self.assertTrue((self.outside / "keep.txt").exists())

    def test_looking(self):
        (self.inside / "big.bin").write_bytes(b"0" * 5000)
        self.assertIn("big.bin", self.ok("find_files", path=str(self.inside), name_pattern="*.BIN"))
        self.assertIn("big.bin", self.ok("folder_sizes", path=str(self.inside)))
        self.assertIn("4.9 KB", self.ok("path_info", path=str(self.inside / "big.bin")))
        self.assertIn("free of", self.ok("system_info"))
        self.assertTrue(self.ok("list_processes"))

    def test_stop_process(self):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        self.addCleanup(child.kill)
        self.ok("stop_process", process_id=child.pid)
        self.assertIsNotNone(child.wait(timeout=10))
        self.refused("stop_process", process_id=os.getpid())


class Errors(unittest.TestCase):
    def test_powershell_xml_becomes_text(self):
        from commands import plain_errors
        raw = '#< CLIXML\r\nhello\r\n<Objs Version="1"><S S="Error">bad &lt;path&gt;_x000D__x000A_</S></Objs>'
        self.assertEqual(plain_errors(raw), "hello\r\nbad <path>\r\n")


class Text(unittest.TestCase):
    def test_hidden_characters_are_shown(self):
        self.assertEqual(policy_module.visible("a\u202eb\tc"), "a\\u202eb\\tc")


if __name__ == "__main__":
    unittest.main()
