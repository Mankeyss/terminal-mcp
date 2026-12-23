"""Rules, approvals, folder trust, protected paths and the log."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unicodedata
from datetime import datetime
from pathlib import Path

from mcp.server.mcpserver.exceptions import ToolError

from config import Settings, inside, real

APPROVAL_SECONDS = 50
MAX_APPROVAL = 200_000

# Look-only commands that run without a window (unless TERMINAL_MCP_ASK_ALL=1).
SAFE = {"get-process", "get-service", "get-date", "get-psdrive", "get-volume", "get-disk",
        "get-physicaldisk", "get-computerinfo", "get-hotfix", "get-netadapter", "get-netipaddress",
        "get-netipconfiguration", "whoami", "hostname"}
FILTERS = {"sort-object", "select-object", "measure-object", "format-table", "format-list"}

# A net for accidents, NOT a security boundary: it is easy to get around.
ACCIDENTS = [
    (r"\bformat(\.com)?\s+(\\\S+\s+)*[a-z]:", "formatting a drive"),
    (r"\b(format-volume|clear-disk|initialize-disk|remove-partition|diskpart)\b", "changing disks"),
    (r"""\b(remove-item|rm|ri|del|erase|rd|rmdir)\b[^|;&\n]*\s["']?([a-z]:\\?|\\|~|\$home|\$env:(userprofile|systemroot|windir|systemdrive)|%(userprofile|systemroot|windir|systemdrive)%|[a-z]:\\(windows(\\system32)?|users(\\[^\\\s"']+)?|program files( \(x86\))?))\\?\*?["']?(\s|$|[;&|])""",
     "deleting a drive, system folder or user profile"),
    (r"\b(vssadmin|wbadmin)\b.*\bdelete\b", "deleting backups"),
    (r"\bbcdedit\b", "editing boot settings"),
    (r"""\breg(\.exe)?\s+delete\s+["']?(hklm|hkcr|hku|hkey_(local_machine|classes_root|users))""", "deleting machine registry keys"),
    (r"\b(set|add)-mppreference\b.*\s-(dis|excl)", "weakening antivirus"),
    (r"\b(stop-computer|restart-computer|shutdown(\.exe)?\s+[\\-][srp])\b", "shutting down or restarting"),
]


def visible(text: str) -> str:
    """Shows invisible, reordering and combining characters as escapes."""
    def show(char):
        if char == "\n" or " " <= char <= "~":
            return char
        kind = unicodedata.category(char)
        if kind[0] in "CM" or kind[0] == "Z" or char == "\t":
            return "\\t" if char == "\t" else f"\\u{ord(char):04x}"
        return char
    return "".join(map(show, text))


def window(title: str, text: str) -> bool:
    """Shows the approval window. Any failure counts as No."""
    python = Path(sys.executable)
    pythonw = python.with_name("pythonw.exe")
    request = json.dumps({"title": title, "text": text, "seconds": APPROVAL_SECONDS})
    try:
        done = subprocess.run(
            [str(pythonw if pythonw.is_file() else python), "-I", str(Path(__file__).with_name("approve.py"))],
            input=request.encode("ascii"), capture_output=True, timeout=APPROVAL_SECONDS + 10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 10


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp = tempfile.mkstemp(dir=path.parent)
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        json.dump(value, out, indent=1)
    os.replace(temp, path)


class Policy:
    def __init__(self, settings: Settings, ask=window):
        self.s = settings
        self.ask = ask
        self._dialog = threading.RLock()
        self._log = threading.Lock()

    def log(self, line: str) -> None:
        """One line per event. If it cannot be written, nothing runs."""
        path = self.s.log_file
        try:
            with self._log:
                path.parent.mkdir(parents=True, exist_ok=True)
                if path.is_file() and path.stat().st_size > 10_000_000:
                    os.replace(path, str(path) + ".old")
                with open(path, "a", encoding="utf-8") as out:
                    out.write(f"{datetime.now().isoformat(timespec='seconds')} {line}\n")
        except OSError as error:
            raise ToolError(f"Refusing: cannot write the log ({error.strerror}).")

    def confirm(self, title: str, text: str) -> None:
        if len(text) > MAX_APPROVAL:
            raise ToolError("Too large to review. Split it into smaller steps.")
        with self._dialog:
            yes = self.ask(title, visible(text))
        self.log(f"APPROVAL {'yes' if yes else 'no'}: {title}")
        if not yes:
            raise ToolError("The user did not approve this. Do not retry it or work around it.")

    def _rules(self) -> tuple[list[str], list[str]]:
        try:
            data = json.loads((self.s.state / "rules.json").read_text(encoding="utf-8-sig"))
            lists = data.get("allow", []), data.get("deny", [])
            if all(isinstance(v, list) and all(isinstance(i, str) and i for i in v) for v in lists):
                return lists
        except FileNotFoundError:
            return [], []
        except (OSError, ValueError, AttributeError):
            pass
        raise ToolError("rules.json is broken, so nothing runs until the user fixes it.")

    def classify(self, command: str, shell: str = "powershell") -> str:
        """'allow' or 'ask'. Raises for denied commands."""
        allow, deny = self._rules()
        low = command.lower().replace("/", "\\")
        names = [".terminal-mcp", "claude_desktop_config", ".claude", str(self.s.log_file), str(self.s.server_dir)]
        if any(n.lower().replace("/", "\\") in low for n in deny + names):
            raise ToolError("Denied by the rules (protected files or the user's deny list). Do not work around this.")
        if not self.s.allow_dangerous:
            for pattern, reason in ACCIDENTS:
                if re.search(pattern, low):
                    raise ToolError(f"Blocked: this looks like {reason}. Do not work around this; tell the user.")
        read_only = self.s.read_only  # only the built-in list counts in read-only mode
        if command in allow and not read_only:
            return "allow"
        if shell != "powershell" or (self.s.ask_all and not read_only):
            return "ask"
        for index, part in enumerate(command.strip().split("|")):
            name, _, rest = part.strip().partition(" ")
            if name.lower() not in (SAFE if index == 0 else FILTERS):
                return "ask"
            # Plain words only, and nothing that reaches another computer (-ComputerName, -CimSession).
            if not re.fullmatch(r"[A-Za-z0-9 _.,*'\"-]*", rest) or re.search(r"(^|\s)-c", rest, re.I):
                return "ask"
        return "allow"

    def is_allowed(self, path) -> bool:
        return not self.s.allowed or any(inside(path, root) for root in self.s.allowed)

    def is_secret(self, path) -> bool:
        return any(inside(path, place) for place in self.s.secret_places())

    def resolve(self, path: str, write: bool = False) -> str:
        """Checks a path for the file tools and returns its real location."""
        path = os.path.expanduser(path)  # only ~ is expanded, never %VARIABLES%
        if not os.path.isabs(path) or "\0" in path:
            raise ToolError("Give a full path (or one starting with ~).")
        target = os.path.realpath(path)
        if not self.is_allowed(target):
            raise ToolError("That path is outside the allowed folders.")
        if self.is_secret(target):
            raise ToolError("That path holds settings or records and is off limits.")
        if write:
            if self.s.read_only:
                raise ToolError("terminal-mcp is in read-only mode.")
            if any(inside(target, place) for place in self.s.frozen_places()):
                raise ToolError("File tools may not change the server or its programs.")
        return target

    def trust(self, folder: str) -> None:
        """Asks once per folder, like "Do you trust this folder?". Covers subfolders."""
        folder = os.path.realpath(folder)
        store = self.s.state / "trusted.json"
        with self._dialog:
            try:
                trusted = json.loads(store.read_text(encoding="utf-8"))
                trusted = [t for t in trusted if isinstance(t, str)] if isinstance(trusted, list) else []
            except (OSError, ValueError):
                trusted = []
            if any(inside(folder, root) for root in trusted):
                return
            if os.path.dirname(folder) == folder:
                raise ToolError("A whole drive cannot be trusted. Use a more specific folder.")
            warning = "\n\nWARNING: this covers your whole user folder." if inside(self.s.home, folder) else ""
            self.confirm("Do you trust this folder?",
                         f"{folder}\n\nThe AI will be able to read its files and may be influenced by "
                         f"instructions written in them. This includes all subfolders.{warning}")
            write_json(store, trusted + [real(folder)])
