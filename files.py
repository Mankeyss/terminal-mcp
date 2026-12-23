"""Reading, writing, searching and undoing changes to text files."""
from __future__ import annotations

import ctypes
import difflib
import fnmatch
import itertools
import json
import os
import stat
import tempfile
import time
import uuid

from mcp.server.mcpserver.exceptions import ToolError

from policy import Policy, write_json

MAX_FILE = 2_000_000
MAX_REPLY = 20_000
MAX_BACKUP_BYTES = 100_000_000
SKIP = {".git", "node_modules", ".venv", "__pycache__"}
DEVICES = {"con", "prn", "aux", "nul", "conin$", "conout$",
           *(f"com{i}" for i in range(10)), *(f"lpt{i}" for i in range(10))}


def load(path: str) -> tuple[str, str, bytes]:
    """Returns (text, encoding, raw bytes) of a normal, small text file."""
    if os.path.basename(path).split(".")[0].strip().lower() in DEVICES:
        raise ToolError("That is a Windows device name, not a file.")
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            raise ToolError("Not a normal file.")
        with open(path, "rb") as handle:
            data = handle.read(MAX_FILE + 1)
    except OSError as error:
        raise ToolError(f"Cannot read the file: {error.strerror}")
    if len(data) > MAX_FILE:
        raise ToolError("File is larger than 2 MB.")
    try:
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            return data.decode("utf-16"), "utf-16", data
        if b"\0" in data:
            raise ToolError("This looks like a binary file.")
        encoding = "utf-8-sig" if data.startswith(b"\xef\xbb\xbf") else "utf-8"
        return data.decode(encoding), encoding, data
    except UnicodeDecodeError:
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            raise ToolError("Damaged UTF-16 file; not touching it.")
        return data.decode("latin-1"), "latin-1", data  # every byte survives a round trip


def replace_file(path: str, data: bytes) -> None:
    """Writes safely. On Windows the old file's permissions are kept."""
    handle, temp = tempfile.mkstemp(dir=os.path.dirname(path))
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(data)
        if os.name == "nt" and os.path.exists(path):
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            if not kernel.ReplaceFileW(ctypes.c_wchar_p(path), ctypes.c_wchar_p(temp), None, 0, None, None):
                raise ToolError(f"Could not replace the file (Windows error {ctypes.get_last_error()}).")
        else:
            if os.path.exists(path):
                os.chmod(temp, stat.S_IMODE(os.stat(path).st_mode))
            os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def current(path: str) -> bytes | None:
    return load(path)[2] if os.path.lexists(path) else None


class Files:
    def __init__(self, policy: Policy):
        self.p = policy
        self.backups = policy.s.state / "backups"

    def _open(self, path: str, write: bool = False, folder: bool = False) -> str:
        target = self.p.resolve(path, write)
        self.p.trust(target if folder else os.path.dirname(target))
        return target

    def read(self, path, start_line=1, max_lines=500):
        target = self._open(path)
        lines = load(target)[0].splitlines()
        first = max(1, start_line)
        shown, size = [], 0
        for line in lines[first - 1:first - 1 + max(1, max_lines)]:
            size += len(line) + 1
            if size > MAX_REPLY:
                if not shown:
                    shown.append(line[:MAX_REPLY] + " [line cut]")
                break
            shown.append(line)
        self.p.log(f"READ {target!r}")
        if not shown:
            return f"{target}: no lines from {first}; the file has {len(lines)}."
        return f"{target} (lines {first}-{first + len(shown) - 1} of {len(lines)})\n" + "\n".join(shown)

    def list(self, path):
        target = self._open(path, folder=True)
        if not os.path.isdir(target):
            raise ToolError("Not a folder.")
        rows = []
        try:
            with os.scandir(target) as entries:
                for entry in itertools.islice(entries, 2000):
                    try:
                        is_dir = entry.is_dir()
                        info = "<folder>" if is_dir else f"{entry.stat().st_size} bytes"
                    except OSError:
                        is_dir, info = False, "unreadable"
                    rows.append((not is_dir, entry.name.lower(), f"{entry.name}  {info}"))
        except OSError as error:
            raise ToolError(f"Cannot list the folder: {error.strerror}")
        self.p.log(f"LIST {target!r}")
        note = " (first 2000 entries read)" if len(rows) == 2000 else ""
        return f"{target}{note}\n" + "\n".join(row[2] for row in sorted(rows)[:500])

    def search(self, query, path, file_pattern="*", case_sensitive=False, max_results=50):
        root = self._open(path, folder=True)
        if not query or not os.path.isdir(root):
            raise ToolError("Give a search text and an existing folder.")
        self.p.log(f"SEARCH {root!r}")
        needle = query if case_sensitive else query.lower()
        limit = max(1, min(max_results, 200))
        found, deadline = [], time.monotonic() + 20

        def plain(folder, name):  # not a link or junction, and not off limits
            full = os.path.join(folder, name)
            expected = os.path.join(os.path.realpath(folder), name)
            return os.path.normcase(os.path.realpath(full)) == os.path.normcase(expected) and not self.p.is_secret(full)

        for folder, subfolders, names in os.walk(root):
            if time.monotonic() > deadline:
                return "\n".join(found + ["[stopped after 20 seconds; search a smaller folder]"])
            subfolders[:] = [d for d in subfolders if d not in SKIP and plain(folder, d)]
            for name in names:
                if time.monotonic() > deadline:
                    break
                if not fnmatch.fnmatch(name, file_pattern) or not plain(folder, name):
                    continue
                full = os.path.join(folder, name)
                try:
                    text = load(full)[0]
                except ToolError:
                    continue
                for number, line in enumerate(text.splitlines(), 1):
                    if needle in (line if case_sensitive else line.lower()):
                        found.append(f"{full}:{number}: {line.strip()[:200]}")
                        if len(found) >= limit:
                            return "\n".join(found + ["[result limit reached]"])
        return "\n".join(found) or "No matches."

    def _approve(self, title, target, old: bytes | None, new_text: str, old_text: str):
        """Shows the complete change, then checks nothing moved while the user was reading."""
        if not self.p.s.auto_edit:
            diff = "\n".join(difflib.unified_diff(
                old_text.splitlines(), new_text.splitlines(), "before", "after", lineterm="", n=3))
            if old is not None and not diff:
                diff = "Only line endings or encoding change."
            elif not diff:
                diff = "(new empty file)"
            self.p.confirm(title, f"{target}\n\n{diff}")
        if self.p.resolve(target, write=True) != target or current(target) != old:
            raise ToolError("The file changed while waiting for approval. Nothing was written.")

    def _save(self, target, data: bytes, old: bytes | None):
        backup = self._backup(target, old) if old is not None else None
        try:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            replace_file(target, data)
        except BaseException:
            if backup:
                self._forget(backup)
            raise

    def write(self, path, content, overwrite=False):
        target = self._open(path, write=True)
        old = current(target)
        if old is not None and not overwrite:
            raise ToolError("File exists. Use edit_file, or set overwrite=true.")
        data = content.encode("utf-8")
        if len(data) > MAX_FILE:
            raise ToolError("Content is larger than 2 MB.")
        self._approve("Write this file?", target, old, content, load(target)[0] if old is not None else "")
        self.p.log(f"WRITE {target!r} bytes={len(data)}")
        self._save(target, data, old)
        return f"Wrote {len(data)} bytes to {target}"

    def edit(self, path, old_text, new_text):
        target = self._open(path, write=True)
        text, encoding, old = load(target)
        # Only for files that use CRLF throughout.
        if "\r\n" in text and text.count("\n") == text.count("\r\n") and "\r" not in old_text + new_text:
            old_text, new_text = (t.replace("\n", "\r\n") for t in (old_text, new_text))
        count = text.count(old_text) if old_text else 0
        if count != 1:
            raise ToolError(f"old_text must match exactly once; it matched {count} times.")
        result = text.replace(old_text, new_text)
        try:
            data = result.encode(encoding)
        except UnicodeEncodeError:
            raise ToolError(f"The new text has characters this {encoding} file cannot hold.")
        self._approve("Edit this file?", target, old, result, text)
        self.p.log(f"EDIT {target!r}")
        self._save(target, data, old)
        return f"Edited {target}"

    # Backups: <time>-<random>.bak plus .json naming the original.
    def _ids(self):
        try:
            return sorted((n[:-4] for n in os.listdir(self.backups) if n.endswith(".bak")), reverse=True)
        except OSError:
            return []

    def _forget(self, backup_id):
        for suffix in (".bak", ".json"):
            try:
                os.remove(self.backups / (backup_id + suffix))
            except OSError:
                pass

    def _backup(self, target, data: bytes):
        backup_id = f"{time.time_ns()}-{uuid.uuid4().hex[:6]}"
        self.backups.mkdir(parents=True, exist_ok=True)
        (self.backups / (backup_id + ".bak")).write_bytes(data)
        write_json(self.backups / (backup_id + ".json"), {"path": target})
        total = 0
        for count, old_id in enumerate(self._ids()):
            try:
                total += (self.backups / (old_id + ".bak")).stat().st_size
            except OSError:
                continue
            if count >= 200 or total > MAX_BACKUP_BYTES:
                self._forget(old_id)
        return backup_id

    def _origin(self, backup_id):
        try:
            return str(json.loads((self.backups / (backup_id + ".json")).read_text(encoding="utf-8"))["path"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def list_backups(self, offset=0):
        rows = []
        for backup_id in self._ids():
            path = self._origin(backup_id)
            if path and self.p.is_allowed(path):
                when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(backup_id.split("-")[0]) / 1e9))
                rows.append(f"{backup_id}  {when}  {path}")
        page = rows[max(0, offset):max(0, offset) + 40]
        self.p.log("LIST BACKUPS")
        return "\n".join(page + [f"({len(rows)} backups in total)"])

    def restore(self, backup_id):
        if backup_id not in self._ids() or not self._origin(backup_id):
            raise ToolError("No such backup.")
        target = self._open(self._origin(backup_id), write=True)
        text, _, data = load(str(self.backups / (backup_id + ".bak")))
        old = current(target)
        # Restoring always asks, even with AUTO_EDIT.
        diff = "\n".join(difflib.unified_diff(
            load(target)[0].splitlines() if old is not None else [], text.splitlines(),
            "current", "restored", lineterm=""))
        self.p.confirm("Restore this file?", f"{target}\nbackup {backup_id}\n\n{diff}")
        if self.p.resolve(target, write=True) != target or current(target) != old:
            raise ToolError("The file changed while waiting for approval. Nothing was written.")
        self.p.log(f"RESTORE {target!r} from {backup_id}")
        self._save(target, data, old)
        return f"Restored {target}"
