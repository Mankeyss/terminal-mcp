"""Settings from environment variables, and every location the server uses.

Nothing here is tied to one computer: paths come from the user's profile,
standard Windows variables, or settings.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path


def _flag(env, name: str) -> bool:
    value = env.get(name, "").strip().lower()
    if value in ("", "0", "false", "no"):
        return False
    if value in ("1", "true", "yes"):
        return True
    raise SystemExit(f"terminal-mcp: {name} must be 1 or 0, not {value!r}")


def real(path) -> str:
    """Canonical form for comparisons: follows links and junctions."""
    return os.path.normcase(os.path.realpath(path))


def inside(path, root) -> bool:
    try:
        return os.path.commonpath([real(path), real(root)]) == real(root)
    except ValueError:  # different drives
        return False


@dataclass
class Settings:
    home: Path
    state: Path
    log_file: Path
    server_dir: Path
    allowed: list[str]
    read_only: bool
    auto_edit: bool
    ask_all: bool
    allow_dangerous: bool
    shell_idle: int
    powershell: str | None
    pass_env: set[str]

    @classmethod
    def load(cls, env=None) -> "Settings":
        env = os.environ if env is None else env
        home = Path.home()
        state = home / ".terminal-mcp"

        allowed = []
        raw = env.get("TERMINAL_MCP_ALLOWED_DIRS", "").strip()
        if raw:
            for item in filter(None, (part.strip() for part in raw.split(os.pathsep))):
                folder = os.path.expanduser(item)
                if not os.path.isabs(folder):
                    raise SystemExit(f"terminal-mcp: allowed folder must be a full path: {item!r}")
                allowed.append(real(folder))
            if not allowed:
                raise SystemExit("terminal-mcp: TERMINAL_MCP_ALLOWED_DIRS lists no folders")

        try:
            idle = max(10, int(env.get("TERMINAL_MCP_SHELL_IDLE_SECONDS") or 300))
        except ValueError:
            raise SystemExit("terminal-mcp: TERMINAL_MCP_SHELL_IDLE_SECONDS must be a number")

        settings = cls(
            home=home,
            state=state,
            log_file=Path(env.get("TERMINAL_MCP_LOG") or state / "commands.log"),
            server_dir=Path(__file__).resolve().parent,
            allowed=allowed,
            read_only=_flag(env, "TERMINAL_MCP_READ_ONLY"),
            auto_edit=_flag(env, "TERMINAL_MCP_AUTO_EDIT"),
            ask_all=_flag(env, "TERMINAL_MCP_ASK_ALL"),
            allow_dangerous=_flag(env, "TERMINAL_MCP_ALLOW_DANGEROUS"),
            shell_idle=idle,
            powershell=env.get("TERMINAL_MCP_POWERSHELL") or None,
            pass_env={n.strip().upper() for n in env.get("TERMINAL_MCP_PASS_ENV", "").split(",") if n.strip()},
        )
        for name, on in (("AUTO_EDIT", settings.auto_edit), ("ALLOW_DANGEROUS", settings.allow_dangerous)):
            if on:
                print(f"terminal-mcp: WARNING: TERMINAL_MCP_{name} weakens protection", file=sys.stderr)
        return settings

    def secret_places(self) -> list[Path]:
        """Never readable or writable through the file tools."""
        places = [self.state, self.log_file, self.home / ".claude", self.home / ".claude.json"]
        appdata = os.environ.get("APPDATA")
        if appdata:
            places.append(Path(appdata) / "Claude")
        local = os.environ.get("LOCALAPPDATA")
        if local:  # Microsoft Store installs of the desktop app
            places.extend(Path(local, "Packages").glob("Claude_*"))
        return places

    def frozen_places(self) -> list[Path]:
        """Readable, but never writable through the file tools."""
        places = [self.server_dir]
        if self.powershell:
            places.append(Path(self.powershell))
        return places
