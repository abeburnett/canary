"""Cross-platform OS compatibility layer (macOS tested; Linux & Windows supported)."""
from __future__ import annotations

import os
import sys

try:
    import fcntl as _fcntl
except ImportError:  # Windows
    _fcntl = None

try:
    import msvcrt as _msvcrt
except ImportError:  # POSIX
    _msvcrt = None


def is_macos() -> bool:
    return sys.platform == "darwin"


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def is_windows() -> bool:
    return sys.platform == "win32"


def default_support_dir(home: str | None = None) -> str:
    base = home or os.path.expanduser("~")
    if is_macos():
        return os.path.join(base, "Library", "Application Support", "Canary")
    if is_windows():
        local_app = os.environ.get("LOCALAPPDATA") or os.path.join(base, "AppData", "Local")
        return os.path.join(local_app, "SkillCanary")
    xdg = os.environ.get("XDG_DATA_HOME") or os.path.join(base, ".local", "share")
    return os.path.join(xdg, "skillcanary")


def default_lib_dir(home: str | None = None) -> str:
    if is_macos():
        return "/Library/Application Support/SkillCanary"
    return os.path.join(default_support_dir(home), "lib")


def lock_file(fd: int, nonblocking: bool = False) -> None:
    """Acquire an exclusive advisory lock on an open file descriptor."""
    if _fcntl is not None:
        flags = _fcntl.LOCK_EX | (_fcntl.LOCK_NB if nonblocking else 0)
        _fcntl.flock(fd, flags)
        return
    if _msvcrt is not None:
        mode = _msvcrt.LK_NBLCK if nonblocking else _msvcrt.LK_LOCK
        _msvcrt.locking(fd, mode, 1)


def unlock_file(fd: int) -> None:
    """Release an advisory lock on an open file descriptor."""
    if _fcntl is not None:
        _fcntl.flock(fd, _fcntl.LOCK_UN)
        return
    if _msvcrt is not None:
        try:
            _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
        except OSError:
            pass


def nofollow_flag() -> int:
    return getattr(os, "O_NOFOLLOW", 0)


def nonblock_flag() -> int:
    return getattr(os, "O_NONBLOCK", 0)
