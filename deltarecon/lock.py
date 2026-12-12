"""Lock file so two runs never overlap (important when cron triggers runs)."""
from __future__ import annotations

import os
from pathlib import Path


class LockBusy(RuntimeError):
    pass


class RunLock:
    def __init__(self, path):
        self.path = Path(path)
        self._held = False

    def __enter__(self):
        for _ in range(2):
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                if self._stale():
                    try:
                        self.path.unlink()
                    except FileNotFoundError:
                        pass
                    continue
                raise LockBusy(f"Another run is in progress (lock file: {self.path})")
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            self._held = True
            return self
        raise LockBusy(f"Could not acquire lock {self.path}")

    def _stale(self) -> bool:
        try:
            pid = int(self.path.read_text().strip())
        except (OSError, ValueError):
            return True
        if os.name != "posix":
            return False  # cannot check safely; require manual removal
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        return False

    def __exit__(self, *exc):
        if self._held:
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass
            self._held = False
