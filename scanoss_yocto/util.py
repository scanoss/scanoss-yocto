"""Small helpers: running tools, JSON files, messages."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
from typing import Any

from .errors import ScanossYoctoError


def run_tool(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
    """Run an external tool; stop with a readable message if it is missing or fails."""
    try:
        return subprocess.run(cmd, check=True, **kwargs)
    except FileNotFoundError:
        raise ScanossYoctoError(f'{cmd[0]} is not installed or not in PATH') from None
    except subprocess.CalledProcessError as e:
        raise ScanossYoctoError(f'{cmd[0]} failed with exit code {e.returncode}') from e


def read_json(path: str) -> Any:
    """The JSON content of a file, or None if it is missing or not JSON."""
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def write_json(path: str, data: object, **kwargs: Any) -> None:
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, **kwargs)


def file_hashes(path: str) -> tuple[str, str]:
    """(md5, sha256) of a file."""
    md5, sha256 = hashlib.md5(usedforsecurity=False), hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            md5.update(block)
            sha256.update(block)
    return md5.hexdigest(), sha256.hexdigest()


def file_sha1(path: str) -> str:
    sha1 = hashlib.sha1(usedforsecurity=False)
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            sha1.update(block)
    return sha1.hexdigest()


def warn(text: str) -> None:
    print(f'warning: {text}', file=sys.stderr)


def say(text: str = '') -> None:
    """A progress or summary line (stderr, flushed so it shows while a step runs)."""
    print(text, file=sys.stderr, flush=True)


def elapsed(start: float) -> str:
    s = time.monotonic() - start
    return f'{s:.1f} s' if s < 60 else f'{int(s // 60)} min {int(s % 60):02d} s'
