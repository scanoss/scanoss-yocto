"""Small helpers: running tools, JSON files, messages."""

import hashlib
import json
import subprocess
import sys
import time


def run_tool(cmd, **kwargs):
    """Run an external tool; stop with a readable message if it is missing or fails."""
    try:
        return subprocess.run(cmd, check=True, **kwargs)
    except FileNotFoundError:
        sys.exit(f'{cmd[0]} is not installed or not in PATH')
    except subprocess.CalledProcessError as e:
        sys.exit(f'{cmd[0]} failed with exit code {e.returncode}')


def read_json(path):
    """The JSON content of a file, or None if it is missing or not JSON."""
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def write_json(path, data, **kwargs):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, **kwargs)


def file_hashes(path):
    """(md5, sha256) of a file."""
    md5, sha256 = hashlib.md5(usedforsecurity=False), hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            md5.update(block)
            sha256.update(block)
    return md5.hexdigest(), sha256.hexdigest()


def warn(text):
    print(f'warning: {text}', file=sys.stderr)


def say(text=''):
    """A progress or summary line (stderr, flushed so it shows while a step runs)."""
    print(text, file=sys.stderr, flush=True)


def elapsed(start):
    s = time.monotonic() - start
    return f'{s:.1f} s' if s < 60 else f'{int(s // 60)} min {int(s % 60):02d} s'
