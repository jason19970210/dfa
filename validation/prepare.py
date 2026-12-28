"""Explicitly provision public test data outside the checkout. Never called by analysis."""

import argparse
import gzip
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCES = json.loads((HERE / "sources.json").read_text(encoding="utf-8"))


def verify(path, expected):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size != expected["bytes"]:
        raise ValueError(f"{path.name}: unexpected file type or size")
    with path.open("rb") as f:
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    if sha != expected["sha256"]:
        raise ValueError(f"{path.name}: SHA-256 mismatch")


def download(path, expected):
    subprocess.run(
        [
            "curl",
            "--disable",
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--retry",
            "3",
            "--max-time",
            "1200",
            "--connect-timeout",
            "30",
            "--max-filesize",
            str(expected["bytes"]),
            "--output",
            str(path),
            expected["url"],
        ],
        check=True,
    )


def publish(path, expected, writer):
    """Check any existing file. Install only a complete, verified new file."""
    if os.path.lexists(path):
        verify(path, expected)
        return False
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        part = Path(tmp) / "partial"
        writer(part, expected)
        verify(part, expected)
        part.chmod(0o400)
        os.link(part, path)
    return True


def destination(root, relative):
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts or not path.name:
        raise ValueError("Unsafe sample destination")
    folder = root
    for name in path.parts[:-1]:
        folder = folder / name
        if folder.is_symlink():
            raise ValueError("Symlinked sample directory")
        folder.mkdir(exist_ok=True, mode=0o700)
    return folder / path.name


def copy_member(src, path, expected):
    with path.open("xb") as dst:
        written = 0
        while chunk := src.read(1024 * 1024):
            written += len(chunk)
            if written > expected["bytes"]:
                raise ValueError("Decompressed data exceeded its expected size")
            dst.write(chunk)


def install(archive, info, root):
    fetched = publish(archive, info, download)
    for name, expected in info["members"].items():
        path = destination(root, expected["path"])

        def expand(part, spec, member=name):
            if archive.suffix == ".gz":
                with gzip.open(archive, "rb") as stream:
                    copy_member(stream, part, spec)
            else:
                with zipfile.ZipFile(archive) as z, z.open(member) as stream:
                    copy_member(stream, part, spec)

        publish(path, expected, expand)
    return fetched


def external(path):
    if path.is_symlink():
        raise ValueError("Use a dedicated local directory without symlinks")
    path = path.resolve()
    if path.is_relative_to(HERE.parent):
        raise ValueError("Choose a directory outside the repository")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Dedicated directory for verified public data")
    parser.add_argument("--cache", type=Path, help="Separate archive cache, also outside the checkout")
    parser.add_argument("--dataset", choices=["linux", "windows", "disk", "memory", "all"], default="memory")
    args = parser.parse_args()
    root = external(args.directory)
    cache = external(args.cache or root / "archives")
    selection = {"memory": ["linux", "windows"], "all": ["linux", "windows", "disk"]}.get(args.dataset, [args.dataset])
    with tempfile.NamedTemporaryFile("w", dir=root, prefix="provision-", suffix=".jsonl", delete=False) as log:
        for name, info in SOURCES.items():
            if info["dataset"] not in selection:
                continue
            fetched = install(cache / name, info, root)
            entry = {"at": datetime.now(UTC).isoformat(), "name": name, "fetched": fetched, **info}
            print(json.dumps(entry), file=log, flush=True)
            print(f"Verified {name}  {info['sha256']}", flush=True)
        print(f"Provisioning log {log.name}")


if __name__ == "__main__":
    main()
