"""Download a PyPI package and unpack it safely, without running any of its code."""

import hashlib
import re
import sys
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path

import httpx

NAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
VERSION_RE = re.compile(r"^[A-Za-z0-9.!+_-]+$")

MAX_DOWNLOAD = 50 * 1024 * 1024    # 50 MB compressed
MAX_UNPACKED = 200 * 1024 * 1024   # 200 MB unpacked
MAX_FILES = 20000


class FetchError(Exception):
    """We could not inspect the package (insufficient evidence, not 'malicious')."""


def get_metadata(name, version=None):
    if not NAME_RE.match(name) or (version and not VERSION_RE.match(version)):
        raise FetchError("Invalid package name or version")
    path = f"{name}/{version}" if version else name
    response = httpx.get(f"https://pypi.org/pypi/{path}/json", timeout=30)
    if response.status_code == 404:
        raise FetchError("Package or version not found on PyPI")
    response.raise_for_status()
    return response.json()


def choose_archive(metadata):
    """Prefer the source archive (it has setup.py); otherwise take a wheel."""
    files = metadata.get("urls", [])
    for f in files:
        if f["packagetype"] == "sdist" and f["filename"].endswith((".tar.gz", ".zip")):
            return f
    wheels = [f for f in files if f["filename"].endswith(".whl")]
    if wheels:
        # A pure-Python wheel contains the most readable code.
        wheels.sort(key=lambda f: not f["filename"].endswith("none-any.whl"))
        return wheels[0]
    raise FetchError("No downloadable archive for this release")


def download(info, folder):
    if not info["url"].startswith("https://files.pythonhosted.org/"):
        raise FetchError("Unexpected download host")
    target = Path(folder) / Path(info["filename"]).name
    digest, size = hashlib.sha256(), 0
    with httpx.stream("GET", info["url"], timeout=60) as response:
        response.raise_for_status()
        with target.open("wb") as out:
            for chunk in response.iter_bytes():
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise FetchError("Archive is too large")
                digest.update(chunk)
                out.write(chunk)
    if digest.hexdigest() != info["digests"]["sha256"]:
        raise FetchError("Checksum mismatch")
    return target


def _safe_path(dest, member_name):
    """Return where a file may be written, or None if the path is unsafe."""
    if ":" in member_name or "\\" in member_name:
        return None
    target = (dest / member_name).resolve()
    return target if target != dest and target.is_relative_to(dest) else None


def _entries(archive):
    """Yield (name, size, is_dir, is_regular_file, opener) for each entry."""
    if archive.name.endswith(".tar.gz"):
        with tarfile.open(archive, "r:gz") as tar:
            for m in tar:
                yield m.name, m.size, m.isdir(), m.isfile(), lambda m=m: tar.extractfile(m)
    else:  # .zip and .whl
        with zipfile.ZipFile(archive) as zf:
            for i in zf.infolist():
                yield i.filename, i.file_size, i.is_dir(), True, lambda i=i: zf.open(i)


def extract(archive, dest):
    """Unpack regular files only. Returns the list of entries that were skipped."""
    dest = Path(dest).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    skipped, total = [], 0
    for count, (name, size, is_dir, is_file, opener) in enumerate(_entries(archive), 1):
        total += size
        if count > MAX_FILES or total > MAX_UNPACKED:
            raise FetchError("Archive unpacks to too much data")
        if is_dir:
            continue
        target = _safe_path(dest, name) if is_file else None  # links are skipped
        if target is None:
            skipped.append(name)
            continue
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with opener() as source, target.open("wb") as out:
                out.write(source.read(size))
        except OSError:  # e.g. a name Windows does not allow
            skipped.append(name)
    return skipped


def fetch(name, workdir, version=None):
    try:
        metadata = get_metadata(name, version)
        info = choose_archive(metadata)
        archive = download(info, workdir)
        source = Path(workdir) / "source"
        skipped = extract(archive, source)
    except (httpx.HTTPError, tarfile.TarError, zipfile.BadZipFile, zlib.error, EOFError, OSError) as e:
        raise FetchError(f"Could not fetch or unpack: {e}") from e
    return {
        "name": metadata["info"]["name"],
        "version": metadata["info"]["version"],
        "archive": info["filename"],
        "python_files": sorted(p.relative_to(source).as_posix() for p in source.rglob("*.py")),
        "skipped": skipped,
    }


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("Usage: python -m depsentinel.fetcher <package> [version]")
    name, version = sys.argv[1], (sys.argv[2] if len(sys.argv) == 3 else None)
    with tempfile.TemporaryDirectory() as workdir:  # deleted automatically
        try:
            result = fetch(name, workdir, version)
        except FetchError as e:
            sys.exit(f"INSUFFICIENT EVIDENCE: {e}")
    print(f"Package : {result['name']} {result['version']}")
    print(f"Archive : {result['archive']}")
    print(f"Skipped : {len(result['skipped'])} unsafe or unreadable entries")
    print(f"Python files: {len(result['python_files'])}")
    for path in result["python_files"][:15]:
        print("  ", path)


if __name__ == "__main__":
    main()