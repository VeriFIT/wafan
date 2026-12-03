"""Lazy download of a prebuilt z3-noodler binary for the current platform.

z3-noodler (https://github.com/VeriFIT/z3-noodler) does not ship on PyPI, so
users would otherwise have to build or install it themselves. This module
downloads the matching release asset on first use and caches it locally, so
`wafan` works out of the box on the platforms z3-noodler publishes binaries
for (Linux x86_64, macOS arm64/x86_64).
"""

from __future__ import annotations

import os
import platform
import socket
import stat
import sys
import urllib.request
import uuid
from pathlib import Path

#: Pinned release; override with WAFAN_Z3_NOODLER_VERSION to track another tag.
_DEFAULT_VERSION = "v1.6.1"

#: Bound how long a download can block before failing over to a system solver.
_DOWNLOAD_TIMEOUT_SECONDS = 30

_REPO = "VeriFIT/z3-noodler"

#: (system, machine) -> release asset name, per https://github.com/VeriFIT/z3-noodler/releases.
#: Releases v1.5.1 to v1.7.1 use these names.
_LEGACY_ASSETS = {
    ("Linux", "x86_64"): "z3-noodler-ubuntu-24.04-x86_64-shared",
    ("Darwin", "arm64"): "z3-noodler-macos-15-arm64-shared",
    ("Darwin", "x86_64"): "z3-noodler-macos-15-intel-x86_64-shared",
}

#: Names from v1.7.2 on. v1.8.1 and later publish no macOS x86_64 binary; the
#: download then fails and wafan falls back to a system solver.
_ASSETS = {
    ("Linux", "x86_64"): "z3-noodler-linux-x86_64",
    ("Darwin", "arm64"): "z3-noodler-macos-arm64",
    ("Darwin", "x86_64"): "z3-noodler-macos-x86_64",
}

#: First release that uses the names in :data:`_ASSETS`.
_RENAMED_IN = (1, 7, 2)


def current_platform_key() -> tuple[str, str]:
    return (platform.system(), platform.machine())


def _version_tuple(version: str) -> tuple[int, ...] | None:
    """``"v1.8.2"`` -> ``(1, 8, 2)``; None if *version* is not such a tag."""
    try:
        return tuple(int(part) for part in version.lstrip("v").split("."))
    except ValueError:
        return None


def asset_name_for(
    platform_key: tuple[str, str] | None = None, version: str | None = None,
) -> str | None:
    """Return the release asset name for a (system, machine) pair, or None if unsupported.

    The names changed in v1.7.2, so they depend on *version* (default: the
    pinned release, or $WAFAN_Z3_NOODLER_VERSION). A tag that is not
    ``vX.Y.Z`` is assumed to be recent.
    """
    version = version or os.environ.get("WAFAN_Z3_NOODLER_VERSION", _DEFAULT_VERSION)
    parsed = _version_tuple(version)
    table = _LEGACY_ASSETS if parsed is not None and parsed < _RENAMED_IN else _ASSETS
    return table.get(platform_key or current_platform_key())


def cache_dir() -> Path:
    """Directory where downloaded solver binaries are cached."""
    override = os.environ.get("WAFAN_CACHE_DIR")
    if override:
        return Path(override)
    if sys.platform == "darwin":
        base = Path.home() / "Library" / "Caches"
    elif os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home()))
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return base / "wafan" / "solvers"


def ensure_z3_noodler(version: str | None = None, quiet: bool = False) -> Path | None:
    """Return a local path to a working z3-noodler binary, downloading it if needed.

    Returns None if the current platform has no published binary or the
    download fails; callers should fall back to a system-installed solver.
    """
    version = version or os.environ.get("WAFAN_Z3_NOODLER_VERSION", _DEFAULT_VERSION)
    asset = asset_name_for(None, version)
    if asset is None:
        return None

    dest_dir = cache_dir() / version
    dest = dest_dir / asset
    if dest.is_file() and dest.stat().st_size > 0:
        return dest

    url = f"https://github.com/{_REPO}/releases/download/{version}/{asset}"
    if not quiet:
        print(f"wafan: downloading z3-noodler {version} ({asset})...", file=sys.stderr)

    dest_dir.mkdir(parents=True, exist_ok=True)
    # Unique per attempt so concurrent downloads (e.g. parallel CI jobs) can't
    # corrupt each other's in-flight write to a shared temp path.
    tmp = dest.with_name(f"{dest.name}.{os.getpid()}-{uuid.uuid4().hex[:8]}.part")
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(_DOWNLOAD_TIMEOUT_SECONDS)
        urllib.request.urlretrieve(url, tmp)
        if tmp.stat().st_size == 0:
            raise OSError("downloaded file is empty")
        tmp.chmod(tmp.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        tmp.rename(dest)
    except Exception as exc:
        if not quiet:
            print(f"wafan: failed to download z3-noodler: {exc}", file=sys.stderr)
        tmp.unlink(missing_ok=True)
        return None
    finally:
        socket.setdefaulttimeout(old_timeout)
    return dest


def download_solver_cli(argv: list[str] | None = None) -> int:
    """Entry point for the `wafan-download-solver` console script.

    Pre-fetches the z3-noodler binary so it's already cached before the
    first `wafan` run — useful in CI/Docker image builds or offline setups.
    """
    import argparse

    parser = argparse.ArgumentParser(
        prog="wafan-download-solver",
        description="Pre-fetch the z3-noodler binary used by wafan, without running an analysis.",
    )
    parser.add_argument(
        "--version",
        default=None,
        metavar="TAG",
        help=f"z3-noodler release tag to download (default: {_DEFAULT_VERSION}, or $WAFAN_Z3_NOODLER_VERSION).",
    )
    args = parser.parse_args(argv)

    path = ensure_z3_noodler(version=args.version)
    if path is None:
        print(
            "wafan: no prebuilt z3-noodler binary available for this platform "
            f"({current_platform_key()}); falling back to 'z3' on PATH at runtime",
            file=sys.stderr,
        )
        return 1
    print(f"wafan: z3-noodler ready at {path}")
    return 0
