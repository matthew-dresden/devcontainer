#!/usr/bin/env python3
"""check_provider_pins: enforce the Terraform provider pin policy for platform/infra.

Policy (HCSEC-2026-64, owner decision 2026-12-11): every Terraform provider under
``platform/infra`` is pinned to a version published before the
cutoff recorded in the checksum table, until the owner lifts the pin.

Layout this guard understands:

* ``terragrunt/root.hcl`` declares the exact provider pins (``version = "= X.Y.Z"``) in a
  ``generate`` block whose path ends in ``_override.tf``. Terraform allows one
  ``required_providers`` block per module and each module declares its own range, so the
  pin must be an override file (it replaces the module entry's version); a
  ``required_providers`` block in any other generated file would be rejected as a duplicate.
* Each Terragrunt unit (a ``terragrunt.hcl`` with ``terraform { source = ... }``)
  is a root: it carries a ``.terraform.lock.hcl`` that Terragrunt copies into its
  working directory on ``init``.
* ``terraform-modules/*`` are reusable modules consumed by those units: each keeps a
  range whose upper bound (``<= X.Y.Z``) does not exceed the highest root pin.

The check runs offline against ``platform/infra/provider-checksums.json``, a
committed table of the official ``SHA256SUMS`` entries (and registry publish
times) of every pinned provider version. It reports a violation when:

* a ``required_providers`` entry in a ``root.hcl`` override block is not an exact
  ``= X.Y.Z`` pin, a root.hcl pins none, or a generate block outside ``*_override.tf``
  declares ``required_providers``;
* a module provider constraint has no ``<= X.Y.Z`` upper bound, the bound exceeds
  the highest root pin, a module declares no provider constraint, or a module
  provider has no root pin;
* a Terragrunt unit has no ``.terraform.lock.hcl``;
* a lock file records a version the table does not list, one published on or
  after the cutoff, or one that differs from the root pin;
* a ``zh:`` hash in a lock file is absent from the official checksums for that
  version, the lock lacks ``zh:`` hashes for linux_amd64, linux_arm64,
  darwin_arm64 and darwin_amd64, or it carries fewer than four ``h1:`` hashes.

Usage (from the repository root):
    python3 platform/infra/scripts/check_provider_pins.py [--root PATH] [--table PATH]
    python3 platform/infra/scripts/check_provider_pins.py --refresh [--root PATH] [--table PATH] [--timeout-seconds N]

``--refresh`` is the only online mode: it rebuilds the table from the versions the
lock files record, fetching publish times from the Terraform registry and
checksums from the official release location.

Exit codes:
    0  the tree satisfies the policy (or the table was refreshed)
    1  at least one violation, or the table is missing or malformed
"""

from __future__ import annotations

import argparse
import functools
import json
import re
import subprocess
import sys
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path

DEFAULT_ROOT = Path(".")
DEFAULT_TABLE = Path("platform/infra/provider-checksums.json")
INFRA_DIR = Path("platform/infra")
LOCK_NAME = ".terraform.lock.hcl"
REQUIRED_PLATFORMS = ("linux_amd64", "linux_arm64", "darwin_arm64", "darwin_amd64")
MIN_H1_HASHES = len(REQUIRED_PLATFORMS)
SKIP_DIRS = frozenset({".git", ".terraform", ".terragrunt-cache", ".venv", "node_modules"})
DEFAULT_FETCH_TIMEOUT_SECONDS = 60

EXACT_PIN = re.compile(r"^=\s*(\d+\.\d+\.\d+)$")
UPPER_BOUND = re.compile(r"<=\s*(\d+\.\d+\.\d+)")
LOCK_BLOCK = re.compile(r'^provider\s+"([^"]+)"\s*\{(.*?)^\}', re.DOTALL | re.MULTILINE)
LOCK_VERSION = re.compile(r'^\s*version\s*=\s*"([^"]+)"', re.MULTILINE)
LOCK_HASH = re.compile(r'"((?:h1|zh):[^"]+)"')
ENTRY_START = re.compile(r"([A-Za-z_][\w-]*)\s*=\s*([{\"])")
ATTRIBUTE = re.compile(r'(source|version)\s*=\s*"([^"]*)"')
OVERRIDE_SUFFIX = "_override.tf"
GENERATE_HEADER = re.compile(r'\bgenerate\s+"[^"]+"\s*\{')
PATH_ATTRIBUTE = re.compile(r'\bpath\s*=\s*"([^"]*)"')
ADDRESS_FORMAT = re.compile(r"[a-z0-9-]+/[a-z0-9-]+")
VERSION_FORMAT = re.compile(r"\d+\.\d+\.\d+")
UNIT_SOURCE = re.compile(r"terraform\s*\{[^}]*?\bsource\s*=", re.DOTALL)

Fetcher = Callable[[str], bytes]


class TableError(Exception):
    """The checksum table is missing, unparseable, or structurally invalid."""


def parse_time(value: str) -> datetime:
    """Parse an ISO-8601 timestamp, accepting the ``Z`` suffix on every supported Python."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _strip_comments(text: str) -> str:
    """Remove ``#``, ``//`` and ``/* */`` comments, leaving string literals intact."""
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
            out.append(ch)
        elif ch == "#" or text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 1
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _matching_brace(text: str, open_index: int) -> int:
    """Return the index of the ``}`` closing the ``{`` at ``open_index``, or -1."""
    depth = 0
    in_string = False
    for i in range(open_index, len(text)):
        ch = text[i]
        if in_string:
            if ch == '"' and text[i - 1] != "\\":
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def parse_required_providers(tf_text: str) -> dict[str, dict[str, str | None]]:
    """Map local provider name to ``{"source", "version"}`` for every required_providers block."""
    text = _strip_comments(tf_text)
    providers: dict[str, dict[str, str | None]] = {}
    for header in re.finditer(r"required_providers\s*\{", text):
        start = header.end() - 1
        end = _matching_brace(text, start)
        if end == -1:
            continue
        body = text[start + 1 : end]
        pos = 0
        while (entry := ENTRY_START.search(body, pos)) is not None:
            name, opener = entry.group(1), entry.group(2)
            if opener == '"':
                close = body.find('"', entry.end())
                if close == -1:
                    raise TableError(f"unterminated string for provider {name!r} in required_providers")
                providers[name] = {"source": None, "version": body[entry.end() : close]}
                pos = close + 1
                continue
            close = _matching_brace(body, entry.end() - 1)
            if close == -1:
                raise TableError(f"unterminated block for provider {name!r} in required_providers")
            attrs = dict(ATTRIBUTE.findall(body[entry.end() : close]))
            providers[name] = {"source": attrs.get("source"), "version": attrs.get("version")}
            pos = close + 1
    return providers


def provider_address(name: str, source: str | None) -> str:
    """Normalise a required_providers entry to a ``namespace/name`` address."""
    if source is None:
        return f"hashicorp/{name}"
    return "/".join(source.split("/")[-2:])


def parse_lock(lock_text: str) -> dict[str, tuple[str, list[str]]]:
    """Map ``namespace/name`` to ``(version, hashes)`` for every provider block in a lock file."""
    entries: dict[str, tuple[str, list[str]]] = {}
    for block in LOCK_BLOCK.finditer(lock_text):
        address = "/".join(block.group(1).split("/")[-2:])
        version = LOCK_VERSION.search(block.group(2))
        if version is not None:
            entries[address] = (version.group(1), LOCK_HASH.findall(block.group(2)))
    return entries


def load_table(path: Path) -> tuple[datetime, dict[str, dict[str, dict[str, object]]]]:
    """Load and structurally validate the checksum table; return ``(cutoff, providers)``."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TableError(f"cannot read checksum table {path}: {exc}") from exc
    try:
        cutoff = parse_time(raw["cutoff"])
        providers = raw["providers"]
    except (KeyError, TypeError, ValueError) as exc:
        raise TableError(f"checksum table {path} needs an ISO 'cutoff' and a 'providers' map: {exc!r}") from exc
    if cutoff.tzinfo is None or not isinstance(providers, dict):
        raise TableError(f"checksum table {path}: cutoff must carry a timezone and providers must be a map")
    return cutoff, providers


def _walk(root: Path) -> Iterator[Path]:
    """Yield every directory under ``root``, skipping tool caches and VCS metadata."""
    stack = [root]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(
            child
            for child in sorted(current.iterdir())
            if child.is_dir() and not child.is_symlink() and child.name not in SKIP_DIRS
        )


def _is_terragrunt_unit(directory: Path) -> bool:
    hcl = directory / "terragrunt.hcl"
    return hcl.is_file() and UNIT_SOURCE.search(_strip_comments(hcl.read_text(encoding="utf-8"))) is not None


def _generate_blocks(text: str) -> list[tuple[str, str]]:
    """``(path, body)`` of every ``generate "name" { ... }`` block in HCL ``text``."""
    cleaned = _strip_comments(text)
    blocks: list[tuple[str, str]] = []
    for header in GENERATE_HEADER.finditer(cleaned):
        end = _matching_brace(cleaned, header.end() - 1)
        if end == -1:
            raise TableError("unterminated generate block")
        body = cleaned[header.end() : end]
        path = PATH_ATTRIBUTE.search(body)
        blocks.append((path.group(1) if path else "", body))
    return blocks


def _root_pins(root_hcl: Path, label: str) -> tuple[list[str], dict[str, str]]:
    """Violations and ``{address: exact version}`` pins declared by a ``root.hcl`` override block."""
    violations: list[str] = []
    pins: dict[str, str] = {}
    declared: dict[str, dict[str, str | None]] = {}
    for path, body in _generate_blocks(root_hcl.read_text(encoding="utf-8")):
        providers = parse_required_providers(body)
        if not providers:
            continue
        if path.endswith(OVERRIDE_SUFFIX):
            declared.update(providers)
        else:
            violations.append(
                f"{label}: generate block for {path!r} declares required_providers; "
                f"generate the pin into a *{OVERRIDE_SUFFIX} file so it replaces the module entries "
                "instead of duplicating them"
            )
    if not declared:
        violations.append(f"{label}: no generate block for a *{OVERRIDE_SUFFIX} file pins the providers")
    for name, attrs in declared.items():
        address = provider_address(name, attrs["source"])
        constraint = attrs["version"]
        exact = EXACT_PIN.match(constraint.strip()) if constraint else None
        if exact is None:
            violations.append(f"{label}: provider {address} constraint {constraint!r} is not an exact '= X.Y.Z' pin")
        else:
            pins[address] = exact.group(1)
    return violations, pins


def _check_module(directory: Path, label: str, root_pins: dict[str, str]) -> list[str]:
    violations: list[str] = []
    declared: dict[str, str | None] = {}
    for tf_file in sorted(directory.glob("*.tf")):
        for name, attrs in parse_required_providers(tf_file.read_text(encoding="utf-8")).items():
            declared[provider_address(name, attrs["source"])] = attrs["version"]
    if not declared:
        violations.append(f"{label}: module declares no provider constraint (needs an upper bound '<= X.Y.Z')")
    for address, constraint in declared.items():
        bound = UPPER_BOUND.search(constraint or "")
        if bound is None:
            violations.append(f"{label}: provider {address} constraint {constraint!r} has no '<= X.Y.Z' upper bound")
        elif address not in root_pins:
            violations.append(f"{label}: provider {address} has no exact pin in any root.hcl")
        elif version_tuple(bound.group(1)) > version_tuple(root_pins[address]):
            violations.append(
                f"{label}: provider {address} upper bound {bound.group(1)} exceeds the root pin {root_pins[address]}"
            )
    return violations


def _nearest_root_hcl(unit: Path, root: Path) -> Path | None:
    """The closest ``root.hcl`` at or above ``unit``, searching no higher than ``root / platform/infra``."""
    stop = root / INFRA_DIR
    for parent in [unit, *unit.parents]:
        candidate = parent / "root.hcl"
        if candidate.is_file():
            return candidate
        if parent == stop:
            break
    return None


def _check_lock(
    lock_path: Path,
    label: str,
    pins: dict[str, str],
    cutoff: datetime,
    table: dict[str, dict[str, dict[str, object]]],
) -> list[str]:
    violations: list[str] = []
    locked = parse_lock(lock_path.read_text(encoding="utf-8"))
    for address, pin in pins.items():
        if address not in locked:
            violations.append(f"{label}: lock file has no entry for {address} (pinned {pin})")
    for address, (version, hashes) in sorted(locked.items()):
        where = f"{label}: lock {address} {version}"
        if address not in pins:
            violations.append(f"{where} is not pinned in root.hcl")
        elif pins[address] != version:
            violations.append(f"{where} differs from the exact pin {pins[address]}")
        entry = table.get(address, {}).get(version)
        if entry is None:
            violations.append(f"{where} is not in the checksum table")
            continue
        published = parse_time(str(entry["published_at"]))
        if published >= cutoff:
            violations.append(
                f"{where} was published {entry['published_at']}, on or after the cutoff {cutoff.isoformat()}"
            )
        sums = entry["sha256sums"]
        official = set(sums.values()) if isinstance(sums, dict) else set()
        zh = {h.removeprefix("zh:") for h in hashes if h.startswith("zh:")}
        for unknown in sorted(zh - official):
            violations.append(f"{where}: zh:{unknown} is not in the official SHA256SUMS")
        violations.extend(_check_platform_coverage(where, zh, sums if isinstance(sums, dict) else {}))
        if sum(1 for h in hashes if h.startswith("h1:")) < MIN_H1_HASHES:
            violations.append(f"{where}: fewer than {MIN_H1_HASHES} h1: hashes")
    return violations


def _check_platform_coverage(where: str, zh: set[str], sums: dict[str, str]) -> list[str]:
    violations: list[str] = []
    for platform in REQUIRED_PLATFORMS:
        zips = [digest for filename, digest in sums.items() if filename.endswith(f"_{platform}.zip")]
        if not any(digest in zh for digest in zips):
            violations.append(f"{where}: no zh: hash for {platform}")
    return violations


def check(root: Path, table_path: Path) -> list[str]:
    """Return every policy violation under ``root``; an empty list means the policy holds."""
    cutoff, table = load_table(table_path)
    if not (root / INFRA_DIR).is_dir():
        raise TableError(f"{root / INFRA_DIR} does not exist; run from the repository root or pass --root")
    violations: list[str] = []
    pins_by_root: dict[Path, dict[str, str]] = {}
    for directory in _walk(root / INFRA_DIR):
        root_hcl = directory / "root.hcl"
        if root_hcl.is_file():
            found, pins = _root_pins(root_hcl, str(root_hcl.relative_to(root)))
            violations.extend(found)
            pins_by_root[root_hcl] = pins
    highest: dict[str, str] = {}
    for pins in pins_by_root.values():
        for address, version in pins.items():
            if address not in highest or version_tuple(version) > version_tuple(highest[address]):
                highest[address] = version
    for directory in _walk(root / INFRA_DIR):
        label = str(directory.relative_to(root))
        if any(directory.glob("*.tf")):
            violations.extend(_check_module(directory, label, highest))
        if not _is_terragrunt_unit(directory):
            continue
        root_hcl = _nearest_root_hcl(directory, root)
        if root_hcl is None:
            violations.append(f"{label}: Terragrunt unit has no root.hcl above it to pin providers")
            continue
        lock_path = directory / LOCK_NAME
        if not lock_path.is_file():
            violations.append(f"{label}: missing {LOCK_NAME}")
            continue
        violations.extend(_check_lock(lock_path, label, pins_by_root[root_hcl], cutoff, table))
    return violations


def fetch(url: str, timeout_seconds: int = DEFAULT_FETCH_TIMEOUT_SECONDS) -> bytes:
    """Fetch ``url`` over HTTPS with curl (the only network access in this module, used by ``--refresh``)."""
    result = subprocess.run(
        [
            "curl",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--max-time",
            str(timeout_seconds),
            url,
        ],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise OSError(f"fetching {url} failed: {result.stderr.decode('utf-8', 'replace').strip()}")
    return result.stdout


def sha256sums_url(address: str, version: str) -> str:
    """Official SHA256SUMS location: releases.hashicorp.com for hashicorp, the GitHub release otherwise."""
    namespace, name = address.split("/")
    sums = f"terraform-provider-{name}_{version}_SHA256SUMS"
    if namespace == "hashicorp":
        return f"https://releases.hashicorp.com/terraform-provider-{name}/{version}/{sums}"
    return f"https://github.com/{namespace}/terraform-provider-{name}/releases/download/v{version}/{sums}"


def _published_at(address: str, version: str, fetcher: Fetcher) -> str:
    """Registry publish time of ``address`` ``version``; a missing version or unreadable reply is an error."""
    url = f"https://registry.terraform.io/v2/providers/{address}?include=provider-versions"
    try:
        registry = json.loads(fetcher(url))
        published = {
            item["attributes"]["version"]: item["attributes"]["published-at"]
            for item in registry.get("included", [])
            if item["type"] == "provider-versions"
        }
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise TableError(f"registry reply from {url} is not a provider-versions document: {exc!r}") from exc
    if version not in published:
        raise TableError(f"registry does not list {address} {version} ({url}); check the lock file")
    return str(published[version])


def _official_sums(url: str, fetcher: Fetcher) -> dict[str, str]:
    """Parse an official ``SHA256SUMS`` file into ``{filename: digest}``."""
    try:
        text = fetcher(url).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TableError(f"{url} is not UTF-8 text: {exc}") from exc
    sums: dict[str, str] = {}
    for line in text.splitlines():
        digest, _, filename = line.partition("  ")
        if filename:
            sums[filename.strip()] = digest.strip()
    if not sums:
        raise TableError(f"{url} lists no files")
    return dict(sorted(sums.items()))


def refresh_table(root: Path, table_path: Path, fetcher: Fetcher = fetch) -> None:
    """Rebuild the table for every provider version the lock files record (online)."""
    cutoff, _ = load_table(table_path)
    wanted: set[tuple[str, str]] = set()
    if not (root / INFRA_DIR).is_dir():
        raise TableError(f"{root / INFRA_DIR} does not exist; run from the repository root or pass --root")
    for directory in _walk(root / INFRA_DIR):
        lock_path = directory / LOCK_NAME
        if lock_path.is_file():
            wanted.update(
                (address, version)
                for address, (version, _) in parse_lock(lock_path.read_text(encoding="utf-8")).items()
            )
    if not wanted:
        raise TableError(f"no {LOCK_NAME} files found under {root}; nothing to refresh the table from")
    providers: dict[str, dict[str, dict[str, object]]] = {}
    for address, version in sorted(wanted):
        if ADDRESS_FORMAT.fullmatch(address) is None or VERSION_FORMAT.fullmatch(version) is None:
            raise TableError(f"lock entry {address!r} {version!r} is not a registry address and X.Y.Z version")
        url = sha256sums_url(address, version)
        providers.setdefault(address, {})[version] = {
            "published_at": _published_at(address, version, fetcher),
            "sha256sums_url": url,
            "sha256sums": _official_sums(url, fetcher),
        }
    table = {"cutoff": cutoff.isoformat().replace("+00:00", "Z"), "providers": providers}
    table_path.write_text(json.dumps(table, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError(f"{value} is not a positive number of seconds")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Enforce the Terraform provider pin policy.")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT, help="repository root to scan (default: cwd)")
    parser.add_argument(
        "--table", type=Path, default=DEFAULT_TABLE, help="checksum table, relative to --root unless absolute"
    )
    parser.add_argument(
        "--refresh", action="store_true", help="rebuild the checksum table from the lock files (online)"
    )
    parser.add_argument(
        "--timeout-seconds",
        type=_positive_int,
        default=DEFAULT_FETCH_TIMEOUT_SECONDS,
        help="per-request timeout for --refresh",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    table_path = args.table if args.table.is_absolute() else args.root / args.table
    try:
        if args.refresh:
            refresh_table(args.root, table_path, functools.partial(fetch, timeout_seconds=args.timeout_seconds))
            return 0
        violations = check(args.root, table_path)
    except (TableError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    for violation in violations:
        print(f"ERROR: {violation}", file=sys.stderr)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
