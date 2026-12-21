"""The AWS service reference: fetched by modcheck prepare, read offline by modcheck check.

ADR-041, change 2026-12-21: no data of the reference in the repository. prepare fetches one
file per service prefix and the global condition keys from one fixed host, checks
x-amz-meta-sha256 against the bytes, writes the file, then its .meta.json; check reads
exactly these files against that sha256. Files and headers are untrusted data: their names
never make a path, and a header is kept only as printable ASCII.
"""

import hashlib
import http.client
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.message import Message
from pathlib import Path
from typing import Any

from modcheck.findings import ToolError, escape

HOST = "https://servicereference.us-east-1.amazonaws.com/v1/"
DIRECTORY = "service-reference"
GLOBAL = "global-condition-keys"
VERSION = "v1.5"  # the Version of every service file (read 2026-12-21)
MAX_BYTES = 8 * 1024 * 1024  # s3.json had 186 153 B on 2026-12-21
MAX_SECONDS = 60.0  # for each file in total, not for each read of the socket
META = ("etag", "fetched", "last_modified", "sha256")
_HEADER = re.compile(r"[\x20-\x7e]{1,128}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
RERUN = "run modcheck prepare"

Open = Callable[[str, float], Any]  # (url, timeout) -> a response


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # every 3xx is an error


def opener() -> urllib.request.OpenerDirector:
    """HTTPS with the default certificate checks, no redirect, no file:, ftp:, data: or
    http:. Unlike build_opener, the director adds nothing: ProxyHandler({}) has no open
    method and stays out, so no proxy of the environment is used."""
    director = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        _NoRedirect(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
    ):
        director.add_handler(handler)
    return director


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError("a repeated key")
    return dict(pairs)


def loads(data: bytes | str) -> Any:
    """JSON without repeated keys; ValueError for anything else, a too deep one too."""
    try:
        return json.loads(data, object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError("nested too deeply") from exc


def _names(items: object) -> list[str] | None:
    """The Name of each object of a list, or None for another shape."""
    if not isinstance(items, list):
        return None
    names = [item.get("Name") if isinstance(item, dict) else None for item in items]
    found = [name for name in names if isinstance(name, str) and name]
    return found if len(found) == len(names) else None


def _parse(name: str, data: bytes) -> tuple[list[str], list[str]]:
    """(actions, condition keys) of a service file, ([], keys) of the global file."""
    try:
        body = loads(data)
    except ValueError, UnicodeError:
        body = None
    actions: list[str] | None = []
    if name == GLOBAL:
        keys = _names(body)

    elif isinstance(body, dict) and body.get("Version") == VERSION and body.get("Name") == name:
        actions, keys = _names(body.get("Actions")), _names(body.get("ConditionKeys", []))
    else:
        actions = keys = None
    if keys is None or actions is None:
        raise ToolError(f"{DIRECTORY}/{name}.json is not a service reference file of {VERSION}")
    return actions, keys


def _read(open_url: Open, url: str, clock: Callable[[], float]) -> tuple[bytes, Message]:
    deadline = clock() + MAX_SECONDS
    try:
        with open_url(url, MAX_SECONDS) as response:
            if response.status != 200 or response.geturl() != url:
                raise ToolError(f"{url}: HTTP {response.status} from {response.geturl()}")
            chunks, size = [], 0
            while chunk := response.read(65536):
                size += len(chunk)
                if size > MAX_BYTES:
                    raise ToolError(f"{url}: larger than {MAX_BYTES} bytes")
                if clock() > deadline:
                    raise ToolError(f"{url}: took longer than {MAX_SECONDS:.0f} s")
                chunks.append(chunk)
            return b"".join(chunks), response.headers
    except urllib.error.HTTPError as exc:
        exc.close()
        raise ToolError(f"{url}: HTTP {exc.code}") from exc
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
        raise ToolError(f"{url}: {escape(str(getattr(exc, 'reason', exc)))[:200]}") from exc


def _header(headers: Message, name: str, url: str) -> str:
    value = headers.get(name)
    if not isinstance(value, str) or not _HEADER.fullmatch(value):
        raise ToolError(f"{url}: no {name} of printable ASCII up to 128 characters")
    return value


def _write(path: Path, data: bytes) -> None:
    """Atomic: a temporary file next to it, then a rename; prepare removes a leftover."""
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_bytes(data)
    temporary.replace(path)


def expected(services: Sequence[str]) -> list[str]:
    """The file names of the directory, sorted: each file and its .meta.json."""
    return sorted(f"{name}{end}" for name in (*services, GLOBAL) for end in (".json", ".meta.json"))


def fetch(
    cache: Path,
    services: Sequence[str],
    open_url: Open | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Fetch and check every file before writing any; a problem is a ToolError."""
    director = opener()
    open_url = open_url or (lambda url, timeout: director.open(url, timeout=timeout))
    files = []
    for name in (*services, GLOBAL):
        url = f"{HOST}{name}/{name}.json" if name != GLOBAL else f"{HOST}{GLOBAL}.json"
        data, headers = _read(open_url, url, clock)
        digest = hashlib.sha256(data).hexdigest()
        if headers.get("x-amz-meta-sha256") != digest:
            raise ToolError(f"{url}: x-amz-meta-sha256 is not the sha256 of the file")
        _parse(name, data)
        meta = {
            "etag": _header(headers, "ETag", url),
            "fetched": datetime.now(UTC).date().isoformat(),
            "last_modified": _header(headers, "Last-Modified", url),
            "sha256": digest,
        }
        files.append((name, data, json.dumps(meta, indent=1) + "\n"))
    folder = cache / DIRECTORY
    folder.mkdir(parents=True, exist_ok=True)
    for name, data, text in files:
        _write(folder / f"{name}.json", data)
        _write(folder / f"{name}.meta.json", text.encode())
    for entry in os.scandir(folder):  # a file of an older list or an interrupted write
        if entry.name not in expected(services) and entry.is_file(follow_symlinks=False):
            Path(entry.path).unlink()


@dataclass(frozen=True)
class Reference:
    """The names of the reference; repr=False keeps them out of any log or report."""

    actions: dict[str, frozenset[str]] = field(repr=False)  # prefix -> lower case names
    keys: dict[str, tuple[str, ...]] = field(repr=False)  # prefix or GLOBAL -> key names
    sources: tuple[str, ...]  # the SOURCE lines of the report


def load(cache: Path, services: Sequence[str]) -> Reference:
    """The files of prepare, each with its .meta.json and its sha256; else a ToolError."""
    folder = cache / DIRECTORY
    try:
        found = sorted(entry.name for entry in os.scandir(folder))
    except OSError as exc:
        raise ToolError(f"no service reference in {folder}; {RERUN}") from exc
    if found != expected(services):
        raise ToolError(f"the files of {folder} are not those of modcheck prepare; {RERUN}")
    actions, keys, sources = {}, {}, []
    for name in (*services, GLOBAL):
        data = (folder / f"{name}.json").read_bytes()
        try:
            meta = loads((folder / f"{name}.meta.json").read_bytes())
        except ValueError, UnicodeError:
            meta = None
        if not (
            isinstance(meta, dict)
            and sorted(meta) == list(META)
            and all(isinstance(meta[k], str) and _HEADER.fullmatch(meta[k]) for k in META)
            and _DATE.fullmatch(meta["fetched"])
        ):
            raise ToolError(f"{DIRECTORY}/{name}.meta.json is not of modcheck prepare; {RERUN}")
        digest = hashlib.sha256(data).hexdigest()
        if digest != meta["sha256"]:
            raise ToolError(f"{DIRECTORY}/{name}.json changed after modcheck prepare; {RERUN}")
        names, keys[name] = (tuple(part) for part in _parse(name, data))

        if name != GLOBAL:
            actions[name] = frozenset(action.lower() for action in names)
        sources.append(
            f'SOURCE {DIRECTORY} {name}.json last-modified "{meta["last_modified"]}" '
            f"etag {meta['etag']} sha256 {digest} fetched {meta['fetched']}"
        )
    return Reference(actions, keys, tuple(sorted(sources)))


def outside(cache: Path, *trees: Path) -> None:
    """The cache is never inside the repository or a checked tree (ADR-041, change p. 1)."""
    for tree in trees:
        if cache.resolve().is_relative_to(tree.resolve()):
            raise ToolError(f"--cache {cache} is inside {tree}; use a directory outside it")
