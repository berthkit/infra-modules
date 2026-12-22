"""The service reference of modcheck prepare, with a fake service fakesvc: never the network."""

import hashlib
import io
import json
import os
import re
import ssl
import sys
import time
import urllib.request
import urllib.response
from collections.abc import Callable
from email.message import Message
from pathlib import Path
from types import TracebackType
from typing import Any

import pytest

from modcheck import reference
from modcheck.findings import ToolError
from modcheck.reference import GLOBAL, Reference, fetch, load, outside

SERVICES = ("fakesvc",)
SERVICE = {
    "Name": "fakesvc",
    "Version": "v1.5",
    "Actions": [{"Name": "DoThing"}, {"Name": "GetThing"}],
    "ConditionKeys": [{"Name": "fakesvc:Mode"}, {"Name": "fakesvc:Tag/${TagKey}"}],
}
GLOBAL_KEYS = [{"Name": "aws:SecureTransport"}, {"Name": "aws:RequestTag/${TagKey}"}]
LAST = "Tue, 08 Dec 2026 19:02:04 GMT"
SITE = "https://servicereference.us-east-1.amazonaws.com/v1/"  # of ADR-041, not HOST
URLS = [f"{SITE}fakesvc/fakesvc.json", f"{SITE}{GLOBAL}.json"]


def body(url: str) -> bytes:
    return json.dumps(SERVICE if "fakesvc" in url else GLOBAL_KEYS).encode()


class Response:
    """A response of urllib: status, geturl(), headers and read() in chunks."""

    def __init__(
        self, url: str, data: bytes, status: int = 200, headers: dict[str, str] | None = None
    ) -> None:
        self.url, self.status, self.stream = url, status, io.BytesIO(data)
        headers = headers or {}
        self.headers = Message()
        for name, value in ({"Last-Modified": LAST, "ETag": '"e1"'} | headers).items():
            self.headers[name] = value
        if "x-amz-meta-sha256" not in headers:
            self.headers["x-amz-meta-sha256"] = hashlib.sha256(data).hexdigest()

    def geturl(self) -> str:
        return self.url

    def read1(self, size: int) -> bytes:
        return self.stream.read(min(size, 4))  # small chunks: the limits apply per chunk

    def read(self, size: int) -> bytes:
        raise AssertionError("read(n) of a socket waits for n bytes, past any deadline")

    def __enter__(self) -> Response:
        return self

    def __exit__(self, *args: type[BaseException] | BaseException | TracebackType | None) -> None:
        pass


def server(**change: Any) -> Any:
    """open_url for fetch; change maps a part of a URL to a body or a whole Response."""

    def open_url(url: str, timeout: float) -> Response:
        assert url in URLS and timeout == reference.READ_SECONDS
        for part, value in change.items():
            if part in url:
                return value if isinstance(value, Response) else Response(url, value)
        return Response(url, body(url))

    return open_url


def prepared(cache: Path) -> Path:
    fetch(cache, SERVICES, server())
    return cache / reference.DIRECTORY


def test_fetch_writes_each_file_and_its_meta(tmp_path: Path) -> None:
    folder = prepared(tmp_path)
    assert sorted(p.name for p in folder.iterdir()) == reference.expected(SERVICES)
    assert (folder / "fakesvc.json").read_bytes() == body(URLS[0])
    meta = json.loads((folder / "fakesvc.meta.json").read_text(encoding="utf-8"))
    assert sorted(meta) == ["etag", "fetched", "last_modified", "sha256"]
    assert meta["sha256"] == hashlib.sha256(body(URLS[0])).hexdigest()
    assert meta["last_modified"] == LAST and meta["etag"] == '"e1"'
    write_stale = folder / ".fakesvc.json.tmp"
    assert not write_stale.exists()

    write_stale.write_bytes(b"x")  # an interrupted write of an earlier prepare
    prepared(tmp_path)
    assert not write_stale.exists()


def test_prepare_removes_only_names_it_could_have_written(tmp_path: Path) -> None:
    folder = prepared(tmp_path)
    for name in ("kms.json", "kms.meta.json", ".kms.json.tmp", "notes.txt", "kms.json.bak"):
        (folder / name).write_text("x", encoding="utf-8")  # kms: a service off the list
    prepared(tmp_path)
    found = sorted(p.name for p in folder.iterdir())
    assert found == sorted([*reference.expected(SERVICES), "kms.json.bak", "notes.txt"])
    (folder / "kms.json.bak").unlink()  # not a whole name of prepare: kept
    with pytest.raises(ToolError, match=r"\(extra: notes\.txt; missing: -\); remove the extra"):
        load(tmp_path, SERVICES)  # prepare keeps notes.txt: rerunning it alone would not help
    (folder / "fakesvc.meta.json").replace(folder / "notes.txt")
    with pytest.raises(ToolError, match=r"\(extra: notes\.txt; missing: fakesvc\.meta\.json\)"):
        load(tmp_path, SERVICES)
    (folder / "notes.txt").unlink()
    with pytest.raises(ToolError, match=r"\(extra: -; missing: fakesvc\.meta\.json\); run mod"):
        load(tmp_path, SERVICES)


def link_to(target: Path, link: Path) -> None:
    if sys.platform == "win32":  # a junction needs no privilege
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_a_linked_folder_or_temporary_file_is_refused(tmp_path: Path) -> None:
    victim, cache = tmp_path / "victim", tmp_path / "cache"
    victim.mkdir()
    cache.mkdir()
    (victim / "notes.txt").write_text("keep", encoding="utf-8")
    link_to(victim, cache / reference.DIRECTORY)
    for step in (lambda: fetch(cache, SERVICES, server()), lambda: load(cache, SERVICES)):
        with pytest.raises(ToolError, match="service-reference is a link; remove it"):
            step()
    assert [p.name for p in victim.iterdir()] == ["notes.txt"]
    folder = prepared(other := tmp_path / "other")
    os.link(victim / "notes.txt", folder / ".fakesvc.json.tmp")  # a hard link out of the cache
    with pytest.raises(ToolError, match=r"\.fakesvc\.json\.tmp is a link; remove it"):
        fetch(other, SERVICES, server())
    os.link(victim / "notes.txt", meta := folder / ".fakesvc.meta.json.tmp")
    (folder / ".fakesvc.json.tmp").rename(tmp_path / "aside")
    with pytest.raises(ToolError, match=r"\.fakesvc\.meta\.json\.tmp is a link; remove it"):
        fetch(other, SERVICES, server())
    meta.unlink()
    (tmp_path / "aside").rename(folder / ".fakesvc.json.tmp")
    reference._write(folder / "fakesvc.json", b"{}")  # past the check: a new file, no link
    assert (victim / "notes.txt").read_text(encoding="utf-8") == "keep"
    (folder / "fakesvc.json").unlink()
    (folder / "fakesvc.json").mkdir()  # not a file: an error, never a traceback
    with pytest.raises(ToolError, match=r"^cannot write in .*Error\); remove it and run"):
        fetch(other, SERVICES, server())
    (folder / ".fakesvc.json.tmp").unlink(missing_ok=True)
    with pytest.raises(ToolError, match=r"^service-reference/fakesvc.json is not a file of"):
        load(other, SERVICES)


BAD = {
    "a wrong sum": (URLS[0], {"x-amz-meta-sha256": "0" * 64}, "is not the sha256"),
    "no sum": (URLS[0], {"x-amz-meta-sha256": ""}, "is not the sha256"),
    "a header outside ASCII": (URLS[1], {"ETag": '"\u0435"'}, "no ETag of the expected form"),
    "a long header": (URLS[1], {"Last-Modified": "x" * 129}, "no Last-Modified of the expected"),
    "an empty header": (URLS[1], {"ETag": ""}, "no ETag of the expected form"),
    "a forged etag": (URLS[0], {"ETag": '"e1 sha256 0 fetched 2099-01-01"'}, "no ETag of the"),
    "an etag with more": (URLS[0], {"ETag": '"e1" x'}, "no ETag of the expected form"),
    "another date form": (URLS[0], {"Last-Modified": "2026-12-08T19:02:04Z"}, "no Last-Mod"),
}


def test_a_missing_sum_writes_nothing(tmp_path: Path) -> None:
    unsummed = Response(URLS[0], body(URLS[0]))
    del unsummed.headers["x-amz-meta-sha256"]  # not empty: absent
    with pytest.raises(ToolError, match="x-amz-meta-sha256 is not the sha256"):
        fetch(tmp_path, SERVICES, server(fakesvc=unsummed))
    assert not (tmp_path / reference.DIRECTORY).exists()


@pytest.mark.parametrize("case", sorted(BAD))
def test_a_bad_header_writes_nothing(tmp_path: Path, case: str) -> None:
    url, headers, message = BAD[case]
    part = "fakesvc" if "fakesvc" in url else GLOBAL
    with pytest.raises(ToolError, match=message):
        fetch(tmp_path, SERVICES, server(**{part: Response(url, body(url), 200, headers)}))
    assert not (tmp_path / reference.DIRECTORY).exists()


@pytest.mark.parametrize(
    ("part", "data"),
    [
        ("fakesvc", json.dumps(SERVICE | {"Version": "v1.6"}).encode()),
        ("fakesvc", json.dumps(SERVICE | {"Name": "other"}).encode()),
        ("fakesvc", json.dumps(SERVICE | {"Actions": [{"Name": ""}]}).encode()),
        ("fakesvc", json.dumps({k: v for k, v in SERVICE.items() if k != "Actions"}).encode()),
        (GLOBAL, json.dumps({"Name": "aws:SecureTransport"}).encode()),
        (GLOBAL, b"not json"),
        (GLOBAL, b'[{"Name": "a", "Name": "b"}]'),
        (GLOBAL, b"[" * 100000),
    ],
)
def test_a_file_of_another_shape_writes_nothing(tmp_path: Path, part: str, data: bytes) -> None:
    with pytest.raises(ToolError, match=r"is not (JSON|a service reference file of v1\.5)"):
        fetch(tmp_path, SERVICES, server(**{part: data}))
    assert not (tmp_path / reference.DIRECTORY).exists()


def test_the_size_limit_counts_the_bytes_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(reference, "MAX_BYTES", 40)
    big = Response(URLS[0], body(URLS[0]), 200, {"Content-Length": "10"})
    with pytest.raises(ToolError, match="larger than 40 bytes"):
        fetch(tmp_path, SERVICES, server(fakesvc=big))


class Slow(Response):
    def read1(self, size: int) -> bytes:
        time.sleep(0.1)  # each read is quick, the whole file is slow (~40 reads)
        return super().read1(size)


def test_the_time_limit_is_for_the_whole_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(reference, "MAX_SECONDS", 0.3)
    start = time.monotonic()
    with pytest.raises(ToolError, match="took longer than"):
        fetch(tmp_path, SERVICES, server(fakesvc=Slow(URLS[0], body(URLS[0]))))
    assert time.monotonic() - start < 1.5  # near the limit, not after the whole file
    assert reference.READ_SECONDS < 60.0  # one read of the socket stays short too


def test_another_status_or_address_is_an_error(tmp_path: Path) -> None:
    moved = Response(URLS[0].replace("v1", "v2"), body(URLS[0]))
    with pytest.raises(ToolError, match="HTTP 200 from"):
        fetch(tmp_path, SERVICES, server(fakesvc=moved))
    with pytest.raises(ToolError, match="HTTP 203"):
        fetch(tmp_path, SERVICES, server(fakesvc=Response(URLS[0], body(URLS[0]), 203)))


class Fake(urllib.request.BaseHandler):
    """Answers https: in place of the network, before the real handler."""

    handler_order = 100

    def __init__(self, answers: dict[str, tuple[int, dict[str, str]]]) -> None:
        self.answers, self.asked = answers, list[str]()

    def https_open(self, request: urllib.request.Request) -> Any:
        url = request.full_url
        self.asked.append(url)
        code, headers = self.answers.get(url, (200, {}))
        response = Response(url, body(url), code, headers)
        info = urllib.response.addinfourl(response.stream, response.headers, url, code)
        info.msg = "fake"  # type: ignore[attr-defined]
        return info


@pytest.mark.parametrize(("code", "headers"), [(301, {"Location": URLS[1]}), (403, {})])
def test_the_opener_follows_no_redirect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int, headers: dict[str, str]
) -> None:
    fake = Fake({URLS[0]: (code, headers)})
    director = reference.opener()
    director.add_handler(fake)
    monkeypatch.setattr(reference, "opener", lambda: director)
    with pytest.raises(ToolError, match=f"^{URLS[0]}: HTTP {code}$"):
        fetch(tmp_path, SERVICES)
    assert fake.asked == URLS[:1]


def test_the_opener_has_no_proxy_and_checks_certificates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setattr(urllib.request, "getproxies", lambda: {"https": "http://127.0.0.1:1"})
    handlers = reference.opener().handlers  # type: ignore[attr-defined]
    assert sorted(type(h).__name__ for h in handlers) == [
        "HTTPDefaultErrorHandler",
        "HTTPErrorProcessor",
        "HTTPSHandler",
        "_NoRedirect",
    ]  # ProxyHandler({}) has no open method, so the director keeps none: no proxy at all
    [https] = [h for h in handlers if isinstance(h, urllib.request.HTTPSHandler)]
    context = https._context  # type: ignore[attr-defined]
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
    source = Path(reference.__file__).read_text(encoding="utf-8")
    for weak in ("_create_unverified_context", "CERT_NONE", "check_hostname = False"):
        assert weak not in source


def test_load_gives_the_names_and_the_source_lines(tmp_path: Path) -> None:
    folder = prepared(tmp_path)
    found = load(tmp_path, SERVICES)
    assert found.actions == {"fakesvc": frozenset({"dothing", "getthing"})}
    assert found.keys == {
        "fakesvc": ("fakesvc:Mode", "fakesvc:Tag/${TagKey}"),
        GLOBAL: ("aws:SecureTransport", "aws:RequestTag/${TagKey}"),
    }
    sums = {n: hashlib.sha256((folder / f"{n}.json").read_bytes()).hexdigest() for n in SERVICES}
    fetched = json.loads((folder / "fakesvc.meta.json").read_text(encoding="utf-8"))["fetched"]
    assert found.sources[0] == (
        f'SOURCE service-reference fakesvc.json last-modified "{LAST}" etag "e1" '
        f"sha256 {sums['fakesvc']} fetched {fetched}"
    )
    assert found.sources[1].startswith(f"SOURCE service-reference {GLOBAL}.json ")
    assert "dothing" not in repr(found) and "Mode" not in repr(found)  # names stay out of logs
    assert "sources=" in repr(Reference({}, {}, ("x",)))


def test_load_needs_no_network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def never(*args: object, **kwargs: object) -> None:
        raise AssertionError("the network")

    monkeypatch.setattr(reference, "opener", never)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", never)
    with pytest.raises(ToolError, match=r"^no service reference in .*; run modcheck prepare$"):
        load(tmp_path, SERVICES)


def meta_of(folder: Path, name: str) -> dict[str, str]:
    data = json.loads((folder / f"{name}.meta.json").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


BROKEN: dict[str, Callable[[Path], object]] = {
    "an extra file": lambda f: (f / "other.json").write_text("{}", encoding="utf-8"),
    "a file without its meta": lambda f: (f / "fakesvc.meta.json").unlink(),
    "a service of the list missing": lambda f: [*map(Path.unlink, f.glob("fakesvc.*"))],
    "a meta that is not JSON": lambda f: (f / f"{GLOBAL}.meta.json").write_text(
        "{", encoding="utf-8"
    ),
    "a meta with a fifth key": lambda f: (f / "fakesvc.meta.json").write_text(
        json.dumps(meta_of(f, "fakesvc") | {"x": "y"}), encoding="utf-8"
    ),
    "a meta with another date": lambda f: (f / "fakesvc.meta.json").write_text(
        json.dumps(meta_of(f, "fakesvc") | {"fetched": "21.12.2026"}), encoding="utf-8"
    ),
    "a meta with a forged etag": lambda f: (f / "fakesvc.meta.json").write_text(
        json.dumps(meta_of(f, "fakesvc") | {"etag": '"e1" sha256 \u0435'}), encoding="utf-8"
    ),
    "a file changed after prepare": lambda f: (f / "fakesvc.json").write_bytes(
        json.dumps(SERVICE | {"Actions": [{"Name": "Other"}]}).encode()
    ),
}


@pytest.mark.parametrize("case", sorted(BROKEN))
def test_load_rejects_a_cache_prepare_did_not_write(tmp_path: Path, case: str) -> None:
    BROKEN[case](prepared(tmp_path))
    with pytest.raises(ToolError, match=r"run modcheck prepare$"):
        load(tmp_path, SERVICES)


def test_a_prepare_interrupted_between_a_file_and_its_meta_fails_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = prepared(tmp_path)
    write = reference._write

    def stop_at_meta(path: Path, data: bytes) -> None:
        if path.name.endswith(".meta.json"):
            raise KeyboardInterrupt
        write(path, data)

    monkeypatch.setattr(reference, "_write", stop_at_meta)
    new = json.dumps(SERVICE | {"Actions": [{"Name": "New"}]}).encode()
    with pytest.raises(KeyboardInterrupt):
        fetch(tmp_path, SERVICES, server(fakesvc=new))
    assert (folder / "fakesvc.json").read_bytes() == new
    with pytest.raises(ToolError, match=r"changed after modcheck prepare; run modcheck prepare$"):
        load(tmp_path, SERVICES)


def test_the_cache_is_never_inside_the_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside(tmp_path / "cache", repo)
    for cache in (repo, repo / "not" / "yet", repo / "a" / ".." / "b"):
        with pytest.raises(ToolError, match="is inside"):
            outside(cache, repo)
    monkeypatch.chdir(repo)
    with pytest.raises(ToolError, match="is inside"):
        outside(Path("cache"), repo)
    if sys.platform == "win32":
        with pytest.raises(ToolError, match="is inside"):
            outside(Path(str(repo / "Cache").upper()), repo)
    link = tmp_path / "link"
    link_to(repo, link)
    for cache, tree in ((link / "cache", repo), (repo / "cache", link)):  # each side resolved
        with pytest.raises(ToolError, match="is inside"):
            outside(cache, tree)
    for tree in (tmp_path / "c" / reference.DIRECTORY, tmp_path / "c/service-reference/x"):
        with pytest.raises(ToolError, match=r"is inside .*reference; use another --cache"):
            outside(tmp_path / "c", tree)  # F-1: prepare writes and cleans in that folder


@pytest.mark.parametrize("name", ["fakesvc.json", "fakesvc.meta.json"])
@pytest.mark.parametrize("kind", ["large", "symlink", "fifo"])
def test_load_reads_only_small_files_and_never_through_a_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, name: str
) -> None:
    file = prepared(tmp_path) / name
    if kind == "large":
        monkeypatch.setattr(reference, "MAX_BYTES", file.stat().st_size - 1)
    else:
        file.rename(tmp_path / "real")
        if kind == "symlink":
            try:
                file.symlink_to(tmp_path / "real")
            except OSError:
                pytest.skip("this account cannot create symbolic links")
        elif sys.platform == "win32":
            pytest.skip("no FIFO on Windows")
        else:
            os.mkfifo(file)  # a read would wait for a writer forever
    with pytest.raises(ToolError, match=rf"/{re.escape(name)} is not a file of at most \d+ by"):
        load(tmp_path, SERVICES)
