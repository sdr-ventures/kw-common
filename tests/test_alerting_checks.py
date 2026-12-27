"""Check tags, and an ntfy address with a login and a fallback.

The login is what must not travel: not to the fallback, not across a redirect, not into a log or a
repr. So the send tests use real loopback servers and read what each one was actually sent.
"""

from __future__ import annotations

import contextlib
import http.server
import logging
import threading
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

from kw_common import alerting
from kw_common.alerting import (
    CHECK_TAG_MAX,
    ERROR,
    OK,
    WARN,
    AlertConfig,
    Alerter,
    AlertSettings,
    check_tag,
)
from kw_common.alerting_env import load_alert_settings

TOKEN = "tk_CANARY0token0CANARY"  # noqa: S105 (made up)


@contextlib.contextmanager
def _server(status: int = 200, location: str = "") -> Iterator[tuple[str, list[dict[str, str]]]]:
    """A loopback topic server: its base URL, and the headers of each POST it was sent."""
    seen: list[dict[str, str]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append({k.lower(): v for k, v in self.headers.items()} | {"path": self.path})
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_a: object) -> None:
            return None

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)


@pytest.fixture(autouse=True)
def _direct_to_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(urllib.request, "proxy_bypass", lambda host: True)


def _alerter(tmp_path: Path, url: str, **over: object) -> Alerter:
    return Alerter(AlertSettings(
        service="svc", ntfy_url=url, state_file=str(tmp_path / "state.json"),
        allow_cleartext_ntfy=True, **over))  # type: ignore[arg-type]


def _tags(seen: list[dict[str, str]]) -> list[str]:
    return [h["tags"] for h in seen]


# --- the tag itself -------------------------------------------------------------------------------


def test_a_check_tag_is_lower_case_safe_and_names_the_app_first() -> None:
    assert check_tag("svc-prod", "Engine.KB") == "check-svc-prod.engine.kb"
    # a dot separates the parts, so one inside the app name must not add a part
    assert check_tag("my.app", "backup") == "check-my-app.backup"
    # a comma would split the header into two tags
    assert check_tag("svc", "a,b c") == "check-svc.a-b-c"
    for app, check in (("", "x"), ("svc", ""), ("svc", "  "), (None, "x"), ("svc", 3)):
        assert check_tag(app, check) == ""  # type: ignore[arg-type]


def test_a_long_tag_is_cut_to_the_limit_and_stays_its_own() -> None:
    one, two = (check_tag("svc", "object." + "x" * 100 + end) for end in "ab")
    assert len(one) <= CHECK_TAG_MAX and len(two) <= CHECK_TAG_MAX
    assert one != two
    assert one == check_tag("svc", "object." + "x" * 100 + "a")


# --- what goes on the wire ------------------------------------------------------------------------


@pytest.mark.allow_loopback
def test_an_alarm_and_its_ok_carry_the_same_tag(tmp_path: Path) -> None:
    with _server() as (base, seen):
        alerter = _alerter(tmp_path, f"{base}/t", check_app="svc-dev")
        alerter.notify(ERROR, "svc: the database is gone", "m", check="database")
        alerter.notify(OK, "svc: the database is back", "m", check="database")
    assert _tags(seen) == ["red_circle,check-svc-dev.database",
                           "white_check_mark,check-svc-dev.database"]


@pytest.mark.allow_loopback
def test_a_caller_that_names_no_check_gets_one_from_its_title(tmp_path: Path) -> None:
    with _server() as (base, seen):
        alerter = _alerter(tmp_path, f"{base}/t", title_prefix="[dev][svc] ")
        alerter.notify(WARN, "Disk 1.5 is full", "m")
        # an OK that clears an alarm closes it: the cleared title names it, from a generator too
        alerter.notify(OK, "disk is fine", "m", clears=(t for t in ["Disk 1.5 is full"]))
    # the raw title, not the prefixed one, and its dot is not an object separator
    assert _tags(seen) == ["warning,check-svc.disk-1-5-is-full",
                           "white_check_mark,check-svc.disk-1-5-is-full"]
    assert alerter._read_state() == {}


@pytest.mark.allow_loopback
def test_an_ok_that_clears_several_conditions_tags_each(tmp_path: Path) -> None:
    with _server() as (base, seen):
        _alerter(tmp_path, f"{base}/t").notify(OK, "all well", "m", clears=["one", "two"])
    assert _tags(seen) == ["white_check_mark,check-svc.one,check-svc.two"]


def test_the_module_notify_passes_check_only_when_given() -> None:
    class Stub:
        def notify(self, severity: str, title: str, message: str, escalating: bool = False,
                   clears: object = None) -> dict[str, str]:
            return {"stub": "sent"}

    with alerting.alerter_scope(Stub()):  # type: ignore[arg-type]
        assert alerting.notify(WARN, "t", "m") == {"stub": "sent"}


# --- the login and the fallback -------------------------------------------------------------------


@pytest.mark.allow_loopback
def test_the_login_goes_to_the_first_address_and_the_fallback_is_not_touched(
    tmp_path: Path,
) -> None:
    with _server() as (first, got), _server() as (second, spare):
        alerter = _alerter(tmp_path, f"{first}/t", ntfy_token=TOKEN,
                           ntfy_fallback_url=f"{second}/hidden")
        assert alerter.notify(WARN, "t", "m")["ntfy"] == "sent"
    assert [h["authorization"] for h in got] == [f"Bearer {TOKEN}"]
    assert spare == []


@pytest.mark.allow_loopback
@pytest.mark.parametrize("status", [401, 500, 302])
def test_a_failed_first_address_goes_to_the_fallback_without_the_login(
    tmp_path: Path, status: int, caplog: pytest.LogCaptureFixture
) -> None:
    with (
        _server() as (elsewhere, redirected),
        _server() as (second, spare),
        _server(status, location=f"{elsewhere}/x" if status == 302 else "") as (first, got),
    ):
        alerter = _alerter(tmp_path, f"{first}/clean-topic", ntfy_token=TOKEN,
                           ntfy_fallback_url=f"{second}/hidden-topic")
        with caplog.at_level(logging.DEBUG):
            assert alerter.notify(WARN, "t", "m", check="c")["ntfy"] == "sent"
    assert len(got) == 1
    assert redirected == [], "a redirect was followed"
    assert [(h["path"], h["tags"]) for h in spare] == [("/hidden-topic", "warning,check-svc.c")]
    assert "authorization" not in spare[0]
    assert "using the fallback" in caplog.text
    for secret in (TOKEN, "clean-topic", "hidden-topic"):
        assert secret not in caplog.text


@pytest.mark.allow_loopback
def test_both_addresses_down_is_a_failed_send_that_names_no_secret(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with _server(500) as (first, _), _server(500) as (second, _spare):
        alerter = _alerter(tmp_path, f"{first}/clean-topic", ntfy_token=TOKEN,
                           ntfy_fallback_url=f"{second}/hidden-topic")
        with caplog.at_level(logging.DEBUG):
            assert alerter.notify(WARN, "t", "m")["ntfy"] == "failed"
    for secret in (TOKEN, "clean-topic", "hidden-topic"):
        assert secret not in caplog.text


@pytest.mark.allow_loopback
def test_a_token_that_cannot_go_in_a_header_is_never_sent_or_named(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    bad = "tk_CANARY\r\nX-Injected: 1"
    with _server() as (first, got), _server() as (second, spare):
        alerter = _alerter(tmp_path, f"{first}/t", ntfy_token=bad,
                           ntfy_fallback_url=f"{second}/hidden")
        with caplog.at_level(logging.DEBUG):
            assert alerter.notify(WARN, "t", "m")["ntfy"] == "sent"
    assert got == [], "the address whose login is unusable was opened"
    assert len(spare) == 1 and "authorization" not in spare[0]
    assert "CANARY" not in caplog.text


def test_an_unchecked_fallback_is_never_opened() -> None:
    cfg = AlertConfig(ntfy_url="https://ntfy.example.com/t", ntfy_fallback_url="file:///etc/x")
    assert cfg.ntfy_ready() is True  # the first address is fine
    assert cfg._address_ready(cfg.ntfy_fallback_url, "fallback ") is False


def test_neither_repr_shows_the_login_or_the_fallback() -> None:
    settings = AlertSettings(service="svc", ntfy_token=TOKEN,
                             ntfy_fallback_url="https://ntfy.example.com/hidden-topic")
    for text in (repr(settings), repr(AlertConfig.load(settings))):
        assert TOKEN not in text and "hidden-topic" not in text
    assert "ntfy_token=<set>" in repr(AlertConfig.load(settings))


def test_the_login_and_fallback_follow_the_address_that_won(tmp_path: Path) -> None:
    values = {
        "NTFY_URL_PROD": "https://ntfy.example.com/shared",
        "NTFY_TOKEN_PROD": "tk_shared",
        "NTFY_FALLBACK_PROD": "https://backup.example.com/shared-hidden",
        "NTFY_URL_OWN": "https://other.example.com/own",
    }
    shared = load_alert_settings(None, "prod", "svc", config_values=values)
    assert (shared.ntfy_token, shared.ntfy_fallback_url, shared.check_app) == (
        "tk_shared", "https://backup.example.com/shared-hidden", "svc-prod")
    # `own` has its own address with no login of its own: the shared token must not follow it
    own = load_alert_settings(None, "prod", "own", config_values=values)
    assert (own.ntfy_url, own.ntfy_token, own.ntfy_fallback_url) == (
        "https://other.example.com/own", "", "")
