"""Tests for the ``mcp-hitl-guard`` CLI."""

from __future__ import annotations

import base64
import json
import time
from importlib import metadata

import pytest

from mcp_hitl_guard import SignedConfirmationManager, __version__
from mcp_hitl_guard.cli import main

SECRET = "cli-test-secret-at-least-16-bytes"
SECRET_ENV = "MCP_HITL_GUARD_TEST_SECRET"


@pytest.mark.parametrize("installed_version", ["1.2.3rc1", None])
def test_version(
    installed_version: str | None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def lookup(name: str) -> str:
        assert name == "mcp-hitl-guard"
        if installed_version is None:
            raise metadata.PackageNotFoundError(name)
        return installed_version

    monkeypatch.setattr(metadata, "version", lookup)
    with pytest.raises(SystemExit) as exc:
        main(["--version"])

    captured = capsys.readouterr()
    assert exc.value.code == 0
    assert captured.out == f"mcp-hitl-guard {installed_version or __version__}\n"
    assert captured.err == ""


def _issue_token(*, clock_offset: float = 0.0) -> str:
    manager = SignedConfirmationManager(
        SECRET,
        ttl_seconds=300.0,
        clock=lambda: time.time() + clock_offset,
    )
    challenge = manager.issue(
        tool_name="approve_po",
        arguments={"order_id": "PO-104"},
        workspace_id="ws_1",
        actor_id="user_9",
    )
    return challenge.token


def test_inspect_valid_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    token = _issue_token()

    exit_code = main(["inspect", token, "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "tool: approve_po" in captured.out
    assert "workspace: ws_1" in captured.out
    assert "actor: user_9" in captured.out
    assert "expires_at:" in captured.out
    assert "signature: valid" in captured.out
    assert "status: valid" in captured.out
    assert SECRET not in captured.out
    assert SECRET not in captured.err


def test_inspect_expired_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    token = _issue_token(clock_offset=-3600.0)

    exit_code = main(["inspect", token, "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "signature: valid" in captured.out
    assert "status: expired" in captured.out
    assert captured.err == ""
    assert SECRET not in captured.out


def test_inspect_invalid_signature(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wrong_secret = "a-different-secret-value-16-plus"
    monkeypatch.setenv(SECRET_ENV, wrong_secret)
    token = _issue_token()

    exit_code = main(["inspect", token, "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "tool: approve_po" in captured.out
    assert "signature: invalid" in captured.out
    assert "status: invalid signature" in captured.out
    assert captured.err == ""
    assert SECRET not in captured.out
    assert wrong_secret not in captured.out


def test_inspect_tampered_signature(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    prefix, payload, signature = _issue_token().split(".")
    flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
    tampered = ".".join([prefix, payload, flipped])

    exit_code = main(["inspect", tampered, "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "signature: invalid" in captured.out


def test_inspect_malformed_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)

    exit_code = main(["inspect", "not-a-token", "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "error: token must follow" in captured.err
    assert captured.out == ""
    assert SECRET not in captured.err


@pytest.mark.parametrize(
    "payload",
    [
        "a",  # invalid base64url length
        base64.urlsafe_b64encode(b"not JSON").decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(b"[]").decode("ascii").rstrip("="),
    ],
    ids=["malformed-base64", "non-json", "non-object-json"],
)
def test_inspect_malformed_payload(
    payload: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    _, _, signature = _issue_token().split(".")

    exit_code = main(["inspect", f"hitl1.{payload}.{signature}", "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.err == "error: token payload is not valid base64url JSON\n"
    assert captured.out == ""


@pytest.mark.parametrize("secret_value", [None, ""], ids=["unset", "empty"])
def test_inspect_missing_secret_env(
    secret_value: str | None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if secret_value is None:
        monkeypatch.delenv(SECRET_ENV, raising=False)
    else:
        monkeypatch.setenv(SECRET_ENV, secret_value)
    token = _issue_token()

    exit_code = main(["inspect", token, "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.err == f"error: environment variable {SECRET_ENV} is not set or empty\n"
    assert captured.out == ""
    assert SECRET not in captured.err


def test_inspect_non_ascii_signature_returns_exit_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    prefix, payload, _ = _issue_token().split(".")

    exit_code = main(["inspect", f"{prefix}.{payload}.é", "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "signature: invalid" in captured.out
    assert "status: invalid signature" in captured.out
    assert SECRET not in captured.out


def test_inspect_non_finite_or_overflow_exp_returns_exit_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    _, _, sig = _issue_token().split(".")

    nan_payload = base64.urlsafe_b64encode(b'{"tool":"t","ws":"w","sub":"a","exp":NaN}')
    nan_b64 = nan_payload.rstrip(b"=").decode("ascii")
    assert main(["inspect", f"hitl1.{nan_b64}.{sig}", "--secret-env", SECRET_ENV]) == 1
    assert "error:" in capsys.readouterr().err

    overflow_payload = base64.urlsafe_b64encode(
        json.dumps({"tool": "t", "ws": "w", "sub": "a", "exp": 1e300}).encode("utf-8")
    )
    overflow_b64 = overflow_payload.rstrip(b"=").decode("ascii")
    assert main(["inspect", f"hitl1.{overflow_b64}.{sig}", "--secret-env", SECRET_ENV]) == 1
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("argv", "expected"),
    [(["--help"], "inspect"), (["inspect", "--help"], "--secret-env")],
    ids=["top-level", "inspect"],
)
def test_cli_help(
    argv: list[str],
    expected: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv(SECRET_ENV, raising=False)

    with pytest.raises(SystemExit) as exc_info:
        main(argv)

    captured = capsys.readouterr()
    assert exc_info.value.code == 0
    assert "usage: mcp-hitl-guard" in captured.out
    assert expected in captured.out
    assert captured.err == ""
