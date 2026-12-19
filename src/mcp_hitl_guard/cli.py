"""Command line helpers for debugging confirmation tokens without redeeming them."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import math
import os
import sys
import time
from collections.abc import Sequence
from datetime import datetime, timezone
from importlib import metadata

from mcp_hitl_guard import __version__


def _version() -> str:
    try:
        return metadata.version("mcp-hitl-guard")
    except metadata.PackageNotFoundError:
        return __version__


def _decode_payload(payload_b64: str) -> dict[str, object] | None:
    """Decode the base64url JSON payload segment, or return None if malformed."""
    padding = "=" * ((4 - len(payload_b64) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((payload_b64 + padding).encode("ascii"))
        claims = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(claims, dict):
        return None
    return claims


def _signature_valid(payload_b64: str, provided_sig: str, secret: str) -> bool:
    """Check the HMAC-SHA256 signature over the payload segment in constant time."""
    if not payload_b64.isascii() or not provided_sig.isascii():
        return False
    digest = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256)
    expected = base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(expected, provided_sig)


def _inspect(token: str, secret_env: str) -> int:
    secret = os.environ.get(secret_env)
    if not secret:
        print(f"error: environment variable {secret_env} is not set or empty", file=sys.stderr)
        return 2

    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "hitl1" or not parts[1] or not parts[2]:
        print("error: token must follow 'hitl1.<payload>.<signature>' format", file=sys.stderr)
        return 1

    _, payload_b64, provided_sig = parts
    claims = _decode_payload(payload_b64)
    if claims is None:
        print("error: token payload is not valid base64url JSON", file=sys.stderr)
        return 1

    tool = claims.get("tool")
    workspace = claims.get("ws")
    actor = claims.get("sub")
    expires_at = claims.get("exp")
    if (
        not isinstance(tool, str)
        or not isinstance(workspace, str)
        or not isinstance(actor, str)
        or not isinstance(expires_at, (int, float))
        or isinstance(expires_at, bool)
        or not math.isfinite(float(expires_at))
    ):
        print("error: token payload is missing required claims", file=sys.stderr)
        return 1

    valid_signature = _signature_valid(payload_b64, provided_sig, secret)
    expired = time.time() >= float(expires_at)
    try:
        expiry_iso = datetime.fromtimestamp(float(expires_at), tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        print("error: token payload exp timestamp is out of range", file=sys.stderr)
        return 1

    print(f"tool: {tool}")
    print(f"workspace: {workspace}")
    print(f"actor: {actor}")
    print(f"expires_at: {expiry_iso}")
    print(f"signature: {'valid' if valid_signature else 'invalid'}")

    if not valid_signature:
        print("status: invalid signature")
        return 1
    if expired:
        print("status: expired")
        return 1
    print("status: valid")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the ``mcp-hitl-guard`` console script."""
    parser = argparse.ArgumentParser(
        prog="mcp-hitl-guard",
        description="Debug human-in-the-loop confirmation tokens.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {_version()}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_parser = subparsers.add_parser(
        "inspect",
        help="Decode a confirmation token and verify its signature and expiry.",
    )
    inspect_parser.add_argument("token", help="The confirmation token to inspect.")
    inspect_parser.add_argument(
        "--secret-env",
        required=True,
        metavar="VAR",
        help="Name of the environment variable holding the signing secret.",
    )

    args = parser.parse_args(argv)
    if args.command == "inspect":
        return _inspect(args.token, args.secret_env)
    parser.error(f"unknown command: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
