"""Signed approval tokens for Tier 1 actions.

A token is a compact JWS (EdDSA / Ed25519) binding one human decision to one exact tool call:
``run_id`` + ``tool`` + a SHA-256 digest of the canonical arguments. Changing a single argument
after approval invalidates it. The signing key lives only in the approval service; the MCP server
holds the public key and therefore cannot mint approvals, even if the agent process is compromised.
Single use (replay protection) is enforced by the MCP server's nonce table, not here.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.config import Settings

TOKEN_ARG = "approval_token"  # noqa: S105 - an argument name, not a secret
_HEADER = {"alg": "EdDSA", "typ": "sentinel-approval+jws"}


class ApprovalError(Exception):
    """Raised when a token cannot authorize the call. ``reason`` is a stable machine code."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(f"{reason}: {message}")
        self.reason = reason


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def args_digest(arguments: Mapping[str, Any]) -> str:
    """Digest of the call arguments, excluding the token itself."""
    clean = {k: v for k, v in arguments.items() if k != TOKEN_ARG}
    return hashlib.sha256(canonical_json(clean).encode()).hexdigest()


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass(frozen=True, slots=True)
class ApprovalClaims:
    jti: str
    run_id: str
    tool: str
    args_digest: str
    approver: str
    iat: int
    exp: int


class ApprovalSigner:
    def __init__(
        self,
        private_key: Ed25519PrivateKey,
        *,
        allowed_tools: frozenset[str],
        ttl_s: int,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._key = private_key
        self._allowed = allowed_tools
        self._ttl = ttl_s
        self._clock = clock

    def issue(self, *, run_id: str, tool: str, arguments: Mapping[str, Any], approver: str) -> str:
        if tool not in self._allowed:
            raise ApprovalError("tool_not_approvable", f"{tool!r} is not a human-approvable tool")
        now = int(self._clock())
        claims = {
            "jti": secrets.token_urlsafe(16),
            "run_id": run_id,
            "tool": tool,
            "args_digest": args_digest(arguments),
            "approver": approver,
            "iat": now,
            "exp": now + self._ttl,
        }
        signing_input = f"{_b64e(canonical_json(_HEADER).encode())}.{_b64e(canonical_json(claims).encode())}"
        signature = self._key.sign(signing_input.encode())
        return f"{signing_input}.{_b64e(signature)}"


class ApprovalVerifier:
    def __init__(self, public_key: Ed25519PublicKey, *, clock: Callable[[], float] = time.time) -> None:
        self._key = public_key
        self._clock = clock

    def verify(self, token: str, *, tool: str, arguments: Mapping[str, Any]) -> ApprovalClaims:
        parts = token.split(".") if isinstance(token, str) else []
        if len(parts) != 3:
            raise ApprovalError("malformed", "token is not a compact JWS")
        header_b64, claims_b64, sig_b64 = parts
        try:
            header = json.loads(_b64d(header_b64))
            claims = json.loads(_b64d(claims_b64))
            signature = _b64d(sig_b64)
        except (ValueError, json.JSONDecodeError) as exc:
            raise ApprovalError("malformed", "token segments are not valid base64url JSON") from exc
        if header != _HEADER:
            raise ApprovalError("malformed", "unexpected token header")
        try:
            self._key.verify(signature, f"{header_b64}.{claims_b64}".encode())
        except InvalidSignature as exc:
            raise ApprovalError("bad_signature", "signature does not verify") from exc
        try:
            parsed = ApprovalClaims(**claims)
        except TypeError as exc:
            raise ApprovalError("malformed", "unexpected claim set") from exc
        if int(self._clock()) >= parsed.exp:
            raise ApprovalError("expired", "approval has expired")
        if parsed.tool != tool:
            raise ApprovalError("tool_mismatch", f"approved {parsed.tool!r}, called {tool!r}")
        if parsed.args_digest != args_digest(arguments):
            raise ApprovalError("args_mismatch", "arguments differ from what was approved")
        if parsed.run_id != arguments.get("run_id"):
            raise ApprovalError("run_mismatch", "approval belongs to a different run")
        return parsed


def unverified_jti(token: str) -> str | None:
    """Read the token id for audit logging. Never use this for authorization decisions."""
    try:
        claims = json.loads(_b64d(token.split(".")[1]))
    except (IndexError, ValueError, json.JSONDecodeError):
        return None
    jti = claims.get("jti") if isinstance(claims, dict) else None
    return str(jti) if jti else None


def generate_keypair() -> tuple[str, str]:
    """Return (private seed, public key), both urlsafe base64 of the 32 raw bytes."""
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes_raw()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return _b64e(seed), _b64e(public)


@dataclass(frozen=True, slots=True)
class ApprovalKeys:
    signer_key: Ed25519PrivateKey | None
    verifier: ApprovalVerifier
    ephemeral: bool


def load_approval_keys(settings: Settings, *, with_signer: bool = True) -> ApprovalKeys:
    """Load configured keys, or mint an ephemeral pair for dev/test single-process runs.

    ``with_signer=False`` never touches the private key: processes that only verify (the MCP
    server, queue workers) must not hold it. An ephemeral pair only works with an in-process MCP
    server, so it is refused for ``env=prod``. Empty values count as unset.
    """
    seed = settings.approval_signing_key.get_secret_value() if settings.approval_signing_key else ""
    if settings.approval_verify_key:
        public = Ed25519PublicKey.from_public_bytes(_b64d(settings.approval_verify_key))
        private = Ed25519PrivateKey.from_private_bytes(_b64d(seed)) if seed and with_signer else None
        if private is not None:
            derived = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            if derived != public.public_bytes(Encoding.Raw, PublicFormat.Raw):
                raise ValueError("SENTINEL_APPROVAL_SIGNING_KEY does not match SENTINEL_APPROVAL_VERIFY_KEY")
        return ApprovalKeys(signer_key=private, verifier=ApprovalVerifier(public), ephemeral=False)
    if seed:
        raise ValueError("SENTINEL_APPROVAL_SIGNING_KEY is set without SENTINEL_APPROVAL_VERIFY_KEY")
    if settings.env == "prod":
        raise ValueError("prod refuses ephemeral approval keys: set them with `sentinel keygen`")
    private = Ed25519PrivateKey.generate()
    signer = private if with_signer else None
    return ApprovalKeys(signer_key=signer, verifier=ApprovalVerifier(private.public_key()), ephemeral=True)
