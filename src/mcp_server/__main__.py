"""Run the governed MCP server over stdio: ``python -m mcp_server``.

This process needs only the approval *verify* key. It refuses to start with an ephemeral key,
because tokens minted by another process could never verify against it.
"""

from __future__ import annotations

import anyio

from core.approvals import load_approval_keys
from core.config import Settings
from core.store import OperationalStore
from mcp_server.factory import open_server_deps
from mcp_server.server import build_server


async def _serve() -> None:
    # Only the explicit environment from the parent (or the operator): never read .env, which may
    # hold the approval signing key this process must not have.
    settings = Settings(_env_file=None)
    if settings.approval_signing_key is not None:
        raise SystemExit("refusing to start: the MCP server must not hold SENTINEL_APPROVAL_SIGNING_KEY")
    keys = load_approval_keys(settings, with_signer=False)
    if keys.ephemeral:
        raise SystemExit(
            "set SENTINEL_APPROVAL_VERIFY_KEY (see `sentinel keygen`) to run the MCP server standalone"
        )
    store = OperationalStore.from_url(settings.database_url)
    await store.init()
    try:
        async with open_server_deps(settings, store, keys.verifier) as deps:
            await build_server(deps).run_stdio_async()
    finally:
        await store.close()


def main() -> None:
    anyio.run(_serve)


if __name__ == "__main__":
    main()
