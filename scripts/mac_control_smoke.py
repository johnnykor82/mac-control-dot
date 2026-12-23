#!/usr/bin/env python3
"""End-to-end smoke test for an installed Mac Control Dot local MCP server.

Uses only private disposable files.
Does not touch Stable, DEV, or owner browser profiles.
"""
from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
import uuid

from fastmcp import Client
from fastmcp.client.transports import StdioTransport


async def call(client: Client, name: str, arguments: dict) -> dict:
    value = await client.call_tool(name, arguments)
    if value.is_error:
        raise RuntimeError(name + " returned MCP error")
    return value.data if isinstance(value.data, dict) else {}


async def check(entrypoint: Path) -> None:
    assert entrypoint.is_file(), "MCP local launcher not installed"
    async with Client(StdioTransport(command="/bin/sh", args=[str(entrypoint)])) as client:
        tools = {tool.name for tool in await client.list_tools()}
        for name in ("system_info", "fs_write", "fs_read", "fs_stat", "fs_trash"):
            assert name in tools, name + " missing"
        machine = await call(client, "system_info", {})
        assert machine, "system_info empty"
        # File isolation is the Mac Control Dot owner's workspace, never a real project.
        name = "smoke-" + uuid.uuid4().hex + ".txt"
        value = "MacControl-Mac Control Dot-Smoke-" + uuid.uuid4().hex
        created = False
        try:
            written = await call(client, "fs_write", {"project": "workspace", "path": name,
                                                      "content": value})
            assert written, "fs_write empty"
            created = True
            read = await call(client, "fs_read", {"project": "workspace", "path": name})
            assert value in str(read), "round-trip file contents mismatch"
            meta = await call(client, "fs_stat", {"project": "workspace", "path": name})
            digest = meta["sha256"]
        finally:
            if created:
                meta = await call(client, "fs_stat", {"project": "workspace", "path": name})
                await call(client, "fs_trash", {"project": "workspace", "path": name,
                                               "expected_sha256": meta["sha256"]})
        print("LOCAL_MCP_READ_WRITE_PASS", len(tools), "tools")



if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entrypoint", type=Path, required=True)
    args = parser.parse_args()
    asyncio.run(check(args.entrypoint.expanduser()))
