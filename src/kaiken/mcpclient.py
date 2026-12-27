"""Consume tools from an allowlisted external MCP server, safely.

Kaiken's own agent loop can act as an MCP *client* and call tools that a
third-party MCP server exposes. That server is UNTRUSTED, so this module is
safe by construction:

- No discovery and no default server. The operator must name every server
  explicitly (`ExternalMCPAllowlist`); a name that is not on the allowlist, or
  a server with neither a stdio command nor an http url, is refused.
- Read-only by default. An external tool is called only when it declares
  itself read-only (`annotations.read_only_hint is True`). Anything else is
  refused unless the operator turned on write (`allow_write`), mirroring
  Kaiken's --allow-write convention. The default per the MCP spec is *not*
  read-only, so an unknown/missing hint is treated as a write tool.
- Every result is untrusted. It is size-capped (`bound_output`) and wrapped
  with `wrap_untrusted` before it can reach the model, exactly like other
  target-controlled text in Kaiken.
- Credentials come only from environment variables the operator names. Their
  values are read at connect time, handed to the transport, and never stored
  in the case, never returned in a result, and never put in an error message
  or a log line (errors carry the server name and the exception *type* only).
- Bounded: a connection timeout, a per-call timeout and a max result size, and
  the session is always closed (an `AsyncExitStack` unwinds on every exit).
- No arbitrary code execution: the only subprocess is the stdio server command
  the operator allowlisted, and the only calls are to tools that server lists.

The external MCP connection is itself an egress. It is off unless the operator
opts in by passing an allowlist; it does not touch or weaken any existing
Kaiken scope, egress or allow-write gate.

The `mcp` import is guarded (done lazily inside the default factory) the same
way `kaiken.mcp_server` does it, so importing this module never requires `mcp`.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import threading
from collections.abc import Callable, Coroutine, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Literal

from kaiken.bounding import bound_output
from kaiken.errors import HarnessError
from kaiken.untrusted import wrap_untrusted

DEFAULT_CONNECT_TIMEOUT = 20.0
DEFAULT_CALL_TIMEOUT = 30.0
DEFAULT_MAX_RESULT_BYTES = 24_000
DEFAULT_MAX_RESULT_LINES = 200

# A factory returns an async context manager that yields an object with async
# ``list_tools()`` and ``call_tool(name, arguments, read_timeout_seconds=...)``.
# The default builds an ``mcp.Client``; tests inject a fake.
ClientFactory = Callable[["ExternalMCPServer", Mapping[str, str]], Any]


@dataclass(frozen=True)
class ExternalMCPServer:
    """One operator-allowlisted external MCP server (stdio or http).

    Credential fields hold the *names* of environment variables, never secret
    values. ``header_env`` maps an HTTP header name to the env var whose value
    is sent as that header. ``env`` maps a subprocess env var name to the host
    env var whose value is passed to a stdio server. Values are resolved at
    connect time and never stored or logged.
    """

    name: str
    transport: Literal["stdio", "http"] = "stdio"
    command: str = ""
    args: tuple[str, ...] = ()
    url: str = ""
    header_env: Mapping[str, str] = field(default_factory=dict)
    env: Mapping[str, str] = field(default_factory=dict)
    allow_write: bool = False
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    call_timeout: float = DEFAULT_CALL_TIMEOUT
    max_result_bytes: int = DEFAULT_MAX_RESULT_BYTES
    max_result_lines: int = DEFAULT_MAX_RESULT_LINES

    def validate(self) -> None:
        """Reject a server with no explicit transport (there is no default)."""
        if not isinstance(self.name, str) or not self.name.strip():
            raise HarnessError("external MCP server needs a name")
        if self.transport == "stdio":
            if not self.command.strip():
                raise HarnessError(
                    f"external MCP server {self.name!r} needs a stdio command; "
                    "there is no default server"
                )
            if self.url.strip():
                raise HarnessError(
                    f"external MCP server {self.name!r}: set a stdio command or an http url, "
                    "not both"
                )
        elif self.transport == "http":
            url = self.url.strip()
            if not url:
                raise HarnessError(
                    f"external MCP server {self.name!r} needs an http url; "
                    "there is no default server"
                )
            if not (url.startswith("http://") or url.startswith("https://")):
                raise HarnessError(
                    f"external MCP server {self.name!r}: url must start with http:// or https://"
                )
            if self.command.strip():
                raise HarnessError(
                    f"external MCP server {self.name!r}: set an http url or a stdio command, "
                    "not both"
                )
        else:
            raise HarnessError(
                f"external MCP server {self.name!r}: transport must be 'stdio' or 'http'"
            )
        if self.connect_timeout <= 0 or self.call_timeout <= 0:
            raise HarnessError(f"external MCP server {self.name!r}: timeouts must be positive")


@dataclass(frozen=True)
class ExternalTool:
    """A tool a server listed, flattened for Kaiken's loop. ``read_only`` is the
    only trust-relevant field and is derived from the server's own annotation."""

    name: str
    description: str
    input_schema: dict[str, Any]
    read_only: bool
    server: str


class ExternalMCPAllowlist:
    """The operator's explicit list of external servers. The only way in."""

    def __init__(self, servers: list[ExternalMCPServer] | tuple[ExternalMCPServer, ...] = ()):
        self._by_name: dict[str, ExternalMCPServer] = {}
        for server in servers:
            server.validate()
            if server.name in self._by_name:
                raise HarnessError(f"external MCP server {server.name!r} is listed twice")
            self._by_name[server.name] = server

    def names(self) -> list[str]:
        return list(self._by_name)

    def __bool__(self) -> bool:
        return bool(self._by_name)

    def get(self, name: str) -> ExternalMCPServer:
        server = self._by_name.get(name)
        if server is None:
            allowed = ", ".join(sorted(self._by_name)) or "(none)"
            raise HarnessError(
                f"external MCP server {name!r} is not on the operator allowlist. "
                f"Allowlisted: {allowed}."
            )
        return server

    def client(
        self, name: str, *, client_factory: ClientFactory | None = None
    ) -> ExternalMCPClient:
        return ExternalMCPClient(self.get(name), client_factory=client_factory)


def is_read_only(tool: Any) -> bool:
    """True only when the tool declares read_only_hint true. Unknown means no."""
    annotations = getattr(tool, "annotations", None)
    return bool(annotations is not None and getattr(annotations, "read_only_hint", None) is True)


_SERVER_KEYS = frozenset(
    {
        "name",
        "transport",
        "command",
        "args",
        "url",
        "header_env",
        "env",
        "allow_write",
        "connect_timeout",
        "call_timeout",
        "max_result_bytes",
        "max_result_lines",
    }
)


def _env_name_map(value: Any, label: str) -> dict[str, str]:
    """A mapping of name -> ENV_VAR name. Values are env var *names*, never secrets."""
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise HarnessError(f"{label} must be an object mapping a name to an environment variable")
    out: dict[str, str] = {}
    for key, env_name in value.items():
        if not isinstance(key, str) or not isinstance(env_name, str) or not env_name:
            raise HarnessError(
                f"{label} must map a name to an environment variable NAME, not a secret value"
            )
        out[key] = env_name
    return out


def server_from_mapping(data: Any) -> ExternalMCPServer:
    """Build one external server from a dict, rejecting unknown keys and raw secrets."""
    if not isinstance(data, Mapping):
        raise HarnessError("each external MCP server must be an object")
    unknown = sorted(set(data) - _SERVER_KEYS)
    if unknown:
        raise HarnessError(
            "unknown external MCP server setting(s): " + ", ".join(str(k) for k in unknown)
        )
    if "name" not in data:
        raise HarnessError("external MCP server needs a name")
    args = data.get("args", ())
    if isinstance(args, (str, bytes)) or not isinstance(args, (list, tuple)):
        raise HarnessError(
            f"external MCP server {data.get('name')!r}: args must be a list of strings"
        )
    server = ExternalMCPServer(
        name=str(data["name"]),
        transport=str(data.get("transport", "stdio")),  # type: ignore[arg-type]
        command=str(data.get("command", "")),
        args=tuple(str(a) for a in args),
        url=str(data.get("url", "")),
        header_env=_env_name_map(data.get("header_env"), "header_env"),
        env=_env_name_map(data.get("env"), "env"),
        allow_write=bool(data.get("allow_write", False)),
        connect_timeout=float(data.get("connect_timeout", DEFAULT_CONNECT_TIMEOUT)),
        call_timeout=float(data.get("call_timeout", DEFAULT_CALL_TIMEOUT)),
        max_result_bytes=int(data.get("max_result_bytes", DEFAULT_MAX_RESULT_BYTES)),
        max_result_lines=int(data.get("max_result_lines", DEFAULT_MAX_RESULT_LINES)),
    )
    server.validate()
    return server


def allowlist_from_mapping(data: Any, *, allow_write_enabled: bool = True) -> ExternalMCPAllowlist:
    """Build the allowlist from ``{"servers": [...]}`` or a bare list of server objects.

    A server's own ``allow_write`` is honoured only when ``allow_write_enabled`` is True
    (the caller ties it to the CLI ``--allow-write`` gate), so a config file alone can
    never turn on external write; the default per server is read-only regardless.
    """
    if isinstance(data, Mapping):
        servers = data.get("servers")
        if servers is None:
            raise HarnessError('external MCP config needs a "servers" list')
    else:
        servers = data
    if not isinstance(servers, (list, tuple)):
        raise HarnessError('external MCP "servers" must be a list')
    parsed: list[ExternalMCPServer] = []
    for item in servers:
        server = server_from_mapping(item)
        if server.allow_write and not allow_write_enabled:
            server = replace(server, allow_write=False)
        parsed.append(server)
    return ExternalMCPAllowlist(parsed)


def _resolve_env(mapping: Mapping[str, str], *, environ: Mapping[str, str]) -> dict[str, str]:
    """Read named env vars into a dict. Errors name the env var, never the value."""
    resolved: dict[str, str] = {}
    for key, env_name in mapping.items():
        value = environ.get(env_name)
        if value is None:
            raise HarnessError(
                f"environment variable {env_name!r} (for external MCP {key!r}) is not set"
            )
        resolved[key] = value
    return resolved


def _render_result(result: Any, server: ExternalMCPServer) -> str:
    """Flatten a CallToolResult to capped, untrusted-wrapped text for the model."""
    parts: list[str] = []
    for block in getattr(result, "content", None) or []:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            parts.append(text)
        else:
            parts.append(f"[{getattr(block, 'type', 'content')} content omitted]")
    if not parts:
        structured = getattr(result, "structured_content", None)
        if structured is not None:
            parts.append(json.dumps(structured, ensure_ascii=False, default=str))
    body = "\n".join(parts) if parts else "(empty result)"
    bounded = bound_output(
        body, max_lines=server.max_result_lines, max_bytes=server.max_result_bytes
    )
    wrapped = wrap_untrusted(bounded.text, f"external MCP result ({server.name})")
    if getattr(result, "is_error", False):
        return f"[the external tool reported an error]\n{wrapped}"
    return wrapped


@contextlib.asynccontextmanager
async def _http_client(server: ExternalMCPServer, headers: Mapping[str, str]) -> Any:
    """An http(s) MCP client with operator headers, closed on exit."""
    import httpx2
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    async with httpx2.AsyncClient(headers=dict(headers)) as http:
        transport = streamable_http_client(server.url, http_client=http)
        async with Client(transport, read_timeout_seconds=server.call_timeout) as client:
            yield client


def _default_client_factory(server: ExternalMCPServer, headers: Mapping[str, str]) -> Any:
    """Build a real mcp.Client for the server. The mcp import is guarded here."""
    from mcp import Client, StdioServerParameters

    if server.transport == "stdio":
        sub_env = _resolve_env(server.env, environ=os.environ) if server.env else None
        params = StdioServerParameters(command=server.command, args=list(server.args), env=sub_env)
        return Client(params, read_timeout_seconds=server.call_timeout)
    if headers:
        return _http_client(server, headers)
    return Client(server.url, read_timeout_seconds=server.call_timeout)


def _run_sync(make_coro: Callable[[], Coroutine[Any, Any, Any]]) -> Any:
    """Run one coroutine to completion on a private event loop in a worker thread.

    A fresh thread keeps this usable whether or not the caller already runs an
    event loop, and the coroutine is built inside that loop so it is never bound
    to the wrong one.
    """
    box: dict[str, Any] = {}

    def runner() -> None:
        try:
            box["value"] = asyncio.run(make_coro())
        except BaseException as exc:
            box["error"] = exc

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join()
    if "error" in box:
        raise box["error"]
    return box["value"]


class ExternalMCPClient:
    """Call tools on one allowlisted external MCP server, read-only by default.

    Each public call opens a bounded session, does its work and closes the
    session, so there is no long-lived connection to leak. The read-only gate is
    re-checked against the server's live tool listing on every call: the caller
    cannot talk this client into a write by passing a stale tool object.
    """

    def __init__(
        self, server: ExternalMCPServer, *, client_factory: ClientFactory | None = None
    ) -> None:
        server.validate()
        self.server = server
        self._factory: ClientFactory = client_factory or _default_client_factory

    def list_tools(self) -> list[ExternalTool]:
        """Connect and list the server's tools (with their read-only flag)."""
        return _run_sync(self._alist_tools)

    def call_tool(self, name: str, arguments: Mapping[str, Any] | None = None) -> str:
        """Call one named tool and return a capped, untrusted-wrapped result.

        Refused when the tool is not declared read-only and the operator has not
        enabled write for this server.
        """
        args = dict(arguments or {})
        return _run_sync(lambda: self._acall_tool(name, args))

    def _to_external(self, tool: Any) -> ExternalTool:
        schema = getattr(tool, "input_schema", None)
        return ExternalTool(
            name=str(getattr(tool, "name", "")),
            description=str(getattr(tool, "description", "") or ""),
            input_schema=dict(schema) if isinstance(schema, Mapping) else {},
            read_only=is_read_only(tool),
            server=self.server.name,
        )

    async def _alist_tools(self) -> list[ExternalTool]:
        async def op(client: Any) -> list[ExternalTool]:
            listing = await client.list_tools()
            return [self._to_external(tool) for tool in getattr(listing, "tools", []) or []]

        return await self._run(op)

    async def _acall_tool(self, name: str, arguments: dict[str, Any]) -> str:
        server = self.server

        async def op(client: Any) -> str:
            listing = await client.list_tools()
            tool = next(
                (t for t in getattr(listing, "tools", []) or [] if getattr(t, "name", "") == name),
                None,
            )
            if tool is None:
                raise HarnessError(
                    f"external MCP server {server.name!r} does not expose a tool named {name!r}"
                )
            if not is_read_only(tool) and not server.allow_write:
                raise HarnessError(
                    f"external MCP tool {name!r} on {server.name!r} is not declared read-only, "
                    "so it is refused. Enable external write for this server to call it."
                )
            result = await client.call_tool(
                name, arguments, read_timeout_seconds=server.call_timeout
            )
            return _render_result(result, server)

        return await self._run(op)

    async def _run(self, op: Callable[[Any], Coroutine[Any, Any, Any]]) -> Any:
        """Open the session (bounded), run ``op``, and always close the session."""
        server = self.server
        try:
            headers = (
                _resolve_env(server.header_env, environ=os.environ) if server.header_env else {}
            )
            cm = self._factory(server, headers)
            async with contextlib.AsyncExitStack() as stack:
                try:
                    client = await asyncio.wait_for(
                        stack.enter_async_context(cm), server.connect_timeout
                    )
                except TimeoutError:
                    raise HarnessError(
                        f"external MCP server {server.name!r} timed out while connecting"
                    ) from None
                try:
                    return await asyncio.wait_for(op(client), server.call_timeout)
                except TimeoutError:
                    raise HarnessError(
                        f"external MCP server {server.name!r} timed out during the call"
                    ) from None
        except HarnessError:
            raise
        except Exception as exc:
            # Never surface exc's text: it can carry a url with embedded credentials.
            raise HarnessError(
                f"external MCP server {server.name!r} failed: {type(exc).__name__}"
            ) from exc
