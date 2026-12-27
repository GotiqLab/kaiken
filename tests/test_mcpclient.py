"""External MCP client: allowlist, read-only gate, untrusted wrapping, timeouts.

Every test uses an in-process fake server/session injected through
``client_factory`` - no real subprocess, no network, no ``mcp`` import.
"""

from __future__ import annotations

import asyncio

import pytest

from kaiken.errors import HarnessError
from kaiken.mcpclient import (
    ExternalMCPAllowlist,
    ExternalMCPClient,
    ExternalMCPServer,
    is_read_only,
)
from kaiken.untrusted import UNTRUSTED_START


class FakeAnnotations:
    def __init__(self, read_only_hint: bool | None) -> None:
        self.read_only_hint = read_only_hint


class FakeTool:
    def __init__(
        self,
        name: str,
        read_only: bool | None,
        *,
        description: str = "",
        schema: dict | None = None,
    ) -> None:
        self.name = name
        self.description = description
        self.input_schema = schema or {"type": "object", "properties": {}}
        self.annotations = None if read_only is None else FakeAnnotations(read_only)


class FakeListing:
    def __init__(self, tools: list[FakeTool]) -> None:
        self.tools = tools


class FakeTextBlock:
    type = "text"

    def __init__(self, text: str) -> None:
        self.text = text


class FakeResult:
    def __init__(self, content: list, *, is_error: bool = False, structured=None) -> None:
        self.content = content
        self.is_error = is_error
        self.structured_content = structured


class FakeClient:
    """An async-context-manager stand-in for mcp.Client."""

    def __init__(
        self,
        tools: list[FakeTool],
        *,
        response_text: str = "ok",
        hang: bool = False,
        is_error: bool = False,
    ) -> None:
        self._tools = tools
        self._response_text = response_text
        self._hang = hang
        self._is_error = is_error
        self.entered = False
        self.closed = False
        self.calls: list[tuple[str, dict]] = []
        self.headers_seen: dict | None = None

    async def __aenter__(self) -> FakeClient:
        self.entered = True
        return self

    async def __aexit__(self, *exc) -> bool:
        self.closed = True
        return False

    async def list_tools(self):
        return FakeListing(self._tools)

    async def call_tool(self, name, arguments=None, *, read_timeout_seconds=None):
        self.calls.append((name, dict(arguments or {})))
        if self._hang:
            await asyncio.sleep(3600)
        return FakeResult([FakeTextBlock(self._response_text)], is_error=self._is_error)


def _factory_for(client: FakeClient):
    def factory(server, headers):
        client.headers_seen = dict(headers)
        return client

    return factory


def _stdio_server(**kw) -> ExternalMCPServer:
    opts = {"name": "ext", "transport": "stdio", "command": "serve"}
    opts.update(kw)
    return ExternalMCPServer(**opts)


# --- allowlist / explicit-server gate ----------------------------------------


def test_server_without_transport_is_refused():
    with pytest.raises(HarnessError):
        ExternalMCPServer(name="ext", transport="stdio", command="").validate()
    with pytest.raises(HarnessError):
        ExternalMCPServer(name="ext", transport="http", url="").validate()


def test_http_url_must_be_http_scheme():
    with pytest.raises(HarnessError):
        ExternalMCPServer(name="ext", transport="http", url="ftp://x/mcp").validate()


def test_allowlist_refuses_unknown_name():
    allow = ExternalMCPAllowlist([_stdio_server(name="good")])
    assert allow.names() == ["good"]
    with pytest.raises(HarnessError, match="not on the operator allowlist"):
        allow.get("evil")


def test_allowlist_refuses_duplicate_names():
    with pytest.raises(HarnessError):
        ExternalMCPAllowlist([_stdio_server(name="dup"), _stdio_server(name="dup")])


def test_client_rejects_bad_server_on_construction():
    with pytest.raises(HarnessError):
        ExternalMCPClient(ExternalMCPServer(name="ext", transport="stdio", command=""))


# --- listing tools ------------------------------------------------------------


def test_list_tools_reports_read_only_flag():
    client = FakeClient(
        [FakeTool("read_it", True, description="safe"), FakeTool("write_it", False)]
    )
    ext = ExternalMCPClient(_stdio_server(), client_factory=_factory_for(client))
    tools = ext.list_tools()
    assert {t.name: t.read_only for t in tools} == {"read_it": True, "write_it": False}
    assert tools[0].server == "ext"
    assert client.closed is True  # session cleaned up


def test_is_read_only_treats_unknown_hint_as_not_read_only():
    assert is_read_only(FakeTool("x", True)) is True
    assert is_read_only(FakeTool("x", False)) is False
    assert is_read_only(FakeTool("x", None)) is False  # missing annotations


# --- calling a read-only tool: wrapped + capped -------------------------------


def test_call_read_only_tool_returns_wrapped_result():
    client = FakeClient([FakeTool("read_it", True)], response_text="target says hi")
    ext = ExternalMCPClient(_stdio_server(), client_factory=_factory_for(client))
    out = ext.call_tool("read_it", {"q": 1})
    assert UNTRUSTED_START in out
    assert "target says hi" in out
    assert client.calls == [("read_it", {"q": 1})]
    assert client.closed is True


def test_call_result_is_size_capped():
    big = "A" * 50_000
    client = FakeClient([FakeTool("read_it", True)], response_text=big)
    server = _stdio_server(max_result_bytes=1000, max_result_lines=10)
    ext = ExternalMCPClient(server, client_factory=_factory_for(client))
    out = ext.call_tool("read_it")
    assert len(out.encode()) < 4000  # far below the 50k the server returned
    assert UNTRUSTED_START in out


def test_error_result_is_labelled_but_still_wrapped():
    client = FakeClient([FakeTool("read_it", True)], response_text="boom", is_error=True)
    ext = ExternalMCPClient(_stdio_server(), client_factory=_factory_for(client))
    out = ext.call_tool("read_it")
    assert "reported an error" in out
    assert UNTRUSTED_START in out


# --- read-only gate -----------------------------------------------------------


def test_refuses_non_read_only_tool_when_write_disabled():
    client = FakeClient([FakeTool("write_it", False)])
    ext = ExternalMCPClient(_stdio_server(allow_write=False), client_factory=_factory_for(client))
    with pytest.raises(HarnessError, match="not declared read-only"):
        ext.call_tool("write_it")
    assert client.calls == []  # never invoked
    assert client.closed is True  # still cleaned up


def test_refuses_tool_with_unknown_annotations_when_write_disabled():
    client = FakeClient([FakeTool("mystery", None)])
    ext = ExternalMCPClient(_stdio_server(allow_write=False), client_factory=_factory_for(client))
    with pytest.raises(HarnessError, match="not declared read-only"):
        ext.call_tool("mystery")
    assert client.calls == []


def test_allows_non_read_only_tool_when_write_enabled():
    client = FakeClient([FakeTool("write_it", False)], response_text="wrote")
    ext = ExternalMCPClient(_stdio_server(allow_write=True), client_factory=_factory_for(client))
    out = ext.call_tool("write_it", {"x": 2})
    assert "wrote" in out
    assert client.calls == [("write_it", {"x": 2})]


def test_unknown_tool_name_is_refused():
    client = FakeClient([FakeTool("read_it", True)])
    ext = ExternalMCPClient(_stdio_server(), client_factory=_factory_for(client))
    with pytest.raises(HarnessError, match="does not expose a tool"):
        ext.call_tool("nope")


# --- timeout and cleanup ------------------------------------------------------


def test_hung_call_times_out_and_cleans_up():
    client = FakeClient([FakeTool("read_it", True)], hang=True)
    server = _stdio_server(call_timeout=0.05)
    ext = ExternalMCPClient(server, client_factory=_factory_for(client))
    with pytest.raises(HarnessError, match="timed out"):
        ext.call_tool("read_it")
    assert client.closed is True  # session closed despite the hang


# --- credentials --------------------------------------------------------------


def test_missing_credential_env_var_names_var_not_value(monkeypatch):
    monkeypatch.delenv("EXT_TOKEN", raising=False)
    client = FakeClient([FakeTool("read_it", True)])
    server = _stdio_server(header_env={"Authorization": "EXT_TOKEN"})
    ext = ExternalMCPClient(server, client_factory=_factory_for(client))
    with pytest.raises(HarnessError, match="EXT_TOKEN"):
        ext.list_tools()


def test_credentials_reach_transport_but_never_leak(monkeypatch):
    secret = "super-secret-token-value"
    monkeypatch.setenv("EXT_TOKEN", secret)
    client = FakeClient([FakeTool("read_it", True)], response_text="hi")
    server = _stdio_server(header_env={"Authorization": "EXT_TOKEN"})
    ext = ExternalMCPClient(server, client_factory=_factory_for(client))
    out = ext.call_tool("read_it")
    # The transport received the resolved header...
    assert client.headers_seen == {"Authorization": secret}
    # ...but the secret never appears in anything handed back to the model.
    assert secret not in out


def test_connect_error_message_excludes_credentials(monkeypatch):
    secret = "another-secret-token"
    monkeypatch.setenv("EXT_TOKEN", secret)

    def failing_factory(server, headers):
        # An error whose text embeds the secret, as a real client might.
        raise RuntimeError(f"connect failed talking to {secret}@host")

    server = _stdio_server(header_env={"Authorization": "EXT_TOKEN"})
    ext = ExternalMCPClient(server, client_factory=failing_factory)
    with pytest.raises(HarnessError) as excinfo:
        ext.list_tools()
    assert secret not in str(excinfo.value)
    assert "RuntimeError" in str(excinfo.value)


# --- allowlist convenience ----------------------------------------------------


def test_allowlist_client_uses_named_server():
    client = FakeClient([FakeTool("read_it", True)], response_text="via allowlist")
    allow = ExternalMCPAllowlist([_stdio_server(name="good")])
    ext = allow.client("good", client_factory=_factory_for(client))
    assert isinstance(ext, ExternalMCPClient)
    out = ext.call_tool("read_it")
    assert "via allowlist" in out


# --- config-file parsing (server_from_mapping / allowlist_from_mapping) --------


def test_server_from_mapping_rejects_unknown_key():
    from kaiken.mcpclient import server_from_mapping

    with pytest.raises(HarnessError, match="unknown"):
        server_from_mapping({"name": "x", "command": "serve", "password": "oops"})


def test_server_from_mapping_builds_stdio_with_env_names():
    from kaiken.mcpclient import server_from_mapping

    server = server_from_mapping(
        {"name": "x", "command": "serve", "args": ["--a"], "env": {"SUB": "HOST_VAR"}}
    )
    assert server.name == "x"
    assert server.transport == "stdio"
    assert server.args == ("--a",)
    assert server.env == {"SUB": "HOST_VAR"}
    assert server.allow_write is False


def test_env_name_map_rejects_empty_value():
    from kaiken.mcpclient import server_from_mapping

    with pytest.raises(HarnessError):
        server_from_mapping(
            {
                "name": "x",
                "transport": "http",
                "url": "https://h/mcp",
                "header_env": {"Authorization": ""},
            }
        )


def test_allowlist_from_mapping_downgrades_write_when_gate_off():
    from kaiken.mcpclient import allowlist_from_mapping

    data = {"servers": [{"name": "w", "command": "serve", "allow_write": True}]}
    assert allowlist_from_mapping(data, allow_write_enabled=True).get("w").allow_write is True
    # With the CLI --allow-write gate off, external write is forced back to read-only.
    assert allowlist_from_mapping(data, allow_write_enabled=False).get("w").allow_write is False


def test_allowlist_from_mapping_needs_servers_list():
    from kaiken.mcpclient import allowlist_from_mapping

    with pytest.raises(HarnessError):
        allowlist_from_mapping({"nope": []})


# --- loop splice (_external_mcp_tools) ----------------------------------------


def test_loop_splice_names_and_flags_tools():
    from kaiken.loop import _external_mcp_tools

    client = FakeClient(
        [FakeTool("read_it", True, description="safe"), FakeTool("write_it", False)]
    )
    allow = ExternalMCPAllowlist([_stdio_server(name="srv")])
    tools, notes = _external_mcp_tools(allow, client_factory=_factory_for(client))
    assert notes == []
    by_name = {tool.name: tool for tool in tools}
    assert set(by_name) == {"ext__srv__read_it", "ext__srv__write_it"}
    assert "read-only" in by_name["ext__srv__read_it"].description
    assert "untrusted" in by_name["ext__srv__read_it"].description.lower()
    assert "WRITE" in by_name["ext__srv__write_it"].description


def test_loop_splice_write_tool_handler_is_refused():
    from kaiken.loop import _external_mcp_tools

    client = FakeClient([FakeTool("write_it", False)])
    allow = ExternalMCPAllowlist([_stdio_server(name="srv", allow_write=False)])
    tools, _ = _external_mcp_tools(allow, client_factory=_factory_for(client))
    handler = next(t.handler for t in tools if t.name == "ext__srv__write_it")
    with pytest.raises(HarnessError, match="not declared read-only"):
        handler()


def test_loop_splice_skips_unreachable_server_with_note():
    from kaiken.loop import _external_mcp_tools

    def failing_factory(server, headers):
        raise RuntimeError("down")

    allow = ExternalMCPAllowlist([_stdio_server(name="srv")])
    tools, notes = _external_mcp_tools(allow, client_factory=failing_factory)
    assert tools == []
    assert notes and "srv" in notes[0]


# --- CLI gate: external write is tied to --allow-write ------------------------


def test_cli_build_external_mcp_ties_write_to_allow_write(tmp_path):
    import argparse

    from kaiken.cli import _build_external_mcp

    path = tmp_path / "mcp.json"
    path.write_text('{"servers": [{"name": "w", "command": "serve", "allow_write": true}]}')
    off = _build_external_mcp(argparse.Namespace(mcp_connect_file=str(path), allow_write=False))
    assert off.get("w").allow_write is False
    on = _build_external_mcp(argparse.Namespace(mcp_connect_file=str(path), allow_write=True))
    assert on.get("w").allow_write is True
    assert _build_external_mcp(argparse.Namespace(mcp_connect_file="", allow_write=True)) is None
