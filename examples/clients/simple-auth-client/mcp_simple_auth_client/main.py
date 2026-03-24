#!/usr/bin/env python3
"""Simple MCP client example with OAuth authentication support.

This client connects to an MCP server using streamable HTTP transport with OAuth.

"""

from __future__ import annotations as _annotations

import asyncio
import os
import socketserver
import traceback
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import parse_qs, urlunparse, urlparse

import httpx
from anyio.streams.memory import MemoryObjectReceiveStream, MemoryObjectSendStream
from mcp.client.auth import OAuthClientProvider, TokenStorage
from mcp.client.session import ClientSession
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import OAuthClientInformationFull, OAuthClientMetadata, OAuthToken
from mcp.shared.exceptions import MCPError
from mcp.shared.message import SessionMessage


def oauth_server_base_url(mcp_url: str) -> str:
    """Strip final /mcp path segment only; never use .replace('mcp','') on the full URL.

    Removing the substring \"mcp\" everywhere turns mcp-dev.host into /-dev.host and breaks
    RFC 9728 resource matching (OAuthFlowError: Protected resource does not match expected).
    """
    parsed = urlparse(mcp_url.strip())
    segments = [s for s in (parsed.path or "").split("/") if s]
    if segments and segments[-1] == "mcp":
        segments.pop()
    new_path = "/" + "/".join(segments) if segments else ""
    return urlunparse((parsed.scheme, parsed.netloc, new_path, "", "", ""))


def _env_truthy(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in ("1", "true", "yes", "on")


def _tls_verify_enabled() -> bool:
    """When MCP_INSECURE_TLS is set, disable TLS verification (local dev / self-signed only)."""
    return not _env_truthy("MCP_INSECURE_TLS")


def _sse_httpx_client_factory(verify_tls: bool):
    """Match sse_client timeouts; add optional verify=False for self-signed HTTPS."""

    def factory(
        headers: dict[str, Any] | None = None,
        timeout: httpx.Timeout | None = None,
        auth: httpx.Auth | None = None,
    ) -> httpx.AsyncClient:
        kwargs: dict[str, Any] = {"follow_redirects": True, "verify": verify_tls}
        if timeout is None:
            kwargs["timeout"] = httpx.Timeout(5.0, read=300.0)
        else:
            kwargs["timeout"] = timeout
        if headers:
            kwargs["headers"] = headers
        if auth is not None:
            kwargs["auth"] = auth
        return httpx.AsyncClient(**kwargs)

    return factory


def _print_leaf_diagnostics(exc: BaseException, *, max_chain: int = 10) -> None:
    """Print repr, args, OSError errno, httpx request URL, and __cause__ / __context__ chains."""
    seen: set[int] = set()

    def one_level(cur: BaseException, depth: int, *, allow_implicit_context: bool) -> None:
        if depth >= max_chain or id(cur) in seen:
            return
        seen.add(id(cur))
        ind = "   " + "  " * depth
        fqcn = f"{type(cur).__module__}.{type(cur).__name__}"
        print(f"{ind}▪ {fqcn}: {cur!r}")
        if cur.args:
            print(f"{ind}  args: {cur.args!r}")
        if isinstance(cur, OSError):
            print(f"{ind}  errno: {cur.errno!r}  winerror: {getattr(cur, 'winerror', None)!r}")
            fn = getattr(cur, "filename", None)
            if fn:
                print(f"{ind}  filename: {fn!r}")
        req = getattr(cur, "request", None)
        if req is not None:
            url = getattr(req, "url", None)
            if url is not None:
                print(f"{ind}  request URL: {url}")
        for note in getattr(cur, "__notes__", None) or []:
            print(f"{ind}  note: {note}")

        if cur.__cause__ is not None:
            print(f"{ind}  → __cause__:")
            one_level(cur.__cause__, depth + 1, allow_implicit_context=False)
        elif allow_implicit_context and cur.__context__ is not None and cur.__context__ is not cur:
            print(f"{ind}  → __context__ (implicit chain):")
            one_level(cur.__context__, depth + 1, allow_implicit_context=False)

    one_level(exc, 0, allow_implicit_context=True)

    for line in traceback.format_exception_only(type(exc), exc):
        text = line.rstrip()
        if text:
            print(f"   format_exception_only: {text}")


def _print_nested_errors(exc: BaseException) -> None:
    """Surface JSON-RPC, HTTPX, and OS errors hidden inside ExceptionGroup (e.g. Python 3.10)."""
    nested = getattr(exc, "exceptions", None)
    if nested is not None:
        msg = getattr(exc, "message", "") or str(exc)
        print(f"   ExceptionGroup ({len(tuple(nested))} sub-exception(s)): {msg!r}")
        for i, sub in enumerate(nested):
            print(f"   ─── member [{i}] ───")
            _print_nested_errors(sub)
        return
    if isinstance(exc, MCPError):
        print(f"   MCP JSON-RPC code={exc.code} message={exc.message!r}")
        if exc.error.data is not None:
            print(f"   data: {exc.error.data!r}")
        return
    _print_leaf_diagnostics(exc)


class InMemoryTokenStorage(TokenStorage):
    """Simple in-memory token storage implementation."""

    def __init__(self):
        self._tokens: OAuthToken | None = None
        self._client_info: OAuthClientInformationFull | None = None

    async def get_tokens(self) -> OAuthToken | None:
        return self._tokens

    async def set_tokens(self, tokens: OAuthToken) -> None:
        self._tokens = tokens

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        return self._client_info

    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
        self._client_info = client_info


class CallbackHandler(BaseHTTPRequestHandler):
    """Simple HTTP handler to capture OAuth callback."""

    def __init__(
        self,
        request: Any,
        client_address: tuple[str, int],
        server: socketserver.BaseServer,
        callback_data: dict[str, Any],
    ):
        """Initialize with callback data storage."""
        self.callback_data = callback_data
        super().__init__(request, client_address, server)

    def do_GET(self):
        """Handle GET request from OAuth redirect."""
        parsed = urlparse(self.path)
        query_params = parse_qs(parsed.query)

        if "code" in query_params:
            self.callback_data["authorization_code"] = query_params["code"][0]
            self.callback_data["state"] = query_params.get("state", [None])[0]
            self.send_response(200)
            self.send_header("Content-type", "text/html")
            self.end_headers()
            self.wfile.write(b"""
            <html>
            <body>
                <h1>Authorization Successful!</h1>
                <p>You can close this window and return to the terminal.</p>
                <script>setTimeout(() => window.close(), 2000);</script>
            </body>
            </html>
            """)
        elif "error" in query_params:
            self.callback_data["error"] = query_params["error"][0]
            self.send_response(400)
            self.send_header("Content-type", "text/html")
            self.end_headers()
            self.wfile.write(
                f"""
            <html>
            <body>
                <h1>Authorization Failed</h1>
                <p>Error: {query_params["error"][0]}</p>
                <p>You can close this window and return to the terminal.</p>
            </body>
            </html>
            """.encode()
            )
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args: Any):
        """Suppress default logging."""


class CallbackServer:
    """Simple server to handle OAuth callbacks."""

    def __init__(self, port: int = 3000):
        self.port = port
        self.server = None
        self.thread = None
        self.callback_data = {"authorization_code": None, "state": None, "error": None}

    def _create_handler_with_data(self):
        """Create a handler class with access to callback data."""
        callback_data = self.callback_data

        class DataCallbackHandler(CallbackHandler):
            def __init__(
                self,
                request: BaseHTTPRequestHandler,
                client_address: tuple[str, int],
                server: socketserver.BaseServer,
            ):
                super().__init__(request, client_address, server, callback_data)

        return DataCallbackHandler

    def start(self):
        """Start the callback server in a background thread."""
        handler_class = self._create_handler_with_data()
        self.server = HTTPServer(("localhost", self.port), handler_class)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        print(f"🖥️  Started callback server on http://localhost:{self.port}")

    def stop(self):
        """Stop the callback server."""
        if self.server:
            self.server.shutdown()
            self.server.server_close()
        if self.thread:
            self.thread.join(timeout=1)

    def wait_for_callback(self, timeout: int = 300):
        """Wait for OAuth callback with timeout."""
        start_time = time.time()
        while time.time() - start_time < timeout:
            if self.callback_data["authorization_code"]:
                return self.callback_data["authorization_code"]
            elif self.callback_data["error"]:
                raise Exception(f"OAuth error: {self.callback_data['error']}")
            time.sleep(0.1)
        raise Exception("Timeout waiting for OAuth callback")

    def get_state(self):
        """Get the received state parameter."""
        return self.callback_data["state"]


class SimpleAuthClient:
    """Simple MCP client with auth support."""

    def __init__(
        self,
        server_url: str,
        transport_type: str = "streamable-http",
        client_metadata_url: str | None = None,
    ):
        self.server_url = server_url
        self.transport_type = transport_type
        self.client_metadata_url = client_metadata_url
        self.session: ClientSession | None = None

    async def connect(self):
        """Connect to the MCP server."""
        print(f"🔗 Attempting to connect to {self.server_url}...")

        try:
            callback_server = CallbackServer(port=3030)
            callback_server.start()

            async def callback_handler() -> tuple[str, str | None]:
                """Wait for OAuth callback and return auth code and state."""
                print("⏳ Waiting for authorization callback...")
                try:
                    auth_code = callback_server.wait_for_callback(timeout=300)
                    return auth_code, callback_server.get_state()
                finally:
                    callback_server.stop()

            client_metadata_dict = {
                "client_name": "Simple Auth Client",
                "redirect_uris": ["http://localhost:3030/callback"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            }

            async def _default_redirect_handler(authorization_url: str) -> None:
                """Default redirect handler that opens the URL in a browser."""
                print(f"Opening browser for authorization: {authorization_url}")
                webbrowser.open(authorization_url)

            # Create OAuth authentication handler using the new interface
            # Use client_metadata_url to enable CIMD when the server supports it
            oauth_base = oauth_server_base_url(self.server_url)
            print(f"🔐 OAuth discovery base URL: {oauth_base}")
            oauth_auth = OAuthClientProvider(
                server_url=oauth_base,
                client_metadata=OAuthClientMetadata.model_validate(client_metadata_dict),
                storage=InMemoryTokenStorage(),
                redirect_handler=_default_redirect_handler,
                callback_handler=callback_handler,
                client_metadata_url=self.client_metadata_url,
            )

            verify_tls = _tls_verify_enabled()
            if not verify_tls:
                print("⚠️  MCP_INSECURE_TLS: TLS certificate verification is disabled (development only).")

            # Create transport with auth handler based on transport type
            if self.transport_type == "sse":
                print("📡 Opening SSE transport connection with auth...")
                async with sse_client(
                    url=self.server_url,
                    auth=oauth_auth,
                    timeout=60.0,
                    httpx_client_factory=_sse_httpx_client_factory(verify_tls),
                ) as (read_stream, write_stream):
                    await self._run_session(read_stream, write_stream)
            else:
                print("📡 Opening StreamableHTTP transport connection with auth...")
                async with httpx.AsyncClient(
                    auth=oauth_auth,
                    follow_redirects=True,
                    verify=verify_tls,
                    timeout=httpx.Timeout(30.0, read=300.0),
                ) as custom_client:
                    async with streamable_http_client(url=self.server_url, http_client=custom_client) as (
                        read_stream,
                        write_stream,
                    ):
                        await self._run_session(read_stream, write_stream)

        except BaseException as e:
            print(f"❌ Failed to connect: {e}")
            _print_nested_errors(e)
            import traceback

            traceback.print_exc()

    async def _run_session(
        self,
        read_stream: MemoryObjectReceiveStream[SessionMessage | Exception],
        write_stream: MemoryObjectSendStream[SessionMessage],
    ):
        """Run the MCP session with the given streams."""
        print("🤝 Initializing MCP session...")
        async with ClientSession(read_stream, write_stream) as session:
            self.session = session
            print("⚡ Starting session initialization...")
            await session.initialize()
            print("✨ Session initialization complete!")

            print(f"\n✅ Connected to MCP server at {self.server_url}")

            # Run interactive loop
            await self.interactive_loop()

    async def list_tools(self):
        """List available tools from the server."""
        if not self.session:
            print("❌ Not connected to server")
            return

        try:
            result = await self.session.list_tools()
            if hasattr(result, "tools") and result.tools:
                print("\n📋 Available tools:")
                for i, tool in enumerate(result.tools, 1):
                    print(f"{i}. {tool.name}")
                    if tool.description:
                        print(f"   Description: {tool.description}")
                    print()
            else:
                print("No tools available")
        except Exception as e:
            print(f"❌ Failed to list tools: {e}")

    async def call_tool(self, tool_name: str, arguments: dict[str, Any] | None = None):
        """Call a specific tool."""
        if not self.session:
            print("❌ Not connected to server")
            return

        try:
            result = await self.session.call_tool(tool_name, arguments or {})
            print(f"\n🔧 Tool '{tool_name}' result:")
            if hasattr(result, "content"):
                for content in result.content:
                    if content.type == "text":
                        print(content.text)
                    else:
                        print(content)
            else:
                print(result)
        except Exception as e:
            print(f"❌ Failed to call tool '{tool_name}': {e}")

    async def interactive_loop(self):
        """Run interactive command loop."""
        print("\n🎯 Interactive MCP Client")
        print("Commands:")
        print("  list - List available tools")
        print("  call <tool_name> [args] - Call a tool")
        print("  quit - Exit the client")
        print()

        while True:
            try:
                command = input("mcp> ").strip()

                if not command:
                    continue

                if command == "quit":
                    break

                elif command == "list":
                    await self.list_tools()

                elif command.startswith("call "):
                    parts = command.split(maxsplit=2)
                    tool_name = parts[1] if len(parts) > 1 else ""

                    if not tool_name:
                        print("❌ Please specify a tool name")
                        continue

                    # Parse arguments (simple JSON-like format)
                    arguments: dict[str, Any] = {}
                    if len(parts) > 2:
                        import json

                        try:
                            arguments = json.loads(parts[2])
                        except json.JSONDecodeError:
                            print("❌ Invalid arguments format (expected JSON)")
                            continue

                    await self.call_tool(tool_name, arguments)

                else:
                    print("❌ Unknown command. Try 'list', 'call <tool_name>', or 'quit'")

            except KeyboardInterrupt:
                print("\n\n👋 Goodbye!")
                break
            except EOFError:
                break


async def main():
    """Main entry point."""
    # Full URL for HTTPS tunnels (e.g. ngrok); else build from MCP_SERVER_PORT.
    transport_type = os.getenv("MCP_TRANSPORT_TYPE", "streamable-http")
    client_metadata_url = os.getenv("MCP_CLIENT_METADATA_URL")
    explicit_url = os.getenv("MCP_SERVER_URL")
    if explicit_url:
        server_url = explicit_url
    else:
        port = os.getenv("MCP_SERVER_PORT", "8000")
        server_url = (
            f"http://localhost:{port}/mcp"
            if transport_type == "streamable-http"
            else f"http://localhost:{port}/sse"
        )

    print("🚀 Simple MCP Auth Client")
    print(f"Connecting to: {server_url}")
    print(f"Transport type: {transport_type}")
    if client_metadata_url:
        print(f"Client metadata URL: {client_metadata_url}")

    # Start connection flow - OAuth will be handled automatically
    client = SimpleAuthClient(server_url, transport_type, client_metadata_url)
    await client.connect()


def cli():
    """CLI entry point for uv script."""
    asyncio.run(main())


if __name__ == "__main__":
    cli()
