"""SoroFence MCP server — JSON-RPC 2.0 over stdio (Model Context Protocol).

Transport: one JSON-RPC message per line on stdin/stdout, UTF-8, no embedded
newlines (MCP stdio transport). Diagnostics go to stderr only; stdout carries
nothing but protocol messages.

Supported lifecycle and methods (MCP 2025-06-18, backwards compatible with
2025-03-26 and 2024-11-05):

  initialize                 negotiate protocol version and advertise tools
  notifications/initialized  accepted, no response (notification)
  ping                       {} health check
  tools/list                 the ten SoroFence tools
  tools/call                 call a tool advertised by tools/list
  logging/setLevel           accepted; the server logs to stderr only

Standard JSON-RPC error codes are used: -32700 parse error, -32600 invalid
request, -32601 method not found, -32602 invalid params (unknown tool or
arguments that fail the tool's input schema), -32603 internal error.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Callable, Iterable
from typing import Any, TextIO

from sorofence_core.intent import IntentError
from x402_demo.validation import is_valid_contract_id

from . import SERVER_NAME, SERVER_TITLE, __version__
from .config import McpSettings
from .tools import (
    TOOLS_BY_NAME,
    McpToolService,
    ToolError,
    client_config,
    tool_definitions,
)

logger = logging.getLogger("sorofence.mcp")

LATEST_PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
LOG_LEVELS = ("debug", "info", "notice", "warning", "error", "critical", "alert", "emergency")

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

INSTRUCTIONS = (
    "SoroFence tools inspect a Soroban spending-policy vault for AI agent wallets on Stellar testnet. "
    "Available tools: orbitguard_check_policy, orbitguard_pay_x402 (opt-in live_testnet requires SOROFENCE_ALLOW_LIVE_TESTNET=1), "
    "orbitguard_capability, orbitguard_capability_redteam, orbitguard_delegate_capability, orbitguard_active_defense, "
    "orbitguard_zk_budget_prove, orbitguard_immune_check, orbitguard_scan_contract (20-rule GuardLint), and "
    "orbitguard_get_audit_log. No tool holds permanent owner keys or signs owner actions."
)


def _jsonrpc_error(request_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _jsonrpc_result(request_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def validate_arguments(schema: dict[str, Any], arguments: Any) -> list[str]:
    """Validate tool arguments against the subset of JSON Schema used by our tools."""
    issues: list[str] = []
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return ["arguments must be an object"]
    properties = schema.get("properties") or {}
    for name in schema.get("required") or []:
        if name not in arguments or arguments[name] is None:
            issues.append(f"missing required argument: {name}")
    if schema.get("additionalProperties") is False:
        for name in arguments:
            if name not in properties:
                issues.append(f"unexpected argument: {name}")
    for name, value in arguments.items():
        spec = properties.get(name)
        if spec is None:
            continue
        expected = spec.get("type")
        if expected == "string" and not isinstance(value, str):
            issues.append(f"{name} must be a string")
            continue
        if expected == "string":
            if name in ("resource", "task_id") and not value.strip():
                issues.append(f"{name} must not be blank")
                continue
            try:
                value.encode("utf-8")
            except UnicodeEncodeError:
                issues.append(f"{name} must contain valid Unicode text")
                continue
        if expected == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                issues.append(f"{name} must be an integer")
                continue
            if "minimum" in spec and value < spec["minimum"]:
                issues.append(f"{name} must be >= {spec['minimum']}")
            if "maximum" in spec and value > spec["maximum"]:
                issues.append(f"{name} must be <= {spec['maximum']}")
            continue
        if expected == "boolean" and not isinstance(value, bool):
            issues.append(f"{name} must be a boolean")
            continue
        if "enum" in spec and value not in spec["enum"]:
            issues.append(f"{name} must be one of {', '.join(map(str, spec['enum']))}")
    return issues


class McpServer:
    """Protocol handler, independent of the stdio transport (directly testable)."""

    def __init__(
        self,
        service: McpToolService | None = None,
        *,
        server_name: str = SERVER_NAME,
        server_title: str = SERVER_TITLE,
        server_version: str = __version__,
    ):
        self.service = service or McpToolService()
        self.server_name = server_name
        self.server_title = server_title
        self.server_version = server_version
        self.initialized = False
        self.log_level = "info"

    # -- dispatch ---------------------------------------------------------

    def handle(self, message: Any) -> Any:
        """Handle one decoded JSON-RPC message (or batch). Returns the response or None."""
        if isinstance(message, list):
            if not message:
                return _jsonrpc_error(None, INVALID_REQUEST, "empty batch")
            responses = [r for r in (self._handle_single(item) for item in message) if r is not None]
            return responses or None
        return self._handle_single(message)

    def _handle_single(self, message: Any) -> Any:
        if not isinstance(message, dict):
            return _jsonrpc_error(None, INVALID_REQUEST, "request must be a JSON object")
        is_notification = "id" not in message
        request_id = message.get("id")
        if not is_notification and not (
            request_id is None or (isinstance(request_id, (str, int)) and not isinstance(request_id, bool))
        ):
            return _jsonrpc_error(None, INVALID_REQUEST, "id must be a string, integer, or null")
        if message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(None if is_notification else request_id, INVALID_REQUEST, "jsonrpc must be '2.0'")
        method = message.get("method")
        if not isinstance(method, str):
            return _jsonrpc_error(None if is_notification else request_id, INVALID_REQUEST, "method must be a string")
        params = message.get("params")
        if params is not None and not isinstance(params, dict):
            return _jsonrpc_error(None if is_notification else request_id, INVALID_PARAMS, "params must be an object")
        if is_notification:
            self._handle_notification(method, params)
            return None
        try:
            result = self._handle_request(method, params or {})
        except ToolError as exc:
            if exc.protocol:
                return _jsonrpc_error(request_id, INVALID_PARAMS, exc.detail, {"code": exc.code})
            return _jsonrpc_result(
                request_id,
                {
                    "content": [{"type": "text", "text": f"error {exc.code}: {exc.detail}"}],
                    "structuredContent": {"ok": False, "error": exc.code, "detail": exc.detail},
                    "isError": True,
                },
            )
        except IntentError as exc:
            return _jsonrpc_error(request_id, INVALID_PARAMS, str(exc), {"code": "invalid_intent"})
        except Exception as exc:  # noqa: BLE001 - never crash the stdio loop on one bad request
            logger.exception("internal error handling %s", method)
            return _jsonrpc_error(request_id, INTERNAL_ERROR, f"internal error: {type(exc).__name__}")
        if isinstance(result, _ErrorResult):
            return _jsonrpc_error(request_id, result.code, result.message, result.data)
        return _jsonrpc_result(request_id, result)

    def _handle_notification(self, method: str, params: Any) -> None:
        if method == "notifications/initialized":
            self.initialized = True
            return
        if method.startswith("notifications/"):
            return
        logger.debug("ignoring unknown notification %s", method)

    def _handle_request(self, method: str, params: dict[str, Any]) -> Any:
        if method == "initialize":
            return self._initialize(params)
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": tool_definitions()}
        if method == "tools/call":
            return self._call_tool(params)
        if method == "logging/setLevel":
            level = str(params.get("level") or "")
            if level not in LOG_LEVELS:
                raise ToolError("invalid_log_level", f"level must be one of {', '.join(LOG_LEVELS)}", protocol=True)
            self.log_level = level
            return {}
        if method == "resources/list":
            return {"resources": []}
        if method == "prompts/list":
            return {"prompts": []}
        return _ErrorResult(METHOD_NOT_FOUND, f"method not found: {method}")

    def _initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion")
        negotiated = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else LATEST_PROTOCOL_VERSION
        self.initialized = True
        return {
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": {"listChanged": False},
                "logging": {},
            },
            "serverInfo": {
                "name": self.server_name,
                "title": self.server_title,
                "version": self.server_version,
            },
            "instructions": INSTRUCTIONS,
        }

    def _call_tool(self, params: dict[str, Any]) -> Any:
        name = params.get("name")
        if not isinstance(name, str) or not name:
            raise ToolError("invalid_params", "tools/call requires a tool name", protocol=True)
        tool = TOOLS_BY_NAME.get(name)
        if tool is None:
            return _ErrorResult(INVALID_PARAMS, f"unknown tool: {name}", {"code": "unknown_tool", "tools": sorted(TOOLS_BY_NAME)})
        arguments = params.get("arguments")
        issues = validate_arguments(tool.input_schema, arguments)
        if issues:
            raise ToolError("invalid_arguments", "; ".join(issues), protocol=True)
        handler: Callable[[dict[str, Any]], tuple[dict[str, Any], str]] = getattr(self.service, tool.method)
        structured, text = handler(dict(arguments or {}))
        is_error = structured.get("ok") is False
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": structured,
            "isError": is_error,
        }

    # -- stdio transport --------------------------------------------------

    def serve(self, stdin: Iterable[str | bytes], stdout: TextIO) -> None:
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                if isinstance(line, bytes):
                    line = line.decode("utf-8")
                message = json.loads(line)
            except json.JSONDecodeError as exc:
                response: Any = _jsonrpc_error(None, PARSE_ERROR, f"parse error: {exc.msg} at line {exc.lineno} column {exc.colno}")
            except (ValueError, RecursionError):
                response = _jsonrpc_error(None, PARSE_ERROR, "invalid UTF-8 or JSON value")
            else:
                response = self.handle(message)
            if response is None:
                continue
            stdout.write(json.dumps(response, separators=(",", ":"), ensure_ascii=True) + "\n")
            stdout.flush()


class _ErrorResult:
    """Request-level JSON-RPC error raised from a handler."""

    def __init__(self, code: int, message: str, data: Any = None):
        self.code = code
        self.message = message
        self.data = data


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    parser = argparse.ArgumentParser(
        prog="orbitguard-mcp",
        description="SoroFence MCP server — stdio JSON-RPC 2.0 tools for the SoroFence policy vault",
    )
    parser.add_argument("--root", default=None, help="data root (default: SOROFENCE_ROOT or bundled data)")
    parser.add_argument("--rpc-url", default=None, help="Soroban RPC endpoint (default: SOROFENCE_RPC_URL or testnet)")
    parser.add_argument("--contract-id", default=None, help="vault contract id (default: active deployment evidence)")
    parser.add_argument("--version", action="store_true", help="print version and exit")
    parser.add_argument("--print-config", action="store_true", help="print local client JSON and exit")
    args = parser.parse_args(argv)
    if args.version:
        print(f"{SERVER_NAME} {__version__}")
        return 0

    logging.basicConfig(
        level=logging.WARNING,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    settings = McpSettings.from_env(root=args.root, rpc_url=args.rpc_url, contract_id=args.contract_id)
    if args.print_config:
        config = client_config(settings.root)
        if args.contract_id is not None:
            if not is_valid_contract_id(args.contract_id):
                parser.error("--contract-id must be a valid Stellar contract address")
            config["mcpServers"][SERVER_NAME]["env"]["SOROFENCE_CONTRACT_ID"] = args.contract_id
        if args.rpc_url is not None:
            print("RPC URL omitted. Set SOROFENCE_RPC_URL in the client environment.", file=sys.stderr)
        print(json.dumps(config, indent=2))
        return 0
    server = McpServer(McpToolService(settings))
    logger.warning("%s %s ready on stdio (root=%s)", SERVER_NAME, __version__, settings.root)
    try:
        server.serve(getattr(sys.stdin, "buffer", sys.stdin), sys.stdout)
    except KeyboardInterrupt:  # pragma: no cover - interactive interrupt
        return 130
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
