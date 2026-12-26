#!/usr/bin/env python3
"""Open-Core Skeleton: Streamable-HTTP MCP Server (`initialize` + `tools/list`) & x402 402 Contract.

The full AgentForge Pro Kit ($79 one-time at https://bm13-agentforge.pages.dev/) adds:
  - Complete x402 Base USDC EIP-3009 payment-header parser & nonce replay protection
  - Live facilitator verification (`/verify`) + `X-PAYMENT-RESPONSE` settlement receipts
  - Cloudflare Workers ESM edge adapter (`worker_mcp_x402.mjs`)
  - 7-case live-socket automated integration suite (`test_mcp_x402.py`)
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

MCP_VERSION = "2025-03-26"
BASE_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"


class StarterMcpHandler(BaseHTTPRequestHandler):
    def _json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        rpc = json.loads(self.rfile.read(length).decode("utf-8"))
        req_id = rpc.get("id")
        method = rpc.get("method")

        if method == "initialize":
            self._json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": MCP_VERSION,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "agentforge-mcp-skeleton", "version": "1.0.0"},
                    },
                },
            )
            return

        if method == "tools/list":
            self._json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {
                                "name": "deep_repo_audit",
                                "description": "Metered x402 Base USDC tool (full verifier in AgentForge Pro Kit).",
                                "inputSchema": {"type": "object", "properties": {"filename": {"type": "string"}}},
                            }
                        ]
                    },
                },
            )
            return

        # Metered calls return canonical HTTP 402 Payment Required skeleton
        self._json(
            402,
            {
                "x402Version": 1,
                "error": "X-PAYMENT header required — see AgentForge Pro Kit for full EIP-3009 verifier",
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "base",
                        "maxAmountRequired": "10000",
                        "asset": BASE_USDC_ASSET,
                    }
                ],
            },
        )


if __name__ == "__main__":
    print("Starter MCP skeleton listening on http://127.0.0.1:8402/mcp")
    HTTPServer(("127.0.0.1", 8402), StarterMcpHandler).serve_forever()
