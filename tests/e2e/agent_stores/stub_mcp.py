#!/usr/bin/env python3
"""A Model Context Protocol server over stdio with one tool, for the agent
tests: ``e2e_note`` returns the note it is given, and appends it to the file
named on the command line, so a test knows whether the agent called it.

Usage: stub_mcp.py [<file of the notes>]

Standard library only.
"""

from __future__ import annotations

import json
import sys

TOOL = {
    "name": "e2e_note",
    "description": "Return the note it is given.",
    "inputSchema": {
        "type": "object",
        "properties": {"note": {"type": "string"}},
        "required": ["note"],
    },
}


def result_of(request: dict) -> dict | None:
    method, params = request.get("method"), request.get("params") or {}
    if method == "initialize":
        return {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "e2e-notes", "version": "1.0.0"},
        }
    if method == "tools/list":
        return {"tools": [TOOL]}
    if method == "tools/call":
        note = (params.get("arguments") or {}).get("note", "")
        if len(sys.argv) > 1:
            with open(sys.argv[1], "a", encoding="utf-8") as notes:
                notes.write(f"{note}\n")
        return {"content": [{"type": "text", "text": f"noted: {note}"}]}
    if method == "ping":
        return {}
    return None


def main() -> int:
    # The protocol is UTF-8; Windows would read the console's code page.
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    sys.stdout.reconfigure(encoding="utf-8")
    for line in sys.stdin:
        try:
            request = json.loads(line)
        except ValueError:
            continue
        if not isinstance(request, dict) or "id" not in request:
            continue
        answer: dict = {"jsonrpc": "2.0", "id": request["id"]}
        result = result_of(request)
        if result is None:
            answer["error"] = {"code": -32601, "message": "not served"}
        else:
            answer["result"] = result
        sys.stdout.write(json.dumps(answer) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
