#!/usr/bin/env python3
"""A scripted model for the agent store tests: no provider, no key, no quota.

Speaks the OpenAI chat-completions and responses formats and the Anthropic
messages format, streamed or not. It does not reason: the last user message
that carries ``[[e2e:<scenario>]]`` names a scenario, a list of logical steps
(read, write, shell, fetch, mcp, say), and each request is answered with the
step that follows the tool results already in the conversation. A step becomes
a call of whichever tool the agent offers for it, so one scenario drives every
agent. Every answered step is written to a ledger, one JSON object a line: it
is what the test knows the session did.

Standard library only. Binds the address it is given and serves:

    POST */chat/completions, */responses, */messages
    GET  */models, /fetch/<name>

Usage: stub_model.py --scenarios <json> --ledger <jsonl> [--host 127.0.0.1]
                     [--port 0] [--port-file <path>] [--requests <dir>]
"""

from __future__ import annotations

import argparse
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MARKER = re.compile(r"\[\[e2e:([A-Za-z0-9_.-]+)\]\]")
# What a prompt names, by the placeholder it replaces in a step: one scenario
# serves any scratch directory and any command.
NAMED = {
    "{project}": re.compile(r"project directory is (.+?) and the steps are"),
    "{command}": re.compile(r"shell command .*? seconds: (.+?) \. Do every step"),
}
FETCH_BODY = "agent store test page\n"
MODEL = "e2e-model"

# What the stub says each answer cost. Constant, so that a session's total is
# the number of answers times these.
USAGE = {"input": 1200, "output": 40, "cache_read": 300, "cache_write": 0}


def text_of(content: object) -> str:
    """The text of a message's content, whatever its shape."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and block.get("type") in (
                "text",
                "input_text",
                "output_text",
            ):
                parts.append(str(block.get("text", "")))
        return "\n".join(parts)
    return ""


def tool_results_in(message: dict) -> int:
    """How many tool results a message carries."""
    if message.get("role") == "tool" or message.get("type") == "function_call_output":
        return 1
    content = message.get("content")
    if isinstance(content, list):
        return sum(
            1 for b in content if isinstance(b, dict) and b.get("type") == "tool_result"
        )
    return 0


def position(messages: list) -> tuple[str | None, int, dict[str, str]]:
    """The scenario of the last marked user message, the tool results since,
    and what that message names, by placeholder."""
    scenario, results, named = None, 0, {}
    for message in messages:
        if not isinstance(message, dict):
            continue
        results += tool_results_in(message)
        if message.get("role") == "user":
            text = text_of(message.get("content"))
            found = MARKER.findall(text)
            if found:
                scenario, results = found[-1], 0
                named = {
                    placeholder: values[-1]
                    for placeholder, pattern in NAMED.items()
                    if (values := pattern.findall(text))
                }
    return scenario, results, named


def filled(step: dict, named: dict[str, str]) -> dict:
    """The step with what the prompt named in place of the placeholders."""
    project = named.get("{project}", "")
    separator = "\\" if "\\" in project else "/"

    def put(value: object) -> object:
        if not isinstance(value, str):
            return value
        if project and "{project}/" in value:
            head, tail = value.split("{project}/", 1)
            return f"{head}{project}{separator}{tail.replace('/', separator)}"
        return named.get(value, value)

    return {key: put(value) for key, value in step.items()}


def offered_tools(body: dict) -> dict[str, dict]:
    """The tools of a request, by name, with their argument schema."""
    tools = {}
    offered = list(body.get("tools") or [])
    # Newer models of the responses format take them as an item of the input.
    for item in body.get("input") or []:
        if isinstance(item, dict) and item.get("type") == "additional_tools":
            offered += item.get("tools") or []
    for tool in offered:
        if not isinstance(tool, dict):
            continue
        function = tool.get("function") if isinstance(tool.get("function"), dict) else tool
        name = function.get("name")
        if name:
            tools[name] = function.get("parameters") or function.get("input_schema") or {}
    return tools


# For each logical step, the tools that do it, in order of preference, and how
# the step's values become that tool's arguments.
TOOLS: dict[str, list[tuple[str, object]]] = {
    "read": [
        ("read_files", lambda s: {"files": [{"path": s["path"]}]}),
        ("read", lambda s: {"path": s["path"]}),
        ("Read", lambda s: {"file_path": s["path"]}),
    ],
    "write": [
        ("editor", lambda s: {"path": s["path"], "new_text": s["content"]}),
        ("write", lambda s: {"path": s["path"], "content": s["content"]}),
        ("Write", lambda s: {"file_path": s["path"], "content": s["content"]}),
    ],
    "shell": [
        ("run_commands", lambda s: {"commands": [s["command"]]}),
        ("bash", lambda s: {"command": s["command"]}),
        ("powershell", lambda s: {"command": s["command"]}),
        ("Bash", lambda s: {"command": s["command"], "description": "e2e step"}),
        ("PowerShell", lambda s: {"command": s["command"], "description": "e2e step"}),
    ],
    # Cline without a human ends a run with a tool, not with a sentence.
    "say": [("submit_and_exit", lambda s: {"summary": s["text"], "verified": True})],
    "fetch": [
        (
            "fetch_web_content",
            lambda s: {"requests": [{"url": s["url"], "prompt": "Say what it holds."}]},
        ),
    ],
}


def resolve(step: dict, tools: dict[str, dict]) -> tuple[str, dict] | None:
    """The tool call that carries out a step with the tools offered."""
    kind = step["do"]
    if kind == "mcp":
        for name in tools:
            if name.endswith(step["tool"]):
                return name, step.get("arguments", {})
        return None
    for name, arguments in TOOLS.get(kind, []):
        if name in tools:
            return name, arguments(step)
    # An agent without a tool for the fetch does it with its shell.
    if kind == "fetch" and step.get("command"):
        return resolve({"do": "shell", "command": step["command"]}, tools)
    return None


class Script:
    def __init__(self, scenarios: dict, ledger: Path, requests: Path | None) -> None:
        self.scenarios = scenarios
        self.ledger = ledger
        self.requests = requests
        self.lock = threading.Lock()
        self.count = 0

    def note(self, **entry: object) -> None:
        with self.lock, self.ledger.open("a", encoding="utf-8") as out:
            out.write(json.dumps({"at": time.time(), **entry}) + "\n")

    def keep(self, path: str, body: dict) -> None:
        if self.requests is None:
            return
        with self.lock:
            self.count += 1
            name = f"{self.count:04d}{re.sub(r'[^a-z]+', '-', path.lower())}.json"
        (self.requests / name).write_text(json.dumps(body, indent=1), encoding="utf-8")

    def answer(self, wire: str, messages: list, body: dict) -> dict:
        """The next step: ``{"text": ...}`` or ``{"call": (id, name, args)}``."""
        tools = offered_tools(body)
        scenario, done, named = position(messages)
        steps = self.scenarios.get(scenario or "")
        if steps is None or not tools:
            # A title, a summary, a check of the connection.
            self.note(wire=wire, kind="aside", scenario=scenario, tools=len(tools))
            return {"text": "Agent store test."}
        while done < len(steps):
            step = filled(steps[done], named)
            if step["do"] == "say" and "submit_and_exit" not in tools:
                self.note(wire=wire, kind="say", scenario=scenario, step=done)
                return {"text": step["text"]}
            call = resolve(step, tools)
            if call is None:
                self.note(
                    wire=wire,
                    kind="no_tool",
                    scenario=scenario,
                    step=done,
                    do=step["do"],
                    offered=sorted(tools),
                )
                return {"text": f"No tool for {step['do']}."}
            name, arguments = call
            identifier = f"call_e2e_{int(time.time() * 1e6):x}"
            self.note(
                wire=wire,
                kind="call",
                scenario=scenario,
                step=done,
                do=step["do"],
                tool=name,
                arguments=arguments,
                id=identifier,
            )
            return {"call": (identifier, name, arguments)}
        self.note(wire=wire, kind="end", scenario=scenario, step=done)
        return {"text": "Done."}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    script: Script

    def log_message(self, *_: object) -> None:
        pass

    def send_body(self, body: bytes, kind: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, value: object, status: int = 200) -> None:
        self.send_body(json.dumps(value).encode(), "application/json", status)

    def send_events(self, events: list[tuple[str | None, object]]) -> None:
        out = []
        for name, value in events:
            if name:
                out.append(f"event: {name}\n")
            data = value if isinstance(value, str) else json.dumps(value)
            out.append(f"data: {data}\n\n")
        self.send_body("".join(out).encode(), "text/event-stream")

    def do_HEAD(self) -> None:  # noqa: N802 (http.server's name)
        self.send_response(200)
        self.send_header("content-length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        if path.startswith("/fetch/"):
            self.script.note(kind="fetched", path=path)
            self.send_body(FETCH_BODY.encode(), "text/plain")
        elif path.endswith("/models"):
            self.send_json({"object": "list", "data": [{"id": MODEL, "object": "model"}]})
        else:
            self.send_json({"error": {"message": "not served"}}, 404)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(length)
        path = self.path.split("?")[0]
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = {}
        if path.endswith("/chat/completions"):
            self.script.keep(path, body)
            self.chat(body)
        elif path.endswith("/messages"):
            self.script.keep(path, body)
            self.anthropic(body)
        elif path.endswith("/responses"):
            self.script.keep(path, body)
            self.openai_responses(body)
        elif path.endswith("/count_tokens"):
            self.send_json({"input_tokens": USAGE["input"]})
        else:
            self.send_json({"error": {"message": "not served"}}, 404)

    def chat(self, body: dict) -> None:
        answer = self.script.answer("chat", body.get("messages") or [], body)
        usage = {
            "prompt_tokens": USAGE["input"] + USAGE["cache_read"],
            "completion_tokens": USAGE["output"],
            "total_tokens": USAGE["input"] + USAGE["cache_read"] + USAGE["output"],
            "prompt_tokens_details": {"cached_tokens": USAGE["cache_read"]},
        }
        message: dict = {"role": "assistant", "content": answer.get("text")}
        finish = "stop"
        if "call" in answer:
            identifier, name, arguments = answer["call"]
            message["tool_calls"] = [
                {
                    "id": identifier,
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(arguments)},
                }
            ]
            finish = "tool_calls"
        head = {
            "id": f"chatcmpl-{time.time_ns():x}",
            "created": int(time.time()),
            "model": body.get("model") or MODEL,
        }
        if not body.get("stream"):
            self.send_json(
                {
                    **head,
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": message, "finish_reason": finish}],
                    "usage": usage,
                }
            )
            return
        delta = {"role": "assistant", "content": message["content"]}
        if "tool_calls" in message:
            delta["tool_calls"] = [{"index": 0, **message["tool_calls"][0]}]
        head["object"] = "chat.completion.chunk"
        self.send_events(
            [
                (None, {**head, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}),
                (None, {**head, "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]}),
                (None, {**head, "choices": [], "usage": usage}),
                (None, "[DONE]"),
            ]
        )

    def anthropic(self, body: dict) -> None:
        answer = self.script.answer("messages", body.get("messages") or [], body)
        usage = {
            "input_tokens": USAGE["input"],
            "output_tokens": USAGE["output"],
            "cache_read_input_tokens": USAGE["cache_read"],
            "cache_creation_input_tokens": USAGE["cache_write"],
        }
        if "call" in answer:
            identifier, name, arguments = answer["call"]
            block = {"type": "tool_use", "id": identifier, "name": name, "input": arguments}
            stop = "tool_use"
        else:
            block, stop = {"type": "text", "text": answer["text"]}, "end_turn"
        message = {
            "id": f"msg_{time.time_ns():x}",
            "type": "message",
            "role": "assistant",
            "model": body.get("model") or MODEL,
            "content": [block],
            "stop_reason": stop,
            "stop_sequence": None,
            "usage": usage,
        }
        if not body.get("stream"):
            self.send_json(message)
            return
        if "call" in answer:
            opened = {**block, "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        else:
            opened = {"type": "text", "text": ""}
            delta = {"type": "text_delta", "text": block["text"]}
        self.send_events(
            [
                (
                    "message_start",
                    {
                        "type": "message_start",
                        "message": {
                            **message,
                            "content": [],
                            "stop_reason": None,
                            "usage": {**usage, "output_tokens": 1},
                        },
                    },
                ),
                (
                    "content_block_start",
                    {"type": "content_block_start", "index": 0, "content_block": opened},
                ),
                (
                    "content_block_delta",
                    {"type": "content_block_delta", "index": 0, "delta": delta},
                ),
                ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                (
                    "message_delta",
                    {
                        "type": "message_delta",
                        "delta": {"stop_reason": stop, "stop_sequence": None},
                        "usage": {"output_tokens": USAGE["output"]},
                    },
                ),
                ("message_stop", {"type": "message_stop"}),
            ]
        )

    def openai_responses(self, body: dict) -> None:
        items = body.get("input")
        if isinstance(items, str):
            items = [{"role": "user", "content": items}]
        answer = self.script.answer("responses", items or [], body)
        stamp = f"{time.time_ns():x}"
        if "call" in answer:
            identifier, name, arguments = answer["call"]
            item = {
                "type": "function_call",
                "id": f"fc_{stamp}",
                "call_id": identifier,
                "name": name,
                "arguments": json.dumps(arguments),
                "status": "completed",
            }
        else:
            item = {
                "type": "message",
                "id": f"msg_{stamp}",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": answer["text"], "annotations": []}],
            }
        response = {
            "id": f"resp_{stamp}",
            "object": "response",
            "created_at": int(time.time()),
            "model": body.get("model") or MODEL,
            "status": "completed",
            "output": [item],
            "usage": {
                "input_tokens": USAGE["input"] + USAGE["cache_read"],
                "input_tokens_details": {"cached_tokens": USAGE["cache_read"]},
                "output_tokens": USAGE["output"],
                "output_tokens_details": {"reasoning_tokens": 0},
                "total_tokens": USAGE["input"] + USAGE["cache_read"] + USAGE["output"],
            },
        }
        if not body.get("stream"):
            self.send_json(response)
            return
        started = {**response, "status": "in_progress", "output": [], "usage": None}
        events: list[tuple[str, dict]] = [
            ("response.created", {"response": started}),
            ("response.output_item.added", {"output_index": 0, "item": item}),
        ]
        if item["type"] == "message":
            events.append(
                (
                    "response.output_text.delta",
                    {
                        "output_index": 0,
                        "content_index": 0,
                        "item_id": item["id"],
                        "delta": answer["text"],
                    },
                )
            )
        else:
            events.append(
                (
                    "response.function_call_arguments.done",
                    {"output_index": 0, "item_id": item["id"], "arguments": item["arguments"]},
                )
            )
        events += [
            ("response.output_item.done", {"output_index": 0, "item": item}),
            ("response.completed", {"response": response}),
        ]
        self.send_events(
            [(n, {"type": n, "sequence_number": i, **v}) for i, (n, v) in enumerate(events)]
        )


def serve(
    scenarios: dict,
    ledger: Path,
    host: str = "127.0.0.1",
    port: int = 0,
    requests: Path | None = None,
) -> ThreadingHTTPServer:
    """Start the stub on its own thread; its port is ``server_address[1]``."""
    ledger.touch()
    if requests is not None:
        requests.mkdir(parents=True, exist_ok=True)
    handler = type("BoundHandler", (Handler,), {"script": Script(scenarios, ledger, requests)})
    server = ThreadingHTTPServer((host, port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--scenarios", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--port-file", type=Path)
    parser.add_argument("--requests", type=Path)
    options = parser.parse_args()
    scenarios = json.loads(options.scenarios.read_text(encoding="utf-8"))
    server = serve(scenarios, options.ledger, options.host, options.port, options.requests)
    if options.port_file:
        options.port_file.write_text(str(server.server_address[1]), encoding="utf-8")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
