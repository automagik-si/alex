#!/usr/bin/env python3
"""Local app-server fixture for restart, projection and isolation tests."""
import json
import sys
from pathlib import Path

root = Path(__file__).parent
assert not (root / "finished").exists()
assert "--no-tools" in sys.argv
thread = Path.cwd().name
version = None
first = False
for line in sys.stdin:
    request = json.loads(line)
    assert "private_gate" not in line and "private_goal" not in line and "citizen_id" not in line
    params = request["params"]
    if request["method"] == "thread/start":
        assert version is None and params["ephemeral"]
        version = params["developerInstructions"].split("version-")[1][0]
        print(json.dumps({"id": request["id"], "result": {"thread": {"id": thread}}}), flush=True)
        continue
    assert params["threadId"] == thread
    msg = json.loads(params["input"][0]["text"])
    calls = []
    if msg["user"] == "Start":
        assert not first
        if version == "A":
            (Path.cwd().parent / "only_once").touch(exist_ok=False)
        first = True
        text = "starting"
        calls = [{"id": "one", "name": "create_item", "arguments": {}}]
    else:
        assert msg["user"] == "Next"
        if first:
            assert msg["tool_results"][0]["ok"]
        else:
            assert msg["committed_history"][0]["tool_results"][0]["ok"]
            (root / "restored").touch()
        if version == "A" and not (root / "stopped").exists():
            (root / "stopped").touch()
            sys.exit(1)
        text = {"A": "invalid finished", "B": "finished", "C": "waiting"}[version]
    turn = {"id": request["id"], "status": "completed", "items": [
        {"type": "agentMessage", "text": json.dumps({"agent_reply": text, "tool_calls": calls})}
    ]}
    print(json.dumps({"method": "turn/completed", "params": {"threadId": thread, "turn": turn}}))
    print(json.dumps({"id": request["id"], "result": {"turn": turn}}), flush=True)
