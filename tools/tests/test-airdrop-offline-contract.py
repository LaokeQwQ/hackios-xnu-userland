#!/usr/bin/env python3
"""Check that AirDrop does not advertise an absent AWDL transport."""

from pathlib import Path


SOURCE = Path(__file__).resolve().parents[2] / "userland/src/inject/inject_sb26_airdrop.inc"
text = SOURCE.read_text(encoding="utf-8")


def function(name):
    marker = f"sb26_airdrop_{name}("
    start = text.index(marker)
    body = text.index("{", start)
    depth = 1
    end = body + 1
    while depth:
        depth += (text[end] == "{") - (text[end] == "}")
        end += 1
    return text[body:end]


available = function("is_available")
disabled = function("is_action_disabled")
assert 'if_nametoindex("awdl0") != 0' in available
assert 'if_nametoindex("awdl0") == 0' in disabled
assert "return YES;" not in available
assert "return NO;" not in disabled
print("AirDrop offline contract: absent awdl0 is unavailable and action-disabled")
