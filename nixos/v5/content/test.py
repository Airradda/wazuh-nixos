"""Offline fixtures. No production endpoints or API keys."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock
from dispatch import dispatch


def check(event, *ids):
    result = dispatch(event)
    assert [a[0] for a in result["alerts"]] == list(ids), result


for kind in ("creation", "change", "deletion"):
    for path in ("/boot/EFI/Linux/test.efi", "/etc/nixos/host.nix", "/etc/ssh/sshd_config",
                 "/etc/sudoers.d/local", "/etc/wazuh-enrollment/key"):
        check({"event.type": [kind], "file.path": path}, "110100")
check({"event.type": "access", "file.path": "/etc/sudoers"})
check({"event.type": "change", "file.path": "/etc/sudoersbackup"})
for msg in ("NeedsLogin", "NeedsMachineAuth", "Key Expired"):
    check({"process": {"name": "tailscaled"}, "message": msg}, "110101")
check({"process.name": "other", "message": "NeedsLogin"})
check({"process.name": "systemd", "message": "sshd.service: Started"})
check({"process.name": "systemd", "message": "sshd.service: Failed with result 'exit-code'"}, "110102")

with TemporaryDirectory() as tmp:
    send = Mock()
    key = Path(tmp, "key")
    event = {"agent": {"name": "endpoint"}, "event": {"category": ["file"], "type": ["change"]},
             "file": {"path": "/etc/sudoers", "hash": {"sha256": "a" * 64}}, "message": "private"}
    dispatch(event, "https://example.invalid/topic", key, send)
    send.assert_called_once()
    assert send.call_args.args[-1].decode() == "endpoint · rule 110100 · Boot or privileged configuration changed"
    key.write_text("b" * 64)
    send.reset_mock()
    send.return_value = {"malicious": 0}
    result = dispatch(event, keyfile=key, send=send)
    send.assert_called_once_with("www.virustotal.com", "GET", "/api/v3/files/" + "a" * 64, {"x-apikey": "b" * 64})
    assert "b" * 64 not in json.dumps(result)
    send.reset_mock()
    event["file"]["hash"]["sha256"] = "../invalid"
    dispatch(event, keyfile=key, send=send)
    send.assert_not_called()
    for level in ("high", "critical"):
        check({"rule": {"level": level, "id": "uuid", "title": "Device offline"}}, "uuid")
    check({"rule": {"level": "medium", "id": "uuid"}})
print("Local detections and mocked delivery passed")
