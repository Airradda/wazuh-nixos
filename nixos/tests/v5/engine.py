"""Run the pinned UniFi decoders through the Wazuh engine's test policy."""
import json
import subprocess
import uuid
from pathlib import Path
from unifi5 import read_content


def post(path, data):
    result = subprocess.run([
        "curl", "--silent", "--show-error", "--max-time", "30",
        "--unix-socket", "engine/sockets/engine-api-http.sock",
        "--json", "@-", "http://localhost" + path,
    ], input=json.dumps(data), text=True, capture_output=True, check=True)
    reply = json.loads(result.stdout)
    assert reply.get("status") == "OK", reply
    return reply


integration, decoders, rules = read_content()
for decoder in decoders:
    decoder["id"] = str(uuid.uuid4())
integration.update(id=str(uuid.uuid4()), decoders=[d["id"] for d in decoders], kvdbs=[])
policy = {
    "metadata": {"title": "test"}, "enabled": True,
    "root_decoder": decoders[0]["id"], "integrations": [integration["id"]],
    "filters": [], "enrichments": [], "outputs": [],
    "index_unclassified_events": False, "index_discarded_events": False,
}
resources = {"kvdbs": [], "decoders": decoders, "integrations": [integration],
             "filters": [], "outputs": []}
post("/content/validate/policy", {
    "space": "test", "load_in_tester": True,
    "full_policy": {"policy": policy, "resources": resources},
})
line = ("CEF:0|Ubiquiti|UniFi Network|10.6.101|512|Device Offline|8|"
        "UNIFIcategory=UniFi Devices UNIFIsite=Default UNIFIhost=Cloud Key+ "
        "UNIFIdeviceMac=02:00:00:00:00:03 UNIFIdeviceName=lab-tcp UNIFIdeviceModel=UCI "
        "UNIFIdeviceIp=192.0.2.5 UNIFIdeviceVersion=1.5.3 "
        "UNIFIreference=https://example.invalid/1 UNIFIutcTime=2026-09-14T11:16:25.953Z msg=lab-tcp went offline")
result = post("/logtest", {"event": line, "space": "test", "queue": 1,
                           "location": "/var/log/unifi/unifi.log"})["result"]
event = result["output"]
assert "unifi-ambiguous" not in event.get("tags", []), event
assert result.get("validation", {}).get("valid", True), result["validation"]
rule = rules["device-offline"]
assert rule["detection"]["condition"] == "selection"
for name, expected in rule["detection"]["selection"].items():
    value = event
    for part in name.split("."):
        value = value[part]
    assert expected == value, (name, expected, value)
print("Wazuh engine decoded Device Offline and matched the pinned rule selection")
Path("finding.json").write_text(json.dumps({
    "agent": {"name": "endpoint"},
    "rule": {"id": "device-offline", "level": rule["level"], "title": "UniFi device offline"},
}))
