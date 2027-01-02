"""Consume one normalized Wazuh 5 event or finding per line."""
import http.client
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

RULES = json.loads(Path(__file__).with_name("rules.json").read_text())


def field(event, name):
    if name in event:
        return event[name]
    for key in name.split("."):
        if not isinstance(event, dict):
            return None
        event = event.get(key)
    return event


def matches(event, selector, expected):
    name, _, operator = selector.partition("|")
    value = field(event, name)
    if isinstance(value, list):
        return any(matches({name: v}, selector, expected) for v in value)
    if isinstance(expected, list):
        return any(matches(event, selector, v) for v in expected)
    if not isinstance(value, str):
        return False
    if operator == "re":
        return bool(re.search(expected, value))
    if operator == "contains":
        return expected.casefold() in value.casefold()
    if operator:
        raise ValueError("unsupported selection")
    return value == expected


def request(host, method, path, headers, body=None):
    connection = http.client.HTTPSConnection(host, timeout=8)
    try:
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        if method == "GET" and response.status == 404:
            return None
        if not 200 <= response.status < 300:
            raise RuntimeError(f"HTTP status {response.status}")
        if method == "GET":
            return json.load(response)["data"]["attributes"]["last_analysis_stats"]
    finally:
        connection.close()


def dispatch(event, topic=None, keyfile=None, send=request):
    alerts = []
    if field(event, "rule.level") in ("high", "critical"):
        alerts.append((field(event, "rule.id"), field(event, "rule.title") or field(event, "rule.description")))
    elif not field(event, "rule.id"):
        for number, rule in RULES.items():
            if all(matches(event, k, v) for k, v in rule["selection"].items()):
                alerts.append((number, rule["title"]))
    if topic and alerts:
        url = urlsplit(topic)
        if url.scheme != "https" or not url.hostname or url.username or url.query or url.fragment:
            raise ValueError("expected an HTTPS topic URL")
        agent = field(event, "agent.name") or field(event, "host.name") or "unknown"
        for number, title in alerts:
            body = f"{agent} · rule {number} · {title}"[:500].encode()
            send(url.netloc, "POST", url.path, {"Title": "Wazuh alert", "Priority": "high"}, body)

    result = {"alerts": alerts}
    digest = field(event, "file.hash.sha256")
    if (keyfile and keyfile.is_file() and isinstance(digest, str)
            and re.fullmatch("[a-fA-F0-9]{64}", digest)
            and matches(event, "event.category", "file")
            and matches(event, "event.type", ["creation", "change"])):
        key = keyfile.read_text().strip()
        if not re.fullmatch("[a-fA-F0-9]{64}", key):
            raise ValueError("invalid VirusTotal credential")
        result["virustotal"] = send("www.virustotal.com", "GET", "/api/v3/files/" + digest, {"x-apikey": key})
    return result


if __name__ == "__main__":
    credentials = os.getenv("CREDENTIALS_DIRECTORY")
    keyfile = Path(credentials, "virustotal") if credentials else None
    for line in sys.stdin:
        print(json.dumps(dispatch(json.loads(line), os.getenv("NTFY_TOPIC"), keyfile)), flush=True)
