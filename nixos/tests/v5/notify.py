"""Exercise the installed dispatcher over verified, loopback-only HTTPS."""
import http.server
import json
import os
import ssl
import subprocess
import threading
from pathlib import Path

received = []


class Receiver(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        received.append((self.path, self.headers["Priority"],
                         self.rfile.read(int(self.headers["Content-Length"])).decode()))
        self.send_response(200)
        self.end_headers()


def deliver(events):
    process = subprocess.run(
        ["wazuh-dispatch"], input="".join(json.dumps(e) + "\n" for e in events),
        text=True, stdout=subprocess.PIPE, timeout=30, check=True,
    )
    return [json.loads(line) for line in process.stdout.splitlines()]


with http.server.HTTPServer(("127.0.0.1", 0), Receiver) as server:
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("cert.pem", "key.pem")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    os.environ["NTFY_TOPIC"] = f"https://127.0.0.1:{server.server_port}/lab"
    os.environ["SSL_CERT_FILE"] = str(Path("cert.pem").resolve())
    os.environ["NIX_SSL_CERT_FILE"] = os.environ["SSL_CERT_FILE"]
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        finding = {
            "agent": {"name": "endpoint"},
            "rule": {"id": "lab-vulnerability", "level": "critical",
                     "title": "Synthetic vulnerability finding"},
            "vulnerability": {"id": "LAB-0001"},
            "message": "private detail",
        }
        events = [finding, {"rule": {"id": "quiet", "level": "medium"}},
                  {"process.name": "systemd", "agent.name": "endpoint",
                   "message": "sshd.service: Failed with result 'exit-code'"}]
        expected = [
            ("/lab", "high", "endpoint · rule lab-vulnerability · Synthetic vulnerability finding"),
            ("/lab", "high", "endpoint · rule 110102 · Monitored system service failed"),
        ]
        if os.getenv("UNIFI_FINDING"):
            events.append(json.loads(Path(os.environ["UNIFI_FINDING"]).read_text()))
            expected.append(("/lab", "high", "endpoint · rule device-offline · UniFi device offline"))
        results = deliver(events)
        assert len(results) == len(events) and results[1]["alerts"] == []
        assert received == expected, received
        print(f"Verified {len(received)} HTTPS deliveries and medium severity suppression")
    finally:
        server.shutdown()
        worker.join()
