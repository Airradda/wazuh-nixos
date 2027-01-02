"""Adapt the bundled v5 Linux template for an isolated NixOS endpoint."""
import sys
import xml.etree.ElementTree as ET

tree = ET.parse(sys.argv[1])
root = tree.getroot()
for item in root.findall("localfile"):
    if item.findtext("location") in ("/var/log/dpkg.log", "/var/log/apt/history.log"):
        root.remove(item)
journal = ET.SubElement(root, "localfile")
for key in ("location", "log_format"):
    ET.SubElement(journal, key).text = "journald"
unifi = ET.SubElement(root, "localfile")
ET.SubElement(unifi, "location").text = "/var/log/unifi/unifi.log"
ET.SubElement(unifi, "log_format").text = "syslog"
fim = root.find("syscheck")
for entry in fim.findall("directories"):
    fim.remove(entry)
ET.SubElement(fim, "directories").text = "/etc,/boot"
for path in ("/etc/credstore", "/etc/credstore.encrypted"):
    ET.SubElement(fim, "ignore").text = path
for section in (fim, root.find("wodle[@name='syscollector']")):
    for key, value in (("disabled", "no"), ("scan_on_start", "yes")):
        if section.find(key) is None:
            ET.SubElement(section, key)
        section.find(key).text = value
collector = root.find("wodle[@name='syscollector']")
collector.find("interval").text = "1h"
collector.find("packages").text = "yes"
tree.write(sys.argv[1], encoding="utf-8")
