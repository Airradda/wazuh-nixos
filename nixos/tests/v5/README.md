# Wazuh 5 VM lab

Run this from the repository root on Airradda-PC with the fork's locked
nixpkgs. The test uses x86_64 Linux, 5 GiB of guest RAM in total and the
NixOS test driver. It can fall back to QEMU software emulation without KVM.

```sh
nix build --impure --no-link --print-out-paths -L --expr '
  let pkgs = (builtins.getFlake (toString ./.)).inputs.nixpkgs.legacyPackages.x86_64-linux;
  in import ./nixos/tests/v5 { inherit pkgs; }'
```

The two disposable guests share VLAN 1. The test checks two-way reachability,
absence of an external IPv4 or IPv6 route and absence of Filebeat on PATH.
There are no host port forwards, production credentials or data mounts.

* **central** stages the manager, indexer and dashboard. It checks the manager
  version and configuration syntax, the indexer engine and configuration,
  and the dashboard plugin version with its bundled Node runtime.
* **endpoint** stages the patched agent and points it at
  `central:1517/wazuh-manager/`. It checks the version and runs the agent
  configuration test.

The driver shuts down both guests after testing. For interactive exploration,
build the same expression with `(import ./nixos/tests/v5 { inherit pkgs; }).driverInteractive`
as its result and run the output's `bin/nixos-test-driver` with `-s`.
Run `start_all()` at the Python prompt.

This is a boot and configuration test. It does not start the Wazuh services,
enroll the endpoint, create certificates, or test event delivery. The manager
validator skips external file checks until the lab has its own PKI.

## Step 4 fixtures

The endpoint collects journald and watches `/etc` and `/boot` with the two
systemd credential directories excluded. The Nix inventory unit publishes
`nix-closure` and `nix-cpe-map` in `/var/ossec/queue/syscollector` at boot,
hourly and on system changes. The VM checks the running system's store path,
file permissions and an OpenSSL CPE entry. The agent package contains the
parser for these files.

The endpoint also accepts TCP and UDP syslog on the private VLAN. Only
messages from the central guest go to `/var/log/unifi/unifi.log`, the path
read by the endpoint agent. This replaces the v4 manager listener in the lab.
No agentless SSH targets are configured.

The central guest includes `wazuh-dispatch`. It reads newline-delimited
normalized event or finding JSON and returns matching alerts and optional
VirusTotal statistics. Exercise it without network delivery inside central.

```sh
echo '{"agent":{"name":"endpoint"},"process":{"name":"tailscaled"},"message":"NeedsLogin"}' | wazuh-dispatch
```

The integration package contains the following content under `share/`.

* `rules/` contains Wazuh 5 detection documents. Tags retain the old IDs
  110100 (privileged file changes), 110101 (Tailscale reauthentication)
  and 110102 (service failures). The dispatcher evaluates the same selections
  on normalized events. Indexer-assigned finding IDs can differ.
* `unifi/` contains the [pinned lab integration](https://github.com/evangress/wazuh-unifi-decoder/tree/273e7c670e076a7fd1e706d4646d1d7fc3f8d1db/wazuh-5.0),
  its decoders, rules and draft loader. Device Offline replaces 100301.
  The build runs the upstream simulator and tooling tests offline.

Delivery is opt-in. The lab sets neither an HTTPS `NTFY_TOPIC` nor a systemd
`virustotal` credential. High and critical findings send a short summary
when a topic is configured. File creation and change events with a valid
SHA-256 digest can trigger a hash-only lookup when the credential is present.
The tests use mocks. The lab does not promote indexer content, attach a live
finding feed, contact external services or establish vulnerability coverage.

## Step 5 validation

Run on Airradda-PC from the fork root. Each check can also be selected
individually by replacing `builtins.attrValues checks` with, for example,
`checks.unifi`.

```sh
nix build --impure --no-link --keep-going --print-out-paths -L --expr '
  let pkgs = (builtins.getFlake (toString ./.)).inputs.nixpkgs.legacyPackages.x86_64-linux;
      checks = import ./nixos/tests/v5/validation.nix { inherit pkgs; };
  in builtins.attrValues checks'
```

* `inventory` runs the patched agent parser and manager version comparator
  on a fictional Nix package below, at and above a fixed version. It does
  not exercise live CTI feeds or end-to-end vulnerability detection.
* `notifications` checks the installed dispatcher against a loopback HTTPS
  receiver with a disposable certificate. A synthetic vulnerability finding
  tests reporting only. It cannot establish scanner or feed coverage.
* `unifi` loads the pinned decoder policy into the standalone engine tester,
  checks a Device Offline event against the rule selection in Python, and
  passes a constructed finding to the same HTTPS test. It does not exercise
  an indexer detector or send anything to the production ntfy topic.
* `dashboard` boots a separate indexer and dashboard pair with test-only PKI.
  It checks authenticated green status, denial of anonymous status access
  and rejection of an unrelated CA. It does not test a manager API session.
