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
