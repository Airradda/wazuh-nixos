# Wazuh 5 development packages

Build from the repository root with its locked nixpkgs. The standalone set
contains the manager, agent, indexer and dashboard. The v4 flake outputs and
modules remain unchanged. There is no Filebeat dependency in this set.

```sh
nix build --impure --no-link --print-out-paths --expr '
  let pkgs = (builtins.getFlake (toString ./.)).inputs.nixpkgs.legacyPackages.x86_64-linux;
  in builtins.attrValues (import ./pkgs/v5 { inherit pkgs; })'
nix build --impure --no-link -L --expr '
  let pkgs = (builtins.getFlake (toString ./.)).inputs.nixpkgs.legacyPackages.x86_64-linux;
  in import ./pkgs/v5/check.nix { inherit pkgs; }'
```

The derivations extract [official 5.0.0 archives](https://documentation.wazuh.com/current/installation-guide/packages-list.html)
without executing Debian maintainer scripts. SHA-512 pins come from
`https://packages.wazuh.com/production/5.x/checksums/wazuh/5.0.0/<filename>.sha512`.
The upstream v5.0.0 tags resolve to these commits.

| Repository | Commit |
| --- | --- |
| wazuh/wazuh | d474bba8f861e9f290fb032625ef4ad96898525a |
| wazuh/wazuh-indexer | a85604f7bb1e4cb0402e8c1d58b527a59f7e31b4 |
| wazuh/wazuh-dashboard | cc3850688d8d0672c578e4a8cab30c2236c2a278 |

The manager and agent wrappers default to the upstream mutable homes
`/var/wazuh-manager` and `/var/ossec`. The caller must provision runtime
state, users, configuration and certificates. The v5 manager also expects
`/etc/wazuh-manager`. The packages do not create those directories.

## Remaining source work

The manager and agent use upstream binaries. The Python home patch is applied
to the packaged framework. The native code already prefers WAZUH_MANAGER_HOME
and WAZUH_AGENT_HOME. The source check applies the lock, inventory and reload
patches and compiles the inventory parser and tests separately. Those three
patches are not compiled into the distributed agent. A full source build needs
the v5 dependency set from src/deps.lock.mk and a review of privilege handling
before using systemd-managed identities. Do not deploy these packages with
the v4 modules.
