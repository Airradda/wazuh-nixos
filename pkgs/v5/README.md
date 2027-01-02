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

## Source builds

On x86_64 Linux, the manager and agent compile from the pinned Wazuh tree
with CMake. The dependency manifest pins upstream dependency pool archives
from src/deps.lock.mk, the HTTP helper revision from src/Makefile and the
5.0.0 indexer plugin templates. As in upstream's default build, these inputs
include precompiled third-party libraries, build tools and the eBPF helper.
The manifest currently targets amd64. Do not reuse those pins on ARM.

The installer takes scripts, runtime data, configuration and the embedded
Python environment from the verified archives. It replaces every ELF in
bin and active-response/bin and each Wazuh shared library with build outputs.
The manager engine installs as wazuh-manager-analysisd. The Python home
patch also applies to the installed framework. Native v5 code already reads
the target-specific home variables. Upstream privilege handling is retained.

The source check runs the Nix inventory parser tests. The package check
verifies the inventory and reload markers in the installed agent, exercises
both version commands and checks the bundled runtimes. It starts no services.
The v4 modules still require migration before deployment.
