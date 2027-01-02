{ pkgs }:
let
  packages = import ./. { inherit pkgs; };
  sourceCheck = import ./source-check.nix { inherit pkgs; };
in
pkgs.runCommand "wazuh-5-package-check" { } ''
  test -e ${sourceCheck}
  agent=${packages.wazuh-agent}/share/wazuh-agent
  grep -aFq WAZUH_RELOAD_REQUEST "$agent/bin/wazuh-agentd"
  grep -aFq queue/syscollector/nix-closure "$agent/lib/libsysinfo.so"
  grep -Fq WAZUH_MANAGER_HOME ${packages.wazuh-manager}/share/wazuh-manager/framework/python/lib/python3.12/site-packages/wazuh/core/common.py
  export WAZUH_AGENT_HOME=$TMPDIR/agent WAZUH_MANAGER_HOME=$TMPDIR/manager
  mkdir "$WAZUH_AGENT_HOME" "$WAZUH_MANAGER_HOME"
  mkdir "$WAZUH_AGENT_HOME/etc"
  cp ${packages.wazuh-agent}/share/wazuh-agent/etc/*internal_options.conf "$WAZUH_AGENT_HOME/etc/"
  echo "<ossec_config></ossec_config>" > "$WAZUH_AGENT_HOME/etc/ossec.conf"
  ln -s ${packages.wazuh-manager}/share/wazuh-manager/config "$WAZUH_MANAGER_HOME/etc"
  ${packages.wazuh-agent}/bin/wazuh-agentd -V 2>&1 | tee /dev/stderr | grep -F '5.0.0'
  ${packages.wazuh-manager}/bin/wazuh-manager-analysisd -V 2>&1 | tee /dev/stderr | grep -F '5.0.0'
  ${packages.wazuh-manager}/share/wazuh-manager/framework/python/bin/python3.12 -c 'import ssl, sqlite3, _crypt'
  dashboard=${packages.wazuh-dashboard}/share/wazuh-dashboard
  "$dashboard/node/bin/node" --check "$dashboard/plugins/wazuhCore/server/services/server-api-client.js"
  indexer=${packages.wazuh-indexer}/share/wazuh-indexer
  test ! -e "$indexer/config/wazuh-indexer-security/internal_users.yml"
  test -x "$indexer/plugins/wazuh-indexer-security/tools/securityadmin.sh"
  test -x "$indexer/engine/bin/wazuh-engine"
  touch "$out"
''
