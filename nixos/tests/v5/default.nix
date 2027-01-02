{ pkgs }:
let
  packages = import ../../../pkgs/v5 { inherit pkgs; };
  inherit (packages)
    wazuh-agent
    wazuh-manager
    wazuh-indexer
    wazuh-dashboard
    ;
  manager = "${wazuh-manager}/share/wazuh-manager";
  agent = "${wazuh-agent}/share/wazuh-agent";
  dashboard = "${wazuh-dashboard}/share/wazuh-dashboard";
  indexer = "${wazuh-indexer}/share/wazuh-indexer";
  agentConfig = pkgs.runCommand "wazuh-v5-lab-agent-config" { } ''
    cp -r ${agent}/etc "$out"
    chmod -R u+w "$out"
    substituteInPlace "$out/ossec.conf" \
      --replace-fail MANAGER_IP central:1517/wazuh-manager/ \
      --replace-fail "debian, debian7" nixos
  '';
in
pkgs.testers.runNixOSTest {
  name = "wazuh-5-lab";
  requiredFeatures.kvm = false;
  defaults = {
    virtualisation = {
      # Reserve eth0 for the test driver numbering without a host network backend.
      qemu.networkingOptions = pkgs.lib.mkForce [ "-device virtio-net-pci" ];
      vlans = [ 1 ];
    };
    users.groups.wazuh = { };
    users.users.wazuh = {
      isSystemUser = true;
      group = "wazuh";
    };
    # Only the static test VLAN needs an address.
    networking.dhcpcd.enable = pkgs.lib.mkForce false;
    networking.interfaces.eth0.useDHCP = pkgs.lib.mkForce false;
    networking.firewall.allowPing = true;
  };
  nodes.central = {
    virtualisation.memorySize = 4096;
    environment.systemPackages = [
      wazuh-manager
      wazuh-indexer
      wazuh-dashboard
    ];
    boot.kernel.sysctl."vm.max_map_count" = 262144;
    systemd.tmpfiles.rules = [
      "d /var/wazuh-manager 0750 wazuh wazuh -"
      "C /etc/wazuh-manager 0750 root wazuh - ${manager}/config"
      "C /run/wazuh-indexer 0750 root wazuh - ${indexer}/config"
      "C /run/wazuh-dashboard 0750 root wazuh - ${dashboard}/config"
    ];
  };
  nodes.endpoint = {
    virtualisation.memorySize = 1024;
    environment.systemPackages = [ wazuh-agent ];
    systemd.tmpfiles.rules = [
      "d /var/ossec 0750 wazuh wazuh -"
      "C /var/ossec/etc 0750 root wazuh - ${agentConfig}"
    ];
  };
  testScript = ''
    start_all()
    for guest in (central, endpoint):
        guest.wait_for_unit("multi-user.target", timeout=600)
        guest.fail("command -v filebeat")
        guest.fail("ip route get 192.0.2.1")
        guest.fail("ip -6 route get 2001:db8:ffff::1")
    endpoint.succeed("ping -c 1 central")
    central.succeed("ping -c 1 endpoint")
    endpoint.fail("command -v wazuh-manager-analysisd")
    central.fail("command -v wazuh-agentd")
    endpoint.succeed("wazuh-agentd -V 2>&1 | grep -F 5.0.0")
    endpoint.succeed("wazuh-agentd -t")
    central.succeed("wazuh-manager-analysisd -V 2>&1 | grep -F 5.0.0")
    central.succeed("wazuh-manager-conf --skip-file-checks validate -f /etc/wazuh-manager/wazuh-manager.conf")
    central.succeed("test -s /run/wazuh-indexer/opensearch.yml")
    central.succeed("test -s /run/wazuh-dashboard/opensearch_dashboards.yml")
    central.succeed("""${dashboard}/node/bin/node -e 'const p=require("${dashboard}/plugins/wazuh/opensearch_dashboards.json"); if (!p.version.startsWith("5.0.0-")) process.exit(1)'""")
    central.succeed("test -x ${indexer}/engine/bin/wazuh-engine")
  '';
}
