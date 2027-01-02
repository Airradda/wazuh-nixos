{ pkgs }:
let
  packages = import ../../../pkgs/v5 { inherit pkgs; };
  content = import ../../v5/content.nix { inherit pkgs; };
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
    ${pkgs.python3}/bin/python ${../../v5/agent-config.py} "$out/ossec.conf"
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
      content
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
    imports = [
      ../../v5/inventory.nix
      ./syslog.nix
    ];
    virtualisation.memorySize = 1024;
    environment.systemPackages = [ wazuh-agent ];
    systemd.tmpfiles.rules = [
      "d /var/ossec 0750 root wazuh -"
      "C /var/ossec/etc 0750 root wazuh - ${agentConfig}"
    ];
  };
  testScript = { nodes, ... }: ''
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
    endpoint.wait_for_unit("syslog.service")
    central.succeed("""echo '{"process.name":"tailscaled","message":"NeedsLogin"}' | wazuh-dispatch | grep 110101""")
    for transport in ("tcp", "udp"):
        central.succeed(f"logger --{transport} --server ${nodes.endpoint.networking.primaryIPAddress} --port 514 --tag unifi -- 'CEF:0|Ubiquiti|UniFi Network|10.6.101|512|Device Offline|8|UNIFIdeviceName=lab-{transport}'")
        endpoint.wait_until_succeeds(f"grep -F 'CEF:0|Ubiquiti|UniFi Network|10.6.101|512|Device Offline|8|UNIFIdeviceName=lab-{transport}' /var/log/unifi/unifi.log", timeout=40)
    endpoint.succeed("systemctl start wazuh-nix-inventory.service")
    inventory = "/var/ossec/queue/syscollector"
    endpoint.succeed(f'grep -Fx "$(readlink -f /run/current-system)" {inventory}/nix-closure')
    endpoint.succeed(f"grep -q openssl {inventory}/nix-cpe-map")
    endpoint.succeed(f'test "$(stat -c %U:%G:%a {inventory}/nix-closure)" = wazuh:wazuh:640')
    central.succeed("wazuh-manager-analysisd -V 2>&1 | grep -F 5.0.0")
    central.succeed("wazuh-manager-conf --skip-file-checks validate -f /etc/wazuh-manager/wazuh-manager.conf")
    central.succeed("test -s /run/wazuh-indexer/opensearch.yml")
    central.succeed("test -s /run/wazuh-dashboard/opensearch_dashboards.yml")
    central.succeed("""${dashboard}/node/bin/node -e 'const p=require("${dashboard}/plugins/wazuh/opensearch_dashboards.json"); if (!p.version.startsWith("5.0.0-")) process.exit(1)'""")
    central.succeed("test -x ${indexer}/engine/bin/wazuh-engine")
  '';
}
