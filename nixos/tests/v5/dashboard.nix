{ pkgs }:
let
  packages = import ../../../pkgs/v5 { inherit pkgs; };
  pki = import ../common/pki.nix { inherit pkgs; };
  fixture = import ../indexer/fixture.nix { inherit pkgs pki; };
in
pkgs.testers.runNixOSTest {
  name = "wazuh-v5-dashboard-access";
  requiredFeatures.kvm = false;
  defaults = {
    virtualisation.qemu.networkingOptions = pkgs.lib.mkForce [ "-device virtio-net-pci" ];
    networking.dhcpcd.enable = pkgs.lib.mkForce false;
    networking.interfaces.eth0.useDHCP = pkgs.lib.mkForce false;
  };
  nodes.indexer = {
    imports = [ fixture.module ];
    services.wazuh-indexer.package = packages.wazuh-indexer;
    systemd.services.wazuh-indexer.environment.OPENSEARCH_JAVA_OPTS = "-XX:TieredStopAtLevel=1";
    systemd.services.wazuh-indexer-security.environment.JAVA_TOOL_OPTIONS = "-XX:TieredStopAtLevel=1";
    virtualisation.memorySize = pkgs.lib.mkForce 4096;
    systemd.services.wazuh-indexer-security.serviceConfig.TimeoutStartSec = pkgs.lib.mkForce 1800;
  };
  nodes.dashboard = {
    imports = [ ../../wazuh-dashboard ];
    virtualisation.memorySize = 3072;
    virtualisation.cores = 2;
    environment.systemPackages = [
      pkgs.curl
      pkgs.jq
    ];
    services.wazuh-dashboard = {
      enable = true;
      package = packages.wazuh-dashboard;
      tls = {
        certificate = pki.dashboard.cert;
        key = pki.dashboard.key;
      };
      indexer = {
        hosts = [ "https://indexer:9200" ];
        ca = pki.ca;
        usernameFile = "${fixture.secrets}/kibanaserver";
        passwordFile = "${fixture.secrets}/password";
      };
      managers = [
        {
          url = "https://server";
          ca = pki.ca;
          usernameFile = "${fixture.secrets}/admin";
          passwordFile = "${fixture.secrets}/password";
        }
      ];
    };
    # Keep the UI offline until its backing indexer has initialized.
    systemd.services.wazuh-dashboard.wantedBy = pkgs.lib.mkForce [ ];
  };
  testScript = ''
    start_all()
    indexer.wait_for_unit("wazuh-indexer-security.service", timeout=1900)
    dashboard.wait_for_unit("multi-user.target", timeout=600)
    dashboard.succeed("systemctl start wazuh-dashboard")
    url = "https://dashboard:5601/api/status"
    curl = "curl --resolve dashboard:5601:127.0.0.1 --silent --show-error --max-time 60 "
    trusted = curl + "--cacert ${pki.ca} "
    dashboard.wait_until_succeeds(
        trusted + "--fail -u 'admin:Test-password-42!' " + url +
        """ | jq -e '.status.overall.state == "green"'""", timeout=1600)
    dashboard.fail(curl + "--cacert ${pki.wrongCa} " + url)
    code = dashboard.succeed(trusted + "-o /dev/null -w '%{http_code}' " + url)
    assert code.strip() in ("401", "302"), code
  '';
}
