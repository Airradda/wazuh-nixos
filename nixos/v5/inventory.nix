{
  config,
  pkgs,
  lib,
  ...
}:
let
  dir = "/var/ossec/queue/syscollector";
  cpe = (import ../wazuh-agent/cpe-map.nix).build {
    inherit lib pkgs;
    packages = config.environment.systemPackages ++ [ config.boot.kernelPackages.kernel ];
  };
  map = pkgs.writeText "nix-cpe-map.json" (builtins.toJSON cpe);
in
{
  systemd.tmpfiles.rules = [ "d ${dir} 0750 wazuh wazuh -" ];
  systemd.services.wazuh-nix-inventory = {
    wantedBy = [ "multi-user.target" ];
    after = [
      "systemd-tmpfiles-setup.service"
      "nix-daemon.socket"
    ];
    before = [ "wazuh-modulesd.service" ];
    path = [ config.nix.package ];
    serviceConfig = {
      Type = "oneshot";
      User = "wazuh";
      Group = "wazuh";
      PrivateNetwork = true;
      PrivateTmp = true;
      ProtectSystem = "strict";
      ReadWritePaths = [ dir ];
      UMask = "0027";
    };
    script = ''
      cd ${dir}
      stage=$(mktemp -d .inventory.XXXXXXXX)
      export HOME="$PWD/$stage"
      trap 'rm -rf "$stage"' EXIT
      nix-store -qR /run/current-system > "$stage/nix-closure"
      test -s "$stage/nix-closure"
      install -m640 ${map} "$stage/nix-cpe-map"
      mv -f "$stage/nix-cpe-map" .
      mv -f "$stage/nix-closure" .
    '';
  };
  systemd.timers.wazuh-nix-inventory = {
    wantedBy = [ "timers.target" ];
    timerConfig.OnUnitActiveSec = "1h";
  };
  systemd.paths.wazuh-nix-inventory = {
    wantedBy = [ "multi-user.target" ];
    pathConfig.PathChanged = "/run/current-system";
  };
}
