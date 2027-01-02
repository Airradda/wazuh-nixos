# The endpoint doubles as the syslog collector. Only the other lab guest
# can send fixtures, and the original CEF payload reaches the agent intact.
{ nodes, ... }:
let
  sender = nodes.central.networking.primaryIPAddress;
in
{
  networking.firewall.interfaces.eth1 = {
    allowedTCPPorts = [ 514 ];
    allowedUDPPorts = [ 514 ];
  };
  systemd.tmpfiles.rules = [ "d /var/log/unifi 0750 root wazuh -" ];
  services.rsyslogd = {
    enable = true;
    defaultConfig = ''
      module(load="imtcp")
      module(load="imudp")
      template(name="cef" type="string" string="%msg:::drop-last-lf%\n")
      ruleset(name="unifi") {
        if $fromhost-ip == '${sender}' then {
          action(type="omfile" file="/var/log/unifi/unifi.log" template="cef"
                 fileGroup="wazuh" fileCreateMode="0640")
        }
        stop
      }
      input(type="imtcp" port="514" ruleset="unifi")
      input(type="imudp" port="514" ruleset="unifi")
    '';
  };
}
