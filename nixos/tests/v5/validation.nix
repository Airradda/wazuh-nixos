{ pkgs }:
let
  packages = import ../../../pkgs/v5 { inherit pkgs; };
  content = import ../../v5/content.nix { inherit pkgs; };
  tools = [
    pkgs.curl
    pkgs.openssl
    pkgs.python3
    content
  ];
  certificate = ''
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
      -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
      -addext 'subjectAltName=IP:127.0.0.1,DNS:localhost' \
      -keyout key.pem -out cert.pem
  '';
in
{
  inventory = import ./matcher.nix { inherit pkgs; };
  dashboard = import ./dashboard.nix { inherit pkgs; };
  notifications = pkgs.runCommand "wazuh-v5-notification-test" { nativeBuildInputs = tools; } ''
    ${certificate}
    python ${./notify.py}
    touch "$out"
  '';

  unifi = pkgs.runCommand "wazuh-v5-engine-test" { nativeBuildInputs = tools; } ''
    ${certificate}
    cp -r ${packages.wazuh-indexer}/share/wazuh-indexer/engine engine
    chmod -R u+w engine
    ulimit -s 8192
    bash engine/run_engine.sh >engine.log 2>&1 &
    pid=$!
    trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true' EXIT
    for i in {1..120}; do
      if [ -S engine/sockets/engine-api-http.sock ]; then break; fi
      if ! kill -0 "$pid"; then break; fi
      sleep 1
    done
    if ! PYTHONPATH=${content}/share/unifi python ${./engine.py}; then
      tail -n 40 engine.log engine/logs/wazuh-engine.log
      exit 1
    fi
    UNIFI_FINDING=finding.json python ${./notify.py}
    touch "$out"
  '';
}
