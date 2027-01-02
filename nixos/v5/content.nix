{ pkgs }:
let
  unifi = pkgs.fetchzip {
    url = "https://codeload.github.com/evangress/wazuh-unifi-decoder/tar.gz/273e7c670e076a7fd1e706d4646d1d7fc3f8d1db";
    extension = "tar.gz";
    hash = "sha256-6KtY5JsAUKm2no7ZkoIfmvO8Q4CAjqAVS23bfxiDiWs=";
  };
  pins = builtins.fromJSON (builtins.readFile ../../pkgs/v5/dependencies.json);
  plugins = pkgs.fetchurl (pins.plugins // { name = "plugins.tar.gz"; });
  rules = builtins.fromJSON (builtins.readFile ./content/rules.json);
  documents = pkgs.lib.mapAttrs (id: rule: {
    metadata = {
      inherit (rule) title;
      description = rule.title;
      author = "Airradda";
    };
    enabled = true;
    status = "experimental";
    level = "high";
    logsource = {
      product = "linux";
      category = "system-activity";
    };
    detection = {
      inherit (rule) selection;
      condition = "selection";
    };
    tags = [ "airradda.${id}" ];
  }) rules;
in
pkgs.runCommand "wazuh-v5-integrations" { nativeBuildInputs = [ pkgs.python3 ]; } ''
  export PYTHONDONTWRITEBYTECODE=1
  python ${./content}/test.py
  fields="$PWD/fields.csv"
  tar xzOf ${plugins} wazuh-indexer-plugins-5.0.0/wcs/stateless/events/main/docs/fields.csv > "$fields"
  cd ${unifi}/wazuh-5.0
  python tests/offline_check.py --schema "$fields"
  python -m unittest discover -s tests -p test_tools.py
  mkdir -p $out/{bin,share/rules}
  ln -s ${unifi}/wazuh-5.0 $out/share/unifi
  ln -s ${unifi}/wazuh-5.0/integration $out/share/integration
  cp ${./content}/{dispatch.py,rules.json} $out/share/
  ${pkgs.lib.concatStringsSep "\n" (
    pkgs.lib.mapAttrsToList (
      id: doc: "cp ${pkgs.writeText "rule-${id}.json" (builtins.toJSON doc)} $out/share/rules/${id}.json"
    ) documents
  )}
  cat >$out/bin/wazuh-dispatch <<SCRIPT
  #!${pkgs.runtimeShell}
  exec ${pkgs.python3}/bin/python "$out/share/dispatch.py"
  SCRIPT
  chmod +x $out/bin/wazuh-dispatch
''
