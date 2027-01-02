{ pkgs }:
let
  version = "5.0.0";
  arch =
    {
      x86_64-linux = "amd64";
      aarch64-linux = "arm64";
    }
    .${pkgs.stdenv.hostPlatform.system};
  hashes = builtins.fromJSON (builtins.readFile ./hashes.json);
  package =
    pname:
    let
      name = "${pname}_${version}_${arch}.deb";
    in
    pkgs.callPackage ./package.nix {
      inherit pname version;
      native =
        if
          builtins.elem pname [
            "wazuh-manager"
            "wazuh-agent"
          ]
        then
          assert pkgs.stdenv.hostPlatform.system == "x86_64-linux";
          import ./native.nix {
            inherit pkgs;
            target = pkgs.lib.removePrefix "wazuh-" pname;
          }
        else
          null;
      src = pkgs.fetchurl {
        url = "https://packages.wazuh.com/production/5.x/apt/pool/main/w/${pname}/${name}";
        hash = hashes.${name};
      };
    };
in
pkgs.lib.genAttrs [ "wazuh-manager" "wazuh-agent" "wazuh-indexer" "wazuh-dashboard" ] package
