{ pkgs }:
let
  pins = builtins.fromJSON (builtins.readFile ../../../pkgs/v5/dependencies.json);
  archive = name: pkgs.fetchurl (pins.${name} // { name = name + ".tar.gz"; });
  source = import ../../../pkgs/v5/source-check.nix { inherit pkgs; };
in
pkgs.stdenv.mkDerivation {
  pname = "wazuh-v5-inventory-version-check";
  inherit (source) version src patches patchFlags;
  buildInputs = [ pkgs.nlohmann_json ];
  dontConfigure = true;
  buildPhase = ''
    cd src
    tar xzf ${archive "cJSON"}
    tar xzf ${archive "rocksdb"}
    scanner=wazuh_modules/vulnerability_scanner
    matcher=$scanner/src/scanOrchestrator/versionMatcher
    $CXX -std=c++20 -O1 -IcJSON -Irocksdb/include -pthread -Idata_provider/src -Ishared_modules/common \
      -Ishared_modules/utils -I$scanner/include -I$matcher \
      -I${pkgs.nlohmann_json}/include/nlohmann \
      ${./matcher.cpp} "$matcher"/*.cpp -o check
    ./check
  '';
  installPhase = "touch $out";
}
