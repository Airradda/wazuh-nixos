{ pkgs, target }:
let
  inherit (pkgs) lib;
  check = import ./source-check.nix { inherit pkgs; };
  pins = builtins.fromJSON (builtins.readFile ./dependencies.json);
  deps = lib.mapAttrs (name: pin: pkgs.fetchurl (pin // { name = name + ".tar.gz"; })) pins;
  agent = target == "agent";
  common = lib.splitString " " "googletest benchmark cpp-httplib cJSON openssl zlib sqlite libyaml curl libpcre2 nlohmann flatbuffers bzip2 zstd jwt-cpp rapidjson audit-userspace procps";
  extra = lib.splitString " " "libbpf-bootstrap libdb popt lua rpm dbus";
  names =
    if agent then
      common ++ extra
    else
      lib.subtractLists (
        extra
        ++ [
          "plugins"
          "http-request"
        ]
      ) (builtins.attrNames deps);
in
pkgs.stdenv.mkDerivation {
  pname = "wazuh-${target}-native";
  inherit (check)
    version
    src
    patches
    patchFlags
    ;
  nativeBuildInputs = with pkgs; [
    cmake
    pkg-config
    perl
    python3
    autoconf
    automake
    libtool
    which
    patchelf
    gawk
    bison
    flex
    gettext
    git
  ];
  buildInputs = with pkgs; [
    zlib
    libxcrypt
    libcap
  ];
  dontUseCmakeConfigure = true;
  configurePhase = ''
    cd src
    ${lib.concatMapStringsSep "\n" (name: "tar xzf ${deps.${name}} -C external") names}
    mkdir -p shared_modules/http-request external/{indexer-plugins,wcs-flat-files}
    tar xzf ${deps.http-request} --strip-components=1 -C shared_modules/http-request
    tar xzf ${deps.plugins}
    cp wazuh-indexer-plugins-*/plugins/setup/src/main/resources/templates/{states,streams}/*.json external/indexer-plugins/
    cp wazuh-indexer-plugins-*/wcs/stateless/events/main/docs/wcs_flat.yml external/wcs-flat-files/
    for tool in external/flatbuffers/build/flatc external/protobuf/build/protoc; do
      if test -f "$tool"; then
        patchelf --set-interpreter "$(cat $NIX_CC/nix-support/dynamic-linker)" --set-rpath "${
          lib.makeLibraryPath [
            pkgs.stdenv.cc.cc.lib
            pkgs.zlib
          ]
        }" "$tool"
      fi
    done
    # Keep peak memory bounded for the template-heavy engine translation units.
    sed -i "s/-O3/-O1/g" CMakeLists.txt
    export CMAKE_POLICY_VERSION_MINIMUM=3.5
    cmake -S . -B build -DTARGET=${target} -DCMAKE_BUILD_TYPE=Release -DINOTIFY_ENABLED=ON -DCMAKE_C_FLAGS_RELEASE=-O1
  '';
  buildPhase = "cmake --build build -j5";
  installPhase = ''
    mkdir -p $out/bin $out/lib
    cp -a build/bin/* $out/bin/
    cp -a build/lib/*.so* $out/lib/
    # The final package resolves all libraries after staging the runtime files.
    ${lib.optionalString (!agent) ''
      install -m755 build/engine/wazuh-engine $out/bin/wazuh-manager-analysisd
    ''}
    ${lib.optionalString agent "cp external/libbpf-bootstrap/build/{modern.bpf.o,libbpf/libbpf.so} $out/lib/"}
    for elf in $out/bin/* $out/lib/*.so*; do
      if isELF "$elf" && ! test -L "$elf"; then patchelf --remove-rpath "$elf"; fi
    done
  '';
}
