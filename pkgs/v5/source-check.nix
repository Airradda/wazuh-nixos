{ pkgs }:
pkgs.stdenv.mkDerivation {
  pname = "wazuh-source-check";
  version = "5.0.0";
  src = pkgs.fetchzip {
    url = "https://codeload.github.com/wazuh/wazuh/tar.gz/d474bba8f861e9f290fb032625ef4ad96898525a";
    extension = "tar.gz";
    hash = "sha256-nyk++1h+zGflDJqN+B9HKSyuC1G6s678d5fQvzZtZ+I=";
  };
  patches = [
    ./patches/05-fix-active-response-lock-mode.patch
    ./patches/06-inventory.patch
    ./patches/11-request-reload-through-a-file.patch
    ./python-home.patch
  ];
  patchFlags = [
    "-p1"
    "--fuzz=0"
  ];
  buildInputs = [
    pkgs.gtest
    pkgs.nlohmann_json
  ];
  dontConfigure = true;
  buildPhase = ''
    cd src/data_provider
    # Isolate the Nix tests from upstream RPM and dpkg fixtures.
    cat > inventory.cpp <<'CPP'
    #include <gtest/gtest.h>
    #include "packages/packageLinuxNixParserHelper.h"
    #include <cstdio>
    #include <fstream>
    using SysInfoPackagesLinuxHelperTest = testing::Test;
    CPP
    sed -n '/^TEST_F(SysInfoPackagesLinuxHelperTest, parseNixStorePathPlainPackage)/,$p' \
      tests/sysInfoPackagesLinuxHelper/sysInfoPackagesLinuxHelper_test.cpp >> inventory.cpp
    $CXX -std=c++17 -Isrc -I${pkgs.nlohmann_json}/include/nlohmann \
      inventory.cpp src/packages/packageLinuxParserNix.cpp -lgtest_main -lgtest -pthread -o inventory
    ./inventory --gtest_fail_if_no_test_linked
  '';
  installPhase = "touch $out";
}
