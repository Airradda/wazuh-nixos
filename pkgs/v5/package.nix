{
  native,
  pname,
  version,
  src,
  lib,
  stdenv,
  dpkg,
  autoPatchelfHook,
  makeWrapper,
  python3,
  zlib,
  openssl,
  jdk25_headless,
  bash,
  coreutils,
  gnugrep,
  gnused,
  findutils,
  util-linux,
  libxcrypt-legacy,
  libffi,
  bzip2,
  xz,
  ncurses,
  readline,
  sqlite,
  gdbm,
  expat,
  libuuid,
  systemd,
  libcap,
  elfutils,
  libpcap,
}:
let
  manager = pname == "wazuh-manager";
  indexer = pname == "wazuh-indexer";
  dashboard = pname == "wazuh-dashboard";
  home =
    if manager then
      "var/wazuh-manager"
    else if dashboard || indexer then
      "usr/share/${pname}"
    else
      "var/ossec";
  program =
    if manager then
      "wazuh-manager-analysisd"
    else if indexer then
      "opensearch"
    else if dashboard then
      "opensearch-dashboards"
    else
      "wazuh-agentd";
  path = lib.makeBinPath [
    bash
    coreutils
    gnugrep
    gnused
    findutils
    util-linux
  ];
in
stdenv.mkDerivation {
  inherit pname version src;
  nativeBuildInputs = [
    dpkg
    autoPatchelfHook
    makeWrapper
    python3
  ];
  buildInputs = [
    stdenv.cc.cc.lib
    zlib
    openssl
  ]
  ++ lib.optionals (!dashboard && !indexer) [
    libxcrypt-legacy
    libffi
    bzip2
    xz
    ncurses
    readline
    sqlite
    gdbm
    expat
    libuuid
    systemd
    libcap
    elfutils
    libpcap
  ];
  unpackPhase = "dpkg-deb -x $src unpacked";
  dontBuild = true;
  dontStrip = true;
  installPhase = ''
    runHook preInstall
    root=$out/share/${pname}
    mkdir -p $out/bin $out/share
    mv unpacked/${home} "$root"
    chmod -R u+w "$root"
  ''
  + lib.optionalString (dashboard || indexer || manager) ''
    rm -rf "$root/config"
    mv unpacked/etc/${pname} "$root/config"
  ''
  + (
    if indexer then
      ''
        rm -rf "$root/jdk"
        rm "$root/config/wazuh-indexer-security/internal_users.yml"
        makeWrapper "$root/bin/opensearch" "$out/bin/wazuh-indexer" \
          --set OPENSEARCH_HOME "$root" --set OPENSEARCH_JAVA_HOME ${jdk25_headless} \
          --set-default OPENSEARCH_PATH_CONF /run/wazuh-indexer --prefix PATH : ${path}
        makeWrapper "$root/plugins/wazuh-indexer-security/tools/securityadmin.sh" \
          "$out/bin/wazuh-indexer-securityadmin" --set JAVA_HOME ${jdk25_headless} --prefix PATH : ${path}
      ''
    else if dashboard then
      ''
        # v5 has a fallback agent and a per-host agent. Harden the fallback here,
        # then let the shared audit patch the remaining default and verify both.
        client="$root/plugins/wazuhCore/server/services/server-api-client.js"
        sed -i "0,/rejectUnauthorized: false/s//rejectUnauthorized: true/" "$client"
        substituteInPlace "$client" --replace-fail "agentOptions.rejectUnauthorized = true;" ""
        python3 ${../wazuh-dashboard/verify-manager-tls.py} "$root/plugins"
        makeWrapper "$root/bin/opensearch-dashboards" "$out/bin/wazuh-dashboard" \
          --set-default OSD_PATH_CONF /run/wazuh-dashboard --prefix PATH : ${path}
      ''
    else
      ''
        ${lib.optionalString manager ''
          patch -d "$root/framework/python/lib/python3.12/site-packages" -p2 < ${./python-home.patch}
        ''}
        # Keep the distribution's scripts, interpreter, data and configuration.
        # Require each native daemon and Wazuh library to come from the build.
        for exe in "$root"/bin/* "$root"/active-response/bin/*; do
          test -f "$exe" || continue
          if isELF "$exe"; then
            install -m755 "${native}/bin/$(basename "$exe")" "$exe"
          fi
        done
        for so in "$root"/lib/*.so; do
          install -m755 "${native}/lib/$(basename "$so")" "$so"
        done
        ${lib.optionalString (!manager) ''
          install -m644 ${native}/lib/modern.bpf.o "$root/lib/modern.bpf.o"
        ''}
        rm "$root/lib/libgcc_s.so.1" "$root/lib/libstdc++.so.6"
        for exe in "$root"/bin/*; do
          makeWrapper "$exe" "$out/bin/$(basename "$exe")" \
            --set-default ${
              if manager then "WAZUH_MANAGER_HOME /var/wazuh-manager" else "WAZUH_AGENT_HOME /var/ossec"
            } \
            --prefix PATH : ${path}
        done
      ''
  )
  + ''
    test -x "$root/bin/${program}"
    runHook postInstall
  '';
  meta.platforms = [
    "x86_64-linux"
    "aarch64-linux"
  ];
}
