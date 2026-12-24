{
  lib,
  python3,
  stdenvNoCC,
}:

stdenvNoCC.mkDerivation {
  pname = "nzbio";
  version = "1.1.0";
  src = ./.;

  dontBuild = true;

  installPhase = ''
        runHook preInstall
        mkdir -p "$out/lib/python" "$out/bin"
        cp -r nzbio "$out/lib/python/"

        cat > "$out/bin/nzbio" <<EOF
    #!${stdenvNoCC.shell}
    export PYTHONPATH="$out/lib/python"
    export PYTHONDONTWRITEBYTECODE=1
    exec ${python3}/bin/python3 -s -m nzbio "\$@"
    EOF
        chmod 0755 "$out/bin/nzbio"
        runHook postInstall
  '';

  meta = {
    description = "NZBio — Fast native Usenet (Newznab + NNTP) addon for Stremio v5 & Nuvio";
    mainProgram = "nzbio";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
  };
}
