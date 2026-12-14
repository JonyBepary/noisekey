{
  description = "OpenSK-BLE Companion Hub (opensk-bled daemon + companion-bridge CLI + craft-libs desktop GUI + NixOS module)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs:
        let
          opensk-ble = pkgs.rustPlatform.buildRustPackage {
            pname = "opensk-ble";
            version = "0.1.0";
            src = ./.;
            cargoLock = {
              lockFile = ./Cargo.lock;
              allowBuiltinFetchGit = true;
            };
            cargoBuildFlags = [ "-p" "opensk-bled" "-p" "companion-bridge" "-p" "companion-gui" ];
            nativeBuildInputs = [ pkgs.pkg-config pkgs.makeWrapper ];
            buildInputs = [
              pkgs.dbus
              pkgs.udev
              pkgs.wayland
              pkgs.libxkbcommon
              pkgs.vulkan-loader
              pkgs.libGL
              pkgs.xorg.libX11
              pkgs.xorg.libXcursor
              pkgs.xorg.libXi
              pkgs.xorg.libXrandr
            ];
            postInstall = ''
              install -Dm644 deploy/org.opensk-ble.companion.policy \
                $out/share/polkit-1/actions/org.opensk-ble.companion.policy
              install -Dm644 deploy/opensk-ble-hub.desktop \
                $out/share/applications/opensk-ble-hub.desktop
              substituteInPlace $out/share/applications/opensk-ble-hub.desktop \
                --replace-fail "Exec=opensk-ble-hub" \
                               "Exec=$out/bin/opensk-ble-hub"
              wrapProgram $out/bin/opensk-ble-hub \
                --prefix LD_LIBRARY_PATH : "${pkgs.lib.makeLibraryPath [
                  pkgs.wayland
                  pkgs.libxkbcommon
                  pkgs.vulkan-loader
                  pkgs.libGL
                  pkgs.xorg.libX11
                ]}"
            '';
            doCheck = false;
            meta = with pkgs.lib; {
              description = "OpenSK-BLE Noise_XXhfs wireless passkey daemon, CLI, and craft-libs desktop Hub";
              license = licenses.asl20;
              platforms = platforms.linux;
            };
          };
        in
        {
          default = opensk-ble;
          opensk-ble = opensk-ble;
        });

      nixosModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.opensk-ble;
        in
        {
          options.services.opensk-ble = {
            enable = lib.mkEnableOption "OpenSK-BLE wireless FIDO2 passkey daemon (/dev/uhid + IPC + Polkit)";
            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.opensk-ble;
              description = "The opensk-ble package providing opensk-bled, companion-bridge, and opensk-ble-hub.";
            };
            idleReleaseSecs = lib.mkOption {
              type = lib.types.ints.unsigned;
              default = 20;
              description = "Release the BLE link after N idle seconds (0 keeps connection open).";
            };
          };

          config = lib.mkIf cfg.enable {
            hardware.bluetooth.enable = lib.mkDefault true;
            security.polkit.enable = lib.mkDefault true;

            environment.systemPackages = [
              cfg.package
              pkgs.polkit
              pkgs.libnotify
              pkgs.zenity
            ];

            # System-level udev rules granting rootless uaccess to /dev/uhid and OpenSK-BLE HID.
            services.udev.extraRules = builtins.readFile ./deploy/99-opensk-ble.rules;

            # User-level service running inside the desktop session ($XDG_RUNTIME_DIR/opensk-ble.sock).
            systemd.user.services.opensk-bled = {
              description = "OpenSK-BLE Local Daemon (/dev/uhid + Unix-socket IPC + Noise_XXhfs BLE)";
              wantedBy = [ "graphical-session.target" ];
              after = [ "graphical-session.target" "bluetooth.target" ];
              serviceConfig = {
                Type = "simple";
                ExecStart = "${cfg.package}/bin/opensk-bled --idle-release-secs ${toString cfg.idleReleaseSecs}";
                Restart = "on-failure";
                RestartSec = 3;
              };
            };
          };
        };
    };
}
