{
  description = "jit-auth — temporary authenticated development shells";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f (import nixpkgs { inherit system; }));
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          src = pkgs.lib.cleanSource ./.;
          jit-auth = pkgs.rustPlatform.buildRustPackage {
            pname = "jit-auth";
            version = "0.1.0";
            inherit src;
            cargoLock.lockFile = ./Cargo.lock;
            postInstall = ''
              for cmd in init add rm ls set get reencrypt; do
                ln -s "$out/bin/fido2-keyring" "$out/bin/fido2-keyring-$cmd"
              done
            '';
            doCheck = true;
            # Integration tests use fake `bw` / `fido2-keyring-get` / wrapped
            # tool scripts and a local fake OpenBao HTTP server.
            nativeCheckInputs = [
              pkgs.bash
              pkgs.coreutils
              pkgs.jq
            ];
            # reqwest uses rustls-tls; no OpenSSL/pkg-config dependency.
            meta = with pkgs.lib; {
              description = "Temporary authenticated development shells backed by Bitwarden and OpenBao";
              license = licenses.mit;
              platforms = platforms.linux;
              mainProgram = "jit-auth";
            };
          };
        in
        {
          inherit jit-auth;
          default = jit-auth;
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            clippy
            rustfmt
            rust-analyzer
            jq
            curl
            openbao
            bitwarden-cli
          ];
          RUST_BACKTRACE = "1";
        };
      });

      checks = forAllSystems (
        pkgs:
        let
          jit-auth = self.packages.${pkgs.stdenv.hostPlatform.system}.jit-auth;
        in
        {
          inherit jit-auth;
          vm-integration = import ./nix/tests/vm-integration.nix { inherit pkgs jit-auth; };
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt-rfc-style);

      homeManagerModules.default = import ./nix/hm-module.nix;
    };
}
