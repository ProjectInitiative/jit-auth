# Nix integration and migration from `~/dotfiles/modules/home/security/bitwarden`

`jit-auth` ships a flake package, a Home Manager module, and a CI workflow.
The Home Manager module generates `$XDG_CONFIG_HOME/jit-auth/config.toml`
from typed options matching `docs/SPEC.md` §3 and installs the binary plus
one `<app>-auth` symlink per configured app.

`fido2-keyring` stays decoupled: `keyring_get_bin` is only a command name or
path resolved at runtime. The module never imports, enables, or embeds the
keyring helper; keep `~/dotfiles/modules/home/security/fido2-keyring` (or any
other provider of `fido2-keyring-get`) separate.

## Add the flake input and module

In the dotfiles flake, add `jit-auth` as an input and expose the Home Manager
module alongside the existing modules:

```nix
{
  inputs.jit-auth.url = "path:../jit-auth"; # or a git URL once published

  outputs = { nixpkgs, home-manager, jit-auth, ... }: {
    homeConfigurations.kylepzak = home-manager.lib.homeManagerConfiguration {
      # ...
      modules = [
        jit-auth.homeManagerModules.default
        ./modules/home/security/bitwarden
      ];
    };
  };
}
```

If the dotfiles use a `namespace` helper, import the module from that
namespace's module list and pass `package` explicitly (see below); the module
itself defines `programs.jit-auth` and does not assume a dotfiles namespace.

## Drop-in migration from the old bitwarden module

The existing `modules/home/security/bitwarden/default.nix` currently:

1. overrides `pkgs.${namespace}.jit-auth` with `k8sBitwardenItem`, `k8sSource`,
   `k8sBaoPath`, `rclone*`, `sops*`, `bao*`, and keyring parameters;
2. adds that derivation to `home.packages`;
3. relies on the derivation to generate `auth` and the `<app>-auth` wrappers
   from `auth-fragments/*.sh`.

For the Rust binary, replace those three pieces as follows.

### 1. Remove the old derivation override and package entry

Delete the `jitAuth = pkgs.${namespace}.jit-auth.override { ... };` binding and
remove `jitAuth` from `home.packages`. Keep the one-shot helpers and their
packages in this module:

- `pkgs.rbw`, `pkgs.pinentry-curses`, `pkgs.bitwarden-cli`
- `bw-unlock`, `bw-lock`, `bw-grab`, `bw-run`
- `rclone-load`, `argocd-login`, `helm-registry-login`

Those one-shot helpers are explicitly out of scope for `jit-auth` (see
`docs/SPEC.md` §1).

### 2. Enable `programs.jit-auth` and map the existing options

Add the following to the bitwarden module's `config` (or to a new
`modules/home/security/jit-auth.nix` that receives the same `cfg`). The
mapping uses the existing `projectinitiative.security.bitwarden` option names;
adjust `cfg`/`lib`/`pkgs` to the surrounding module arguments.

```nix
programs.jit-auth = {
  enable = true;
  package = jitAuth.packages.${pkgs.stdenv.hostPlatform.system}.default;

  # Optional overrides; omitted fields use the binary defaults.
  session.shell = "/bin/bash";

  backend.bitwarden = {
    appdata_dir = "/run/user/${toString config.home.uid}/bitwarden";
    bw_bin = "bw";
    keyring_enable = cfg.keyring.enable;
    keyring_entry = cfg.keyring.entry;
    keyring_get_bin = cfg.keyring.getCommand;
  };

  backend.openbao = {
    addr = cfg.bao.address;
    namespace = cfg.bao.namespace;
    keyring_enable = cfg.bao.keyring.enable;
    keyring_entry = cfg.bao.keyring.entry;
    keyring_get_bin = "fido2-keyring-get";
    auth_mount = cfg.bao.keyring.authMount;
    revoke_on_exit = true;
  };

  slots =
    lib.optionalAttrs cfg.kubernetes.enable {
      k8s = {
        source = cfg.kubernetes.source; # "bitwarden" or "openbao"
        item = cfg.kubernetes.kubeconfigItem;
        path = cfg.kubernetes.baoPath;
        field = cfg.kubernetes.baoField;
        writeback = cfg.kubernetes.writeback;
      };
    }
    // lib.optionalAttrs cfg.rclone.enable {
      rclone = {
        source = cfg.rclone.source;
        item = cfg.rclone.configItem;
        path = cfg.rclone.baoPath;
        field = cfg.rclone.baoField;
        writeback = cfg.rclone.writeback;
      };
    }
    // lib.optionalAttrs cfg.sops.enable {
      sops = {
        source = cfg.sops.source;
        item = cfg.sops.keyItem;
        path = cfg.sops.baoPath;
        field = cfg.sops.baoField;
        writeback = cfg.sops.writeback;
      };
    }
    // lib.optionalAttrs cfg.bao.enable {
      bao = {
        # The old module called this source "openbao-self"; config.toml uses
        # "openbao_self". writeback is rejected by validation for this source.
        source = if cfg.bao.source == "openbao-self" then "openbao_self" else cfg.bao.source;
        item = cfg.bao.tokenItem;
        path = cfg.bao.baoPath;
        field = cfg.bao.baoField;
        writeback = false;
      };
    };

  apps =
    let
      baoStaticEnv =
        lib.optionalAttrs (cfg.bao.address != "") { BAO_ADDR = cfg.bao.address; }
        // lib.optionalAttrs (cfg.bao.namespace != "") { BAO_NAMESPACE = cfg.bao.namespace; };
      k8sUsesBao = cfg.kubernetes.source == "openbao";
      rcloneUsesBao = cfg.rclone.source == "openbao";
    in
    lib.optionalAttrs cfg.kubernetes.enable {
      k8s = {
        slots = [ "k8s" ];
        wrappers = {
          kubectl = "${pkgs.kubectl}/bin/kubectl";
          kubectx = "${pkgs.kubectx}/bin/kubectx";
          kubens = "${pkgs.kubectx}/bin/kubens";
          k9s = "${pkgs.k9s}/bin/k9s";
          virtctl = "${pkgs.kubevirt}/bin/virtctl";
        };
        required_env = lib.optional k8sUsesBao "BAO_ADDR";
        static_env = lib.optionalAttrs k8sUsesBao baoStaticEnv;
        bindings = map (cmd: {
          inherit cmd;
          var = "KUBECONFIG";
          slot = "k8s";
          mode = "fd";
        }) [ "kubectl" "kubectx" "kubens" "k9s" "virtctl" ];
      };
    }
    // lib.optionalAttrs cfg.rclone.enable {
      rclone = {
        slots = [ "rclone" ];
        wrappers.rclone = "${pkgs.rclone}/bin/rclone";
        required_env = lib.optional rcloneUsesBao "BAO_ADDR";
        static_env = lib.optionalAttrs rcloneUsesBao baoStaticEnv;
        bindings = [
          {
            cmd = "rclone";
            var = "RCLONE_CONFIG";
            slot = "rclone";
            mode = "fd";
          }
        ];
      };
    }
    // lib.optionalAttrs cfg.sops.enable {
      sops = {
        slots = [ "sops" ];
        wrappers.sops = "${pkgs.sops}/bin/sops";
        bindings = [
          {
            cmd = "sops";
            var = "SOPS_AGE_KEY_FILE";
            slot = "sops";
            mode = "fd";
          }
        ];
      };
    }
    // lib.optionalAttrs cfg.bao.enable {
      bao = {
        slots = [ "bao" ];
        wrappers.bao = "${pkgs.openbao}/bin/bao";
        required_env = [ "BAO_ADDR" ];
        static_env = baoStaticEnv;
        bindings = [
          {
            cmd = "bao";
            var = "BAO_TOKEN";
            slot = "bao";
            mode = "value";
          }
        ];
      };
    };
};
```

The generated file is `~/.config/jit-auth/config.toml`; the module installs
`~/.nix-profile/bin/jit-auth` and `~/.nix-profile/bin/<app>-auth` symlinks.
The symlink names come from `programs.jit-auth.apps`, so `k8s`, `rclone`,
`sops`, and `bao` produce `k8s-auth`, `rclone-auth`, `sops-auth`, and
`bao-auth` exactly as before. Multi-app sessions remain `jit-auth run bao k8s`
(replacing the old `auth bao k8s` composer).

### 3. Keep `fido2-keyring` separate

Do not add `fido2-keyring` to `programs.jit-auth` and do not replace
`keyring_get_bin` with a store path unless the keyring module already exposes
one. The default `"fido2-keyring-get"` resolves on the session `PATH`; if the
keyring module provides a command name, pass it through
`backend.bitwarden.keyring_get_bin` / `backend.openbao.keyring_get_bin`. The
existing `modules/home/security/fido2-keyring` remains the sole owner of the
PIN/touch helper.

### 4. Remove obsolete old-wrapper artifacts

After switching, remove any references to the old `auth-fragments/*.sh`,
`jit-auth-run`, `jit-auth-broker`, and `jit-auth-ls` package outputs from the
bitwarden module. `jit-auth` is the single binary; `jit-auth ls` replaces
`jit-auth-ls`, and `jit-auth serve` replaces `jit-auth-broker`.

## Build and verification

```sh
nix build .#jit-auth
nix flake check
nix develop
```

The package builds with `doCheck = true`; integration tests receive `bash`,
`coreutils`, and `jq` via `nativeCheckInputs` for the fake `bw`,
`fido2-keyring-get`, and wrapped-tool scripts. `reqwest` is built with
`rustls-tls`, so no OpenSSL or `pkg-config` inputs are required.
