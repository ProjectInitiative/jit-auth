# Home Manager module for jit-auth.
#
# Generates ~/.config/jit-auth/config.toml from typed options matching
# docs/SPEC.md §3, installs the jit-auth binary, and creates one
# `<app>-auth` symlink to `${pkg}/bin/jit-auth` for every configured app.
#
# fido2-keyring is intentionally decoupled: `keyring_get_bin` is just a command
# name/path resolved at runtime. This module does not depend on, enable, or
# embed fido2-keyring.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    types
    ;

  cfg = config.programs.jit-auth;

  toml = pkgs.formats.toml { };

  slotType = types.submodule {
    options = {
      source = mkOption {
        type = types.enum [
          "bitwarden"
          "openbao"
          "openbao_self"
          "infisical"
          "infisical_self"
          "keyring"
          "passage"
          "fido2_keyring"
          "command"
        ];
        description = "Backend source for this slot.";
      };
      item = mkOption {
        type = types.str;
        default = "";
        description = "Bitwarden item id/name (bitwarden source) or keyring entry (keyring/passage/fido2_keyring source).";
      };
      path = mkOption {
        type = types.str;
        default = "";
        description = "OpenBao KV path (openbao source) or Infisical secretPath override (infisical source).";
      };
      field = mkOption {
        type = types.str;
        default = "";
        description = "OpenBao KV field (openbao source) or Infisical secret name (infisical source).";
      };
      command = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Argv array executed directly without a shell (command source).";
      };
      stdin_keyring_entry = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional keyring entry fetched and piped to the command's stdin (command source).";
      };
      env_keyring = mkOption {
        type = types.attrsOf types.str;
        default = { };
        description = "Optional ENV_VAR -> keyring entry mapping scoped strictly to the child command (command source).";
      };
      writeback = mkOption {
        type = types.bool;
        default = false;
        description = "Persist modified non-empty slot content on session exit. Rejected for openbao_self, infisical_self, keyring, and command.";
      };
    };
  };

  bindingType = types.submodule {
    options = {
      cmd = mkOption {
        type = types.str;
        description = "Wrapped command name the binding applies to.";
      };
      var = mkOption {
        type = types.str;
        description = "Environment variable name passed to the wrapped command.";
      };
      slot = mkOption {
        type = types.str;
        description = "Slot supplying the binding value.";
      };
      mode = mkOption {
        type = types.enum [
          "fd"
          "value"
          "tmpfile"
        ];
        default = "fd";
        description = "fd -> /proc/self/fd/N; value -> literal slot content; tmpfile -> 0600 file in a private 0700 RAM-backed dir synced back to the broker memfd on exit.";
      };
    };
  };

  appType = types.submodule {
    options = {
      slots = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Slots owned by this app.";
      };
      wrappers = mkOption {
        type = types.attrsOf (types.either types.str types.path);
        default = { };
        description = "Session-local wrapper command name -> real executable path.";
      };
      required_env = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Non-secret environment variables that must already exist before the session starts.";
      };
      static_env = mkOption {
        type = types.attrsOf types.str;
        default = { };
        description = "Non-secret environment variables exported into the session shell.";
      };
      bindings = mkOption {
        type = types.listOf bindingType;
        default = [ ];
        description = "Per-command secret bindings.";
      };
    };
  };

  # Drop empty/null values so optional TOML fields are omitted rather than
  # emitted as empty strings or empty tables.
  prune =
    value:
    if builtins.isAttrs value then
      lib.filterAttrs (_: v: v != null && v != "" && v != [ ] && v != { }) (lib.mapAttrs (_: prune) value)
    else if builtins.isList value then
      map prune value
    else if builtins.isPath value then
      toString value
    else
      value;

  hasBitwardenSlots = lib.any (slot: slot.source == "bitwarden") (lib.attrValues cfg.slots);
  hasOpenbaoSlots = lib.any (slot: slot.source == "openbao" || slot.source == "openbao_self") (
    lib.attrValues cfg.slots
  );
  hasInfisicalSlots = lib.any (slot: slot.source == "infisical" || slot.source == "infisical_self") (
    lib.attrValues cfg.slots
  );
  hasKeyringSlots = lib.any (
    slot:
    builtins.elem slot.source [
      "keyring"
      "passage"
      "fido2_keyring"
    ]
    || slot.stdin_keyring_entry != null
    || slot.env_keyring != { }
  ) (lib.attrValues cfg.slots);

  bitwardenConfigured =
    hasBitwardenSlots
    || cfg.backend.bitwarden.appdata_dir != null
    || cfg.backend.bitwarden.server_url != ""
    || cfg.backend.bitwarden.bw_bin != "bw"
    || cfg.backend.bitwarden.keyring_enable
    || cfg.backend.bitwarden.keyring_entry != "bitwarden/credentials"
    || cfg.backend.bitwarden.keyring_get_bin != "fido2-keyring-get";

  openbaoConfigured =
    hasOpenbaoSlots
    || cfg.backend.openbao.addr != ""
    || cfg.backend.openbao.namespace != ""
    || cfg.backend.openbao.keyring_enable
    || cfg.backend.openbao.keyring_entry != "openbao/credentials"
    || cfg.backend.openbao.keyring_get_bin != "fido2-keyring-get"
    || cfg.backend.openbao.auth_mount != ""
    || !cfg.backend.openbao.revoke_on_exit;

  infisicalConfigured =
    hasInfisicalSlots
    || cfg.backend.infisical.addr != "https://app.infisical.com"
    || cfg.backend.infisical.workspace_id != ""
    || cfg.backend.infisical.environment != ""
    || cfg.backend.infisical.secret_path != "/"
    || cfg.backend.infisical.keyring_enable
    || cfg.backend.infisical.keyring_entry != "infisical/credentials"
    || cfg.backend.infisical.keyring_get_bin != "fido2-keyring-get";

  keyringConfigured = hasKeyringSlots || cfg.backend.keyring.get_bin != "fido2-keyring-get";

  configValue = prune {
    session = {
      inherit (cfg.session) shell runtime_dir;
    };
    backend = {
      bitwarden = lib.optionalAttrs bitwardenConfigured {
        inherit (cfg.backend.bitwarden)
          appdata_dir
          server_url
          bw_bin
          keyring_enable
          keyring_entry
          keyring_get_bin
          ;
      };
      openbao = lib.optionalAttrs openbaoConfigured {
        inherit (cfg.backend.openbao)
          addr
          namespace
          keyring_enable
          keyring_entry
          keyring_get_bin
          auth_mount
          revoke_on_exit
          ;
      };
      infisical = lib.optionalAttrs infisicalConfigured {
        inherit (cfg.backend.infisical)
          addr
          workspace_id
          environment
          secret_path
          keyring_enable
          keyring_entry
          keyring_get_bin
          ;
      };
      keyring = lib.optionalAttrs keyringConfigured {
        inherit (cfg.backend.keyring) get_bin;
      };
    };
    slots = lib.mapAttrs (_: slot: {
      inherit (slot)
        source
        item
        path
        field
        command
        stdin_keyring_entry
        env_keyring
        writeback
        ;
    }) cfg.slots;
    apps = lib.mapAttrs (_: app: {
      inherit (app)
        slots
        required_env
        static_env
        bindings
        ;
      wrappers = lib.mapAttrs (_: value: toString value) app.wrappers;
    }) cfg.apps;
  };

  aliasNames = lib.attrNames cfg.apps;

  aliasPackage = pkgs.runCommand "jit-auth-aliases" { } (
    ''
      mkdir -p $out/bin
    ''
    + lib.concatMapStringsSep "\n" (name: ''
      ln -s ${cfg.package}/bin/jit-auth $out/bin/${name}-auth
    '') aliasNames
  );
in
{
  options.programs.jit-auth = {
    enable = mkEnableOption "jit-auth temporary authenticated development shells";

    package = mkOption {
      type = types.package;
      default = pkgs.jit-auth;
      defaultText = lib.literalExpression "pkgs.jit-auth";
      description = "The jit-auth package to install (for example inputs.jit-auth.packages.<system>.default).";
    };

    session = {
      shell = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Shell to spawn; omitted means $SHELL or /bin/sh.";
      };
      runtime_dir = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Runtime directory root; omitted means $XDG_RUNTIME_DIR.";
      };
    };

    backend.bitwarden = {
      appdata_dir = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "BITWARDENCLI_APPDATA_DIR (tmpfs cache dir); omitted means /run/user/<uid>/bitwarden.";
      };
      server_url = mkOption {
        type = types.str;
        default = "";
        description = "Optional self-hosted Bitwarden/Vaultwarden server URL applied before login.";
      };
      bw_bin = mkOption {
        type = types.str;
        default = "bw";
        description = "Bitwarden CLI executable.";
      };
      keyring_enable = mkOption {
        type = types.bool;
        default = false;
        description = "Read Bitwarden credentials from the external keyring helper.";
      };
      keyring_entry = mkOption {
        type = types.str;
        default = "bitwarden/credentials";
        description = "Keyring entry holding Bitwarden login credentials.";
      };
      keyring_get_bin = mkOption {
        type = types.str;
        default = "fido2-keyring-get";
        description = "External keyring helper executable (decoupled; not provided by this module).";
      };
    };

    backend.openbao = {
      addr = mkOption {
        type = types.str;
        default = "";
        description = "OpenBao base URL (e.g. https://bao.internal:8200).";
      };
      namespace = mkOption {
        type = types.str;
        default = "";
        description = "Optional X-Vault-Namespace; empty means no namespace header.";
      };
      keyring_enable = mkOption {
        type = types.bool;
        default = false;
        description = "Read OpenBao credentials from the external keyring helper.";
      };
      keyring_entry = mkOption {
        type = types.str;
        default = "openbao/credentials";
        description = "Keyring entry holding OpenBao auth material.";
      };
      keyring_get_bin = mkOption {
        type = types.str;
        default = "fido2-keyring-get";
        description = "External keyring helper executable (decoupled; not provided by this module).";
      };
      auth_mount = mkOption {
        type = types.str;
        default = "";
        description = "Optional default auth mount override (approle/userpass).";
      };
      revoke_on_exit = mkOption {
        type = types.bool;
        default = true;
        description = "Revoke minted OpenBao tokens after writebacks and broker shutdown.";
      };
    };

    backend.infisical = {
      addr = mkOption {
        type = types.str;
        default = "https://app.infisical.com";
        description = "Infisical base URL (default https://app.infisical.com).";
      };
      workspace_id = mkOption {
        type = types.str;
        default = "";
        description = "Infisical project/workspace ID.";
      };
      environment = mkOption {
        type = types.str;
        default = "";
        description = "Infisical environment slug (e.g. prod, dev).";
      };
      secret_path = mkOption {
        type = types.str;
        default = "/";
        description = "Default Infisical secret path.";
      };
      keyring_enable = mkOption {
        type = types.bool;
        default = false;
        description = "Read Infisical credentials from the external keyring helper.";
      };
      keyring_entry = mkOption {
        type = types.str;
        default = "infisical/credentials";
        description = "Keyring entry holding Infisical auth material.";
      };
      keyring_get_bin = mkOption {
        type = types.str;
        default = "fido2-keyring-get";
        description = "External keyring helper executable (decoupled; not provided by this module).";
      };
    };

    backend.keyring = {
      get_bin = mkOption {
        type = types.str;
        default = "fido2-keyring-get";
        description = "External keyring helper executable for keyring/passage slots and command stdin/env unlocking.";
      };
    };

    slots = mkOption {
      type = types.attrsOf slotType;
      default = { };
      description = "Named secret slots (source + item/path/field + optional writeback).";
    };

    apps = mkOption {
      type = types.attrsOf appType;
      default = { };
      description = "Named app compositions; each app name also gets an <app>-auth symlink.";
    };
  };

  config = mkIf cfg.enable {
    xdg.configFile."jit-auth/config.toml".source = toml.generate "jit-auth-config.toml" configValue;

    home.packages = [ cfg.package ] ++ lib.optional (aliasNames != [ ]) aliasPackage;
  };
}
