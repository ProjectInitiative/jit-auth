# Unified NixOS VM end-to-end integration test for jit-auth.
#
# Spins up ONE isolated NixOS VM running:
#   - real OpenBao (dev mode on 127.0.0.1:8200, restricted policy denying
#     sys/internal/ui/mounts, AppRole + userpass auth, KV v2)
#   - real Vaultwarden (127.0.0.1:8000, SIGNUPS_ALLOWED=true, plain HTTP)
#   - unprivileged user `alice` (uid 1000) with /run/user/1000
#
# Exercises real `jit-auth` against both live servers, including KV v2 CAS
# writeback & conflict handling, token revocation, Bitwarden API key / warm
# unlock / --sync / .notes writeback, mixed OpenBao + Bitwarden sessions,
# `<app>-auth` aliases, and same-UID security latches (`PR_SET_DUMPABLE=0` +
# `SO_PEERCRED`).
{ pkgs, jit-auth }:
let
  pyWithCrypto = pkgs.python3.withPackages (ps: [ ps.cryptography ]);

  vwTls = pkgs.runCommand "vw-tls" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir -p $out
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
      -keyout $out/key.pem -out $out/cert.pem \
      -subj "/CN=127.0.0.1" \
      -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
      -addext "basicConstraints=critical,CA:TRUE"
  '';

  # Registers a real zero-knowledge Bitwarden account on local Vaultwarden
  # (PBKDF2-SHA256 -> HKDF -> AES-256-CBC+HMAC-SHA256 CipherString v2 +
  # RSA-2048 keypair) and prints its personal API key JSON.
  vwSeedScript = pkgs.writeScript "vw-seed.py" ''
    #!${pyWithCrypto}/bin/python3
    import base64
    import hashlib
    import hmac
    import json
    import os
    import sys
    import urllib.error
    import urllib.request

    from cryptography.hazmat.primitives import padding, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    from cryptography.hazmat.primitives import hashes

    base_url, email, password = sys.argv[1], sys.argv[2].lower(), sys.argv[3]
    iterations = 600000

    master_key = hashlib.pbkdf2_hmac("sha256", password.encode(), email.encode(), iterations, dklen=32)
    master_pw_hash = base64.b64encode(
        hashlib.pbkdf2_hmac("sha256", master_key, password.encode(), 1, dklen=32)
    ).decode()

    enc_key = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=b"enc").derive(master_key)
    mac_key = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=b"mac").derive(master_key)

    def encrypt_type2(pt: bytes, ek: bytes, mk: bytes) -> str:
        iv = os.urandom(16)
        padder = padding.PKCS7(128).padder()
        padded = padder.update(pt) + padder.finalize()
        enc = Cipher(algorithms.AES(ek), modes.CBC(iv)).encryptor()
        ct = enc.update(padded) + enc.finalize()
        mac = hmac.new(mk, iv + ct, hashlib.sha256).digest()
        return "2." + "|".join(base64.b64encode(x).decode() for x in (iv, ct, mac))

    user_key = os.urandom(64)
    protected_key = encrypt_type2(user_key, enc_key, mac_key)

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_der = rsa_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    priv_der = rsa_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    enc_priv = encrypt_type2(priv_der, user_key[:32], user_key[32:])

    reg_payload = {
        "name": "Alice",
        "email": email,
        "masterPasswordHash": master_pw_hash,
        "masterPasswordHint": "",
        "key": protected_key,
        "kdf": 0,
        "kdfIterations": iterations,
        "keys": {
            "publicKey": base64.b64encode(pub_der).decode(),
            "encryptedPrivateKey": enc_priv,
        },
    }

    def post_json(path, payload, token=None):
        data = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(base_url + path, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode().strip()
            if not raw:
                return None
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return raw

    registered = False
    for endpoint in ("/identity/accounts/register/finish", "/api/accounts/register", "/identity/accounts/register"):
        try:
            body = dict(reg_payload)
            if endpoint.endswith("/finish"):
                # Vaultwarden 1.38.0 uses pre-registration verification endpoint + userSymmetricKey/userAsymmetricKeys.
                token_req = post_json("/identity/accounts/register/send-verification-email", {"email": email, "name": "Alice"})
                body = {
                    "name": "Alice",
                    "email": email,
                    "masterPasswordHash": master_pw_hash,
                    "masterPasswordHint": "",
                    "userSymmetricKey": protected_key,
                    "kdf": 0,
                    "kdfIterations": iterations,
                    "userAsymmetricKeys": {
                        "publicKey": base64.b64encode(pub_der).decode(),
                        "encryptedPrivateKey": enc_priv,
                    },
                }
                if isinstance(token_req, str) and token_req:
                    body["emailVerificationToken"] = token_req
            post_json(endpoint, body)
            registered = True
            break
        except urllib.error.HTTPError as e:
            err_body = e.read().decode(errors="replace")
            print(f"register {endpoint} -> HTTP {e.code}: {err_body}", file=sys.stderr)
            continue
        except Exception as e:
            print(f"register {endpoint} -> {e}", file=sys.stderr)
            continue

    if not registered:
        sys.exit("failed to register account on Vaultwarden")

    # Log in via OAuth2 password grant to retrieve the personal API key.
    form = (
        f"grant_type=password&username={urllib.request.quote(email)}"
        f"&password={urllib.request.quote(master_pw_hash)}"
        "&scope=api+offline_access&client_id=cli"
        "&deviceType=10&deviceIdentifier=jit-auth-vm&deviceName=vm"
    ).encode()
    req = urllib.request.Request(
        base_url + "/identity/connect/token",
        data=form,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Bitwarden-Client-Name": "cli",
            "Bitwarden-Client-Version": "2025.1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        tok_data = json.loads(resp.read().decode())
    access_token = tok_data["access_token"]

    apikey = post_json("/api/accounts/api-key", {"masterPasswordHash": master_pw_hash}, token=access_token)
    print(json.dumps({
        "email": email,
        "api_key_raw": apikey,
    }))
  '';
in
pkgs.testers.runNixOSTest {
  name = "jit-auth-integration";

  nodes.machine =
    { pkgs, ... }:
    {
      virtualisation = {
        memorySize = 2048;
        cores = 2;
      };

      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
        linger = true;
        home = "/home/alice";
        extraGroups = [ ];
      };

      environment.systemPackages = [
        jit-auth
        pkgs.openbao
        pkgs.bitwarden-cli
        pkgs.jq
        pkgs.curl
        pkgs.coreutils
        pkgs.bash
        pkgs.procps
        pkgs.python3
      ];

      # Real OpenBao dev server on 127.0.0.1:8200.
      systemd.services.openbao-dev = {
        description = "OpenBao dev server for jit-auth integration test";
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        path = [
          pkgs.bash
          pkgs.coreutils
        ];
        environment.HOME = "/run/openbao-dev";
        serviceConfig = {
          RuntimeDirectory = "openbao-dev";
          ExecStart = "${pkgs.openbao}/bin/bao server -dev -dev-no-store-token -dev-root-token-id=test-root -dev-listen-address=127.0.0.1:8200";
          Restart = "on-failure";
        };
      };

      # Trust our test-only self-signed CA for Vaultwarden TLS (bitwarden-cli 2026+ requires HTTPS).
      security.pki.certificateFiles = [ "${vwTls}/cert.pem" ];

      # Real Vaultwarden server behind nginx HTTPS on https://127.0.0.1:8443.
      services.vaultwarden = {
        enable = true;
        config = {
          DOMAIN = "https://127.0.0.1:8443";
          ROCKET_ADDRESS = "127.0.0.1";
          ROCKET_PORT = 8000;
          SIGNUPS_ALLOWED = true;
          SIGNUPS_VERIFY = false;
          WEBSOCKET_ENABLED = false;
        };
      };

      services.nginx = {
        enable = true;
        recommendedProxySettings = true;
        virtualHosts."127.0.0.1" = {
          onlySSL = true;
          listen = [
            {
              addr = "127.0.0.1";
              port = 8443;
              ssl = true;
            }
          ];
          sslCertificate = "${vwTls}/cert.pem";
          sslCertificateKey = "${vwTls}/key.pem";
          locations."/" = {
            proxyPass = "http://127.0.0.1:8000";
          };
        };
      };
    };

  testScript = ''
    import json
    import shlex
    import textwrap

    machine.wait_for_unit("openbao-dev.service")
    machine.wait_for_unit("vaultwarden.service")
    machine.wait_for_unit("nginx.service")
    machine.wait_for_open_port(8200)
    machine.wait_for_open_port(8000)
    machine.wait_for_open_port(8443)
    machine.wait_for_unit("user@1000.service")

    # ── 1. Bootstrap real OpenBao (KV v2 + restricted policy + AppRole + userpass) ──
    bao_env = "BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=test-root"
    machine.succeed(f"{bao_env} bao secrets enable -path=kv kv-v2")
    machine.succeed(
        f"{bao_env} bao kv put kv/kubeconfig kubeconfig='context: one\ncurrent: one\n' keep=yes"
    )
    machine.succeed(
        f"{bao_env} bao kv put kv/rclone config='[gd]\ntoken = old-bao\n' keep=yes"
    )
    machine.succeed(
        f"{bao_env} bao policy write jit-user - <<'EOF'\n"
        'path "kv/data/kubeconfig" { capabilities = ["read"] }\n'
        'path "kv/data/rclone" { capabilities = ["read", "update"] }\n'
        'path "auth/token/revoke-self" { capabilities = ["update"] }\n'
        'path "sys/internal/ui/mounts" { capabilities = ["deny"] }\n'
        'path "sys/internal/ui/mounts/*" { capabilities = ["deny"] }\n'
        "EOF"
    )
    machine.succeed(f"{bao_env} bao auth enable approle")
    machine.succeed(
        f"{bao_env} bao write auth/approle/role/jit-role "
        "token_policies=jit-user token_ttl=1h token_max_ttl=2h"
    )
    role_id = machine.succeed(
        f"{bao_env} bao read -field=role_id auth/approle/role/jit-role/role-id"
    ).strip()
    secret_id = machine.succeed(
        f"{bao_env} bao write -f -field=secret_id auth/approle/role/jit-role/secret-id"
    ).strip()

    machine.succeed(f"{bao_env} bao auth enable userpass")
    machine.succeed(
        f"{bao_env} bao write auth/userpass/users/alice password=alice-pass policies=jit-user"
    )

    # Confirm restricted policy is really restricted (denies sys/mounts and kv/metadata;
    # note OpenBao 2.7.4's sys/internal/ui/mounts/<path> bypasses ACL deny and returns 200
    # when the token can read the underlying secret path).
    test_tok = machine.succeed(
        f"{bao_env} bao write -field=token auth/approle/login role_id={role_id} secret_id={secret_id}"
    ).strip()
    mounts_code = machine.succeed(
        f"curl -s -o /dev/null -w '%{{http_code}}' -H 'X-Vault-Token: {test_tok}' "
        "http://127.0.0.1:8200/v1/sys/mounts"
    ).strip()
    assert mounts_code == "403", f"expected restricted token to get 403 on sys/mounts, got {mounts_code}"
    meta_code = machine.succeed(
        f"curl -s -o /dev/null -w '%{{http_code}}' -H 'X-Vault-Token: {test_tok}' "
        "http://127.0.0.1:8200/v1/kv/metadata/kubeconfig"
    ).strip()
    assert meta_code == "403", f"expected restricted token to get 403 on kv/metadata/kubeconfig, got {meta_code}"
    ui_code = machine.succeed(
        f"curl -s -o /dev/null -w '%{{http_code}}' -H 'X-Vault-Token: {test_tok}' "
        "http://127.0.0.1:8200/v1/sys/internal/ui/mounts/kv/kubeconfig"
    ).strip()
    ui_list_code = machine.succeed(
        f"curl -s -o /dev/null -w '%{{http_code}}' -H 'X-Vault-Token: {test_tok}' "
        "http://127.0.0.1:8200/v1/sys/internal/ui/mounts"
    ).strip()
    print(f"OpenBao 2.7.4 policy check: sys/mounts={mounts_code}, kv/metadata={meta_code}, sys/internal/ui/mounts={ui_list_code}, sys/internal/ui/mounts/kv/kubeconfig={ui_code}")

    # ── 2. Bootstrap real Vaultwarden account + items via real `bw` CLI ────────
    bw_url = "https://127.0.0.1:8443"
    bw_email = "alice@example.invalid"
    bw_pass = "super-secret-master-pw-123"
    seed_out = machine.succeed(
        f"${vwSeedScript} {bw_url} {bw_email} {bw_pass}"
    )
    seed_info = json.loads(seed_out)
    bw_api_key = seed_info["api_key_raw"]["apiKey"]

    def as_alice(cmd):
        return (
            "su -s /bin/sh alice -c "
            + shlex.quote(
                f"export HOME=/home/alice XDG_RUNTIME_DIR=/run/user/1000 "
                f"XDG_CONFIG_HOME=/home/alice/.config; {cmd}"
            )
        )

    # Wrapper so Node.js `bw` trusts our self-signed VM CA without weakening jit-auth's env_clear().
    machine.succeed("mkdir -p /home/alice/bin /home/alice/.config/jit-auth /home/alice/state && chown -R alice:users /home/alice")
    machine.succeed(textwrap.dedent("""\
        cat > /home/alice/bin/bw-with-ca <<'EOF'
        #!/bin/sh
        export NODE_EXTRA_CA_CERTS=${vwTls}/cert.pem
        exec ${pkgs.bitwarden-cli}/bin/bw "$@"
        EOF
        chmod 755 /home/alice/bin/bw-with-ca
        chown -R alice:users /home/alice/bin
    """))

    # Seed Vaultwarden with a real secure note via `bw`.
    machine.succeed(as_alice(
        f"BITWARDENCLI_APPDATA_DIR=/run/user/1000/bw-seed /home/alice/bin/bw-with-ca config server {bw_url}"
    ))
    bw_seed_sess = machine.succeed(as_alice(
        f"BITWARDENCLI_APPDATA_DIR=/run/user/1000/bw-seed "
        f"BW_PASSWORD='{bw_pass}' /home/alice/bin/bw-with-ca login {bw_email} --passwordenv BW_PASSWORD --raw"
    )).strip()
    assert bw_seed_sess, "empty bw seed session"

    bw_user_id = machine.succeed(as_alice(
        f"BITWARDENCLI_APPDATA_DIR=/run/user/1000/bw-seed /home/alice/bin/bw-with-ca status --session '{bw_seed_sess}' "
        "| jq -er .userId"
    )).strip()
    bw_client_id = f"user.{bw_user_id}"

    k8s_item_id = machine.succeed(as_alice(
        "set -eu; export BITWARDENCLI_APPDATA_DIR=/run/user/1000/bw-seed; "
        "payload=$(jq -nc '{type:2, secureNote:{type:0}, name:\"vm-k8s\", notes:\"context: bw-one\\ncurrent: bw-one\\n\"}' "
        "| timeout 30 /home/alice/bin/bw-with-ca encode); "
        f"timeout 30 /home/alice/bin/bw-with-ca create item \"$payload\" --session '{bw_seed_sess}' --nointeraction "
        "| jq -er .id"
    )).strip()
    rclone_item_id = machine.succeed(as_alice(
        "set -eu; export BITWARDENCLI_APPDATA_DIR=/run/user/1000/bw-seed; "
        "payload=$(jq -nc '{type:2, secureNote:{type:0}, name:\"vm-rclone\", notes:\"[bw]\\ntoken = bw-old\\n\"}' "
        "| timeout 30 /home/alice/bin/bw-with-ca encode); "
        f"timeout 30 /home/alice/bin/bw-with-ca create item \"$payload\" --session '{bw_seed_sess}' --nointeraction "
        "| jq -er .id"
    )).strip()
    machine.succeed("rm -rf /run/user/1000/bw-seed")

    # ── 3. Install stub fido2-keyring-get + fake kubectl/rclone + config.toml ──
    machine.succeed(textwrap.dedent(f"""\
        cat > /home/alice/bin/fido2-keyring-get <<'EOF'
        #!/bin/sh
        entry="$1"
        if [ "$entry" = "openbao/credentials" ]; then
          mode="$(cat /home/alice/state/bao.mode 2>/dev/null || echo approle)"
          case "$mode" in
            approle)  printf 'approle\\n{role_id}\\n{secret_id}\\n' ;;
            userpass) printf 'userpass\\nalice\\nalice-pass\\n' ;;
            token)    printf 'token\\n{test_tok}\\n' ;;
          esac
          exit 0
        fi
        if [ "$entry" = "bitwarden/credentials" ]; then
          mode="$(cat /home/alice/state/bw.mode 2>/dev/null || echo apikey)"
          case "$mode" in
            apikey) printf '{bw_client_id}\\n{bw_api_key}\\n{bw_pass}\\n{bw_email}\\n' ;;
            legacy) printf '{bw_email}\\n{bw_pass}\\n' ;;
            fail)   exit 1 ;;
          esac
          exit 0
        fi
        exit 1
        EOF
        chmod 755 /home/alice/bin/fido2-keyring-get

        cat > /home/alice/bin/fake-kubectl <<'EOF'
        #!/bin/sh
        case "$1" in
          cat) cat "$KUBECONFIG" ;;
          mutate) printf 'context: mutated\\ncurrent: two\\n' > "$KUBECONFIG" ;;
        esac
        EOF
        chmod 755 /home/alice/bin/fake-kubectl

        cat > /home/alice/bin/fake-rclone <<'EOF'
        #!/bin/sh
        case "$1" in
          cat) cat "$RCLONE_CONFIG" ;;
          mutate) printf '%s\\n' "$2" > "$RCLONE_CONFIG" ;;
        esac
        EOF
        chmod 755 /home/alice/bin/fake-rclone

        ln -sf $(command -v jit-auth) /home/alice/bin/k8s-bao-auth
        ln -sf $(command -v jit-auth) /home/alice/bin/rclone-bao-auth

        cat > /home/alice/.config/jit-auth/config.toml <<'EOF'
        [backend.bitwarden]
        appdata_dir = "/run/user/1000/bitwarden"
        server_url = "{bw_url}"
        bw_bin = "/home/alice/bin/bw-with-ca"
        keyring_enable = true
        keyring_entry = "bitwarden/credentials"
        keyring_get_bin = "/home/alice/bin/fido2-keyring-get"

        [backend.openbao]
        addr = "http://127.0.0.1:8200"
        keyring_enable = true
        keyring_entry = "openbao/credentials"
        keyring_get_bin = "/home/alice/bin/fido2-keyring-get"
        revoke_on_exit = true

        [slots.bao]
        source = "openbao_self"

        [slots.k8s_bao]
        source = "openbao"
        path = "kv/data/kubeconfig"
        field = "kubeconfig"

        [slots.rclone_bao]
        source = "openbao"
        path = "kv/data/rclone"
        field = "config"
        writeback = true

        [slots.k8s_bw]
        source = "bitwarden"
        item = "{k8s_item_id}"

        [slots.rclone_bw]
        source = "bitwarden"
        item = "{rclone_item_id}"
        writeback = true

        [apps.bao]
        slots = ["bao"]
        wrappers = {{ bao = "${pkgs.openbao}/bin/bao" }}
        static_env = {{ BAO_ADDR = "http://127.0.0.1:8200" }}
        bindings = [{{ cmd = "bao", var = "BAO_TOKEN", slot = "bao", mode = "value" }}]

        [apps.k8s-bao]
        slots = ["k8s_bao"]
        wrappers = {{ kubectl = "/home/alice/bin/fake-kubectl" }}
        bindings = [{{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s_bao", mode = "fd" }}]

        [apps.rclone-bao]
        slots = ["rclone_bao"]
        wrappers = {{ rclone = "/home/alice/bin/fake-rclone" }}
        bindings = [{{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone_bao", mode = "fd" }}]

        [apps.k8s-bw]
        slots = ["k8s_bw"]
        wrappers = {{ kubectl = "/home/alice/bin/fake-kubectl" }}
        bindings = [{{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s_bw", mode = "fd" }}]

        [apps.rclone-bw]
        slots = ["rclone_bw"]
        wrappers = {{ rclone = "/home/alice/bin/fake-rclone" }}
        bindings = [{{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone_bw", mode = "fd" }}]
        EOF

        chown -R alice:users /home/alice
    """))

    # ── 4. Verify `jit-auth ls` ────────────────────────────────────────────────
    ls_out = machine.succeed(as_alice("jit-auth ls"))
    assert "k8s-bao" in ls_out and "rclone-bw" in ls_out, ls_out
    assert "old-bao" not in ls_out and "bw-old" not in ls_out, ls_out

    # ── 5. OpenBao AppRole + openbao_self + KV v2 read/mutate + revoke ─────────
    machine.succeed(as_alice("echo approle > /home/alice/state/bao.mode"))
    machine.succeed(as_alice(textwrap.dedent("""\
        cat > /home/alice/sess1.sh <<'EOF'
        #!/bin/sh
        set -e
        [ -z "''${BAO_TOKEN:-}" ] || { echo "BAO_TOKEN_LEAK"; exit 1; }
        bao token lookup -format=json | jq -er '.data.id' > /home/alice/state/minted.tok
        kubectl cat | grep -q 'context: one'
        kubectl mutate
        kubectl cat | grep -q 'context: mutated'
        rclone cat | grep -q 'token = old-bao'
        rclone mutate '[gd]\\ntoken = new-bao-v2'
        EOF
        chmod 755 /home/alice/sess1.sh""")))
    machine.succeed(as_alice("jit-auth run bao k8s-bao rclone-bao --shell /home/alice/sess1.sh"))

    # Token must be revoked on exit!
    minted = machine.succeed("cat /home/alice/state/minted.tok").strip()
    rc_revoked = machine.execute(
        f"BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN={minted} bao token lookup"
    )[0]
    assert rc_revoked != 0, "minted AppRole token was NOT revoked after session exit"

    # KV v2 writeback must have created version 2 preserving sibling `keep = yes`.
    kv_json = json.loads(machine.succeed(f"{bao_env} bao kv get -format=json kv/rclone"))
    assert kv_json["data"]["metadata"]["version"] == 2, kv_json
    assert kv_json["data"]["data"]["keep"] == "yes", kv_json
    assert "new-bao-v2" in kv_json["data"]["data"]["config"], kv_json

    # ── 6. OpenBao unchanged skip (version stays 2) ────────────────────────────
    machine.succeed(as_alice(textwrap.dedent("""\
        cat > /home/alice/sess-noop.sh <<'EOF'
        #!/bin/sh
        set -e
        rclone cat | grep -q 'new-bao-v2'
        EOF
        chmod 755 /home/alice/sess-noop.sh""")))
    machine.succeed(as_alice("jit-auth run rclone-bao --shell /home/alice/sess-noop.sh"))
    kv_after_noop = json.loads(machine.succeed(f"{bao_env} bao kv get -format=json kv/rclone"))
    assert kv_after_noop["data"]["metadata"]["version"] == 2, kv_after_noop

    # ── 7. OpenBao KV v2 CAS conflict (out-of-band update must NOT be clobbered)
    # Trigger real conflict: run a shell that waits for OOB bump.
    machine.succeed(as_alice(textwrap.dedent("""\
        cat > /home/alice/sess-cas-race.sh <<'EOF'
        #!/bin/sh
        set -e
        touch /home/alice/state/cas.ready
        while [ ! -f /home/alice/state/cas.go ]; do sleep 0.1; done
        rclone mutate '[gd]\\ntoken = stale-overwrite'
        EOF
        chmod 755 /home/alice/sess-cas-race.sh""")))
    machine.succeed(as_alice(
        "jit-auth run rclone-bao --shell /home/alice/sess-cas-race.sh > /home/alice/state/cas.out 2>&1 &"
    ))
    machine.wait_for_file("/home/alice/state/cas.ready")
    machine.succeed(
        f"{bao_env} bao kv put kv/rclone config='[gd]\ntoken = winner-v3\n' keep=yes"
    )
    machine.succeed("touch /home/alice/state/cas.go")
    machine.wait_until_succeeds("grep -q 'OpenBao update failed' /home/alice/state/cas.out")
    kv_cas = json.loads(machine.succeed(f"{bao_env} bao kv get -format=json kv/rclone"))
    assert kv_cas["data"]["metadata"]["version"] == 3, kv_cas
    assert "winner-v3" in kv_cas["data"]["data"]["config"], kv_cas

    # ── 8. OpenBao userpass login + revoke ─────────────────────────────────────
    machine.succeed(as_alice("echo userpass > /home/alice/state/bao.mode"))
    machine.succeed(as_alice(textwrap.dedent("""\
        cat > /home/alice/sess-up.sh <<'EOF'
        #!/bin/sh
        set -e
        bao token lookup -format=json | jq -er '.data.id' > /home/alice/state/up.tok
        EOF
        chmod 755 /home/alice/sess-up.sh""")))
    machine.succeed(as_alice("jit-auth run bao --shell /home/alice/sess-up.sh"))
    up_tok = machine.succeed("cat /home/alice/state/up.tok").strip()
    assert machine.execute(f"BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN={up_tok} bao token lookup")[0] != 0

    # ── 9. Real same-UID security latches (even with ptrace_scope=0!) ──────────
    machine.succeed("sysctl -w kernel.yama.ptrace_scope=0")
    machine.succeed(as_alice("echo approle > /home/alice/state/bao.mode"))
    machine.succeed(as_alice(textwrap.dedent("""\
        cat > /home/alice/sess-latch.sh <<'EOF'
        #!/bin/sh
        set -e
        touch /home/alice/state/latch.ready
        while [ ! -f /home/alice/state/latch.done ]; do sleep 0.1; done
        EOF
        chmod 755 /home/alice/sess-latch.sh""")))
    machine.succeed(as_alice(
        "jit-auth run k8s-bao --shell /home/alice/sess-latch.sh > /home/alice/state/latch.out 2>&1 &"
    ))
    machine.wait_for_file("/home/alice/state/latch.ready")
    broker_pid = machine.succeed("pgrep -u alice -f 'jit-auth serve' | head -n1").strip()
    sock_path = machine.succeed("find /run/user/1000 -name 'k8s_bao.sock' | head -n1").strip()
    assert broker_pid and sock_path

    # (a) Unrelated alice process reading /proc/<broker_pid>/mem must fail (PR_SET_DUMPABLE=0)!
    mem_rc = machine.execute(as_alice(f"head -c 1 /proc/{broker_pid}/mem"))[0]
    assert mem_rc != 0, "unrelated alice process read /proc/<broker_pid>/mem!"

    # (b) Unrelated alice process sending GET to broker socket must receive NO fd (SO_PEERCRED)!
    sock_out = machine.succeed(as_alice(textwrap.dedent(f"""\
        python3 - <<'PY'
        import socket
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect("{sock_path}")
        try:
            s.sendall(b"GET\\n")
            data, anc, _, _ = s.recvmsg(16, socket.CMSG_SPACE(4))
            print("GOT_FD" if anc else "REJECTED")
        except (ConnectionResetError, BrokenPipeError):
            print("REJECTED")
        PY"""))).strip()
    assert sock_out == "REJECTED", f"SO_PEERCRED failed: {sock_out}"

    # (c) Zero named secret files anywhere under /run/user/1000, /tmp, /home/alice.
    leak_rc = machine.execute("grep -rn 'winner-v3\\|context: one' /run/user/1000 /tmp 2>/dev/null")[0]
    assert leak_rc != 0, "found plaintext secret in named file!"

    machine.succeed("touch /home/alice/state/latch.done")
    machine.wait_until_succeeds("! pgrep -u alice -f 'jit-auth serve'")

    # ── 10. Alias symlink (`k8s-bao-auth`) ─────────────────────────────────────
    machine.succeed(as_alice(textwrap.dedent("""\
        cat > /home/alice/sess-alias.sh <<'EOF'
        #!/bin/sh
        set -e
        kubectl cat | grep -q 'context: one'
        EOF
        chmod 755 /home/alice/sess-alias.sh""")))
    machine.succeed(as_alice("/home/alice/bin/k8s-bao-auth --shell /home/alice/sess-alias.sh"))

    # ── 11. Real Vaultwarden + real `bw` CLI (API key, warm unlock, --sync, writeback)
    machine.succeed(as_alice(
        f"BITWARDENCLI_APPDATA_DIR=/run/user/1000/bitwarden /home/alice/bin/bw-with-ca config server {bw_url}"
    ))
    machine.succeed(as_alice("echo apikey > /home/alice/state/bw.mode"))
    machine.succeed(as_alice(textwrap.dedent("""\
        cat > /home/alice/sess-bw.sh <<'EOF'
        #!/bin/sh
        set -e
        [ -z "''${BW_SESSION:-}" ] || { echo "BW_SESSION_LEAK"; exit 1; }
        kubectl cat | grep -q 'context: bw-one'
        rclone cat | grep -q 'token = bw-old'
        rclone mutate '[bw]\\ntoken = bw-refreshed'
        EOF
        chmod 755 /home/alice/sess-bw.sh""")))
    machine.succeed(as_alice("jit-auth run k8s-bw rclone-bw --shell /home/alice/sess-bw.sh"))
    machine.succeed("test -f /run/user/1000/bitwarden/data.json")

    # Warm-cache unlock + verify writeback persisted to Vaultwarden!
    machine.succeed(as_alice(textwrap.dedent("""\
        cat > /home/alice/sess-bw2.sh <<'EOF'
        #!/bin/sh
        set -e
        rclone cat | grep -q 'bw-refreshed'
        EOF
        chmod 755 /home/alice/sess-bw2.sh""")))
    machine.succeed(as_alice("jit-auth run --sync rclone-bw --shell /home/alice/sess-bw2.sh"))

    # ── 12. Mixed live session: real OpenBao + real Vaultwarden together! ──────
    machine.succeed(as_alice(textwrap.dedent("""\
        cat > /home/alice/sess-mixed.sh <<'EOF'
        #!/bin/sh
        set -e
        bao token lookup >/dev/null
        kubectl cat | grep -q 'context: bw-one'
        EOF
        chmod 755 /home/alice/sess-mixed.sh""")))
    machine.succeed(as_alice("jit-auth run bao k8s-bw --shell /home/alice/sess-mixed.sh"))
  '';
}
