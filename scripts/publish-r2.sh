#!/usr/bin/env bash
# Compila, audita privacidade, assina GPG Ed25519 e publica Orion Dash 4.0 (100% Blood + Vulkan)
# no Cloudflare R2 (channels/3.0/index.json, channels/3.0/packages/index.json e channels/2.0/packages/index.json).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE_LFS="${ORION_LFS_DIR:-${HOME}/Projetos/LFS-development}"
REPO_OUT="${BASE_LFS}/orion-update/repo-out"
VER="${1:-4.0.0}"
CHANGELOG="${2:-Orion Dash ${VER} (100% Blood + Vulkan/Wayland): Painel de Servicos reescrito em Blood (zero Qt6), mantendo telemetria global ao vivo (CPU/RAM/Swap/Disco/Uptime), controle SysVinit/boot/logs via Polkit (orion-service-ctl), monitor de Processos (SIGTERM/SIGKILL), Docker ao vivo e temas Zenith.}"

export PATH="${HOME}/.blood/bin:${PATH}"

STAGE="/tmp/stage-orion-dash-${VER}"
rm -rf "$STAGE"
mkdir -p "$STAGE"
trap 'rm -rf "$STAGE"' EXIT

echo "==> 1/4 Compilando e validando Orion Dash ${VER} (Blood + Vulkan)..."
cd "$ROOT_DIR"
blood check --all-errors
blood test
blood lint
blood build orion_dash.main -o "$ROOT_DIR/orion-dash"

echo "==> 2/4 Montando staging sobre orion-dash-3.0.0 (preservando orion-service-ctl, Polkit e desktop)..."
tar --zstd -xpf "$REPO_OUT/channels/3.0/apps/orion-dash-3.0.0.tar.zst" -C "$STAGE"
install -m 0755 "$ROOT_DIR/orion-dash" "$STAGE/usr/bin/orion-dash"

echo "==> 3/4 Auditoria de privacidade..."
python3 - "$STAGE" "${HOME}" <<'PYAUD'
import os, sys
root = sys.argv[1]
hb = sys.argv[2].encode("utf-8")
bad = [
    (hb, "caminho local HOME"),
    (b"AWS_SECRET_ACCESS_KEY", "segredo R2"),
    (b"BEGIN OPENSSH PRIVATE KEY", "chave SSH"),
    (b"BEGIN PGP PRIVATE KEY", "chave GPG"),
    (b"@gmail.com", "email pessoal"),
]
for cur, _, files in os.walk(root):
    for fn in files:
        p = os.path.join(cur, fn)
        if os.path.islink(p): continue
        data = open(p, "rb").read()
        for pat, desc in bad:
            if pat and pat in data:
                print(f"[ERRO] {p} contem {desc}", file=sys.stderr)
                sys.exit(1)
print("[AUDITORIA OK] orion-dash 4.0 Blood: zero PII, zero segredos, zero caminhos locais")
PYAUD

echo "==> 4/4 Empacotando, assinando GPG Ed25519 e enviando para Cloudflare R2..."
python3 - "$REPO_OUT" "$STAGE" "$VER" "$CHANGELOG" <<'PYPUB'
import datetime, importlib.machinery, importlib.util, json, os, subprocess, sys, tempfile, urllib.request
from pathlib import Path

repo_out, stage_dir, ver, changelog = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]
loader = importlib.machinery.SourceFileLoader("orp", "/usr/local/bin/orion-repo-publish")
spec = importlib.util.spec_from_loader(loader.name, loader)
orp = importlib.util.module_from_spec(spec)
loader.exec_module(orp)

now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
ch30 = repo_out / "channels" / "3.0"
tar_path = ch30 / "apps" / f"orion-dash-{ver}.tar.zst"
subprocess.run(["tar", "--zstd", "-cpf", str(tar_path), "-C", str(stage_dir), "."], check=True)

size = tar_path.stat().st_size
sha = orp.sha256_file(tar_path)
rel_path = f"channels/3.0/apps/{tar_path.name}"

entry = {
    "name": "orion-dash",
    "version": ver,
    "category": "app",
    "summary": "Orion Service Dashboard 4.0 (100% Blood + Vulkan · Servicos SysVinit, Daemons Zenith, Processos e Docker com telemetria ao vivo)",
    "post_install": "app",
    "depends": ["wgpu-native"],
    "provides": ["orion-dash"],
    "path": rel_path,
    "size": size,
    "sha256": sha,
    "released_at": now,
    "changelog": changelog,
}

idx30 = orp.load_index(repo_out, "3.0")
idx30.setdefault("packages", {})["orion-dash"] = entry
orp.save_and_sign_index(repo_out, idx30, "3.0")

env = dict(os.environ, GNUPGHOME=str(orp.GPG_HOME))
for ch in ("3.0", "2.0"):
    pkg_dir = repo_out / "channels" / ch / "packages"
    pkg_path = pkg_dir / "index.json"
    pkg_sig = pkg_dir / "index.json.asc"
    idx = json.loads(pkg_path.read_text(encoding="utf-8"))
    idx["updated_at"] = now
    idx.setdefault("packages", {})["orion-dash"] = dict(entry)
    pkg_path.write_text(json.dumps(idx, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if pkg_sig.exists(): pkg_sig.unlink()
    subprocess.run(["gpg", "--batch", "--yes", "--armor", "--detach-sign",
                    "--local-user", orp.GPG_KEY_ID, "--output", str(pkg_sig), str(pkg_path)], env=env, check=True)

account_id, bucket, access_key, secret_key = orp.load_r2_credentials()
for p, k, ct, cc in [
    (tar_path, rel_path, "application/zstd", "public, max-age=31536000, immutable"),
    (ch30 / "index.json", "channels/3.0/index.json", "application/json", "no-cache, max-age=60"),
    (ch30 / "index.json.asc", "channels/3.0/index.json.asc", "text/plain", "no-cache, max-age=60"),
    (ch30 / "packages/index.json", "channels/3.0/packages/index.json", "application/json", "no-cache, max-age=60"),
    (ch30 / "packages/index.json.asc", "channels/3.0/packages/index.json.asc", "text/plain", "no-cache, max-age=60"),
    (repo_out / "channels/2.0/packages/index.json", "channels/2.0/packages/index.json", "application/json", "no-cache, max-age=60"),
    (repo_out / "channels/2.0/packages/index.json.asc", "channels/2.0/packages/index.json.asc", "text/plain", "no-cache, max-age=60"),
]:
    print(f"==> Enviando {k} ({p.stat().st_size/1048576:.2f} MiB)...", flush=True)
    orp.r2_put_file(account_id, bucket, access_key, secret_key, p, k, ct, cc)

BASE = "https://pub-18d61fdbd6c4407ab25722681b8f8eab.r2.dev"
KEY = "/usr/share/orion-os/orion-os-release-key.asc"
with tempfile.TemporaryDirectory() as td:
    venv = dict(os.environ, GNUPGHOME=td)
    subprocess.run(["gpg", "--batch", "--quiet", "--import", KEY], env=venv, check=True)
    for rel in ["channels/3.0/index.json", "channels/3.0/packages/index.json", "channels/2.0/packages/index.json"]:
        i_p, s_p = os.path.join(td, "i.json"), os.path.join(td, "i.json.asc")
        for u, dst in [(f"{BASE}/{rel}", i_p), (f"{BASE}/{rel}.asc", s_p)]:
            req = urllib.request.Request(u, headers={"User-Agent": "Orion-Verify/4.0.0"})
            with urllib.request.urlopen(req, timeout=20) as r, open(dst, "wb") as f:
                f.write(r.read())
        subprocess.run(["gpg", "--batch", "--quiet", "--verify", s_p, i_p], env=venv, check=True)
        d = json.load(open(i_p))["packages"]["orion-dash"]
        print(f"[GPG OK] {rel}: orion-dash v{d['version']} ({d['size']/1048576:.2f} MiB) | sha256={d['sha256'][:16]}...")
PYPUB
