#!/usr/bin/env python3
"""Configure or run the local evaluation service for a local Convex backend."""
import os
import secrets
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
os.chdir(root)
private = root / ".env.local-service"
env_file = root / ".env.local"


def read(path):
    values = {}
    if path.exists():
        for line in path.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                values[k.strip()] = v.strip().strip('"')
    return values


if "--serve" in sys.argv:
    config = read(private)
    if not config.get("TAINTLINE_SHARED_SECRET"):
        raise SystemExit("Run python scripts/setup_local.py first.")
    os.environ.update(config)
    os.execv(sys.executable, [sys.executable, "-m", "taintline.service"])

deployment = read(env_file).get("CONVEX_DEPLOYMENT", "")
if not deployment.startswith(("local:", "anonymous:")):
    raise SystemExit("This script configures local Convex deployments only.")

secret = read(private).get("TAINTLINE_SHARED_SECRET") or secrets.token_hex(32)
fd = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    f.write("TAINTLINE_SHARED_SECRET=" + secret + chr(10))

cli = root / "node_modules" / ".bin" / ("convex.cmd" if os.name == "nt" else "convex")
for name, val in {
    "TAINTLINE_SHARED_SECRET": secret,
    "TAINTLINE_EVALUATOR_URL": "http://127.0.0.1:8787/api/evaluate",
}.items():
    subprocess.run([str(cli), "env", "set", name], input=val, text=True, check=True, stdout=subprocess.DEVNULL)
print("Local services configured. Start evaluation with: python scripts/setup_local.py --serve")
