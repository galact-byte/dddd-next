#!/usr/bin/env bash
set -euo pipefail

# Root ./... excludes tests belonging to nested Go modules.
go test -p=2 -mod=readonly -count=1 -v \
  github.com/projectdiscovery/nuclei/v3/lib \
  -run '^TestControlled(StartupSkipsUpdateRequests|InteractshClientSurvivesTargetProxy)$'
go test -p=2 -mod=readonly -count=1 -v \
  github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless/engine \
  -run '^Test(PipeCDP|ControlledBrowserRejectsExternalCDP)'

# The DNS guard launches go list itself. Give both processes the production
# dependency graph, without modifying the nested module or the module cache.
"${PYTHON:-python3}" - <<'PY'
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

repo = Path.cwd()
module = "github.com/projectdiscovery/retryabledns"
manifest = (repo / "go.mod").read_text(encoding="utf-8")
manifest = re.sub(r"^module\s+\S+", f"module {module}", manifest, flags=re.MULTILINE)
manifest = re.sub(r"^\s*" + re.escape(module) + r"\s+v\S+[^\n]*\n", "", manifest, flags=re.MULTILINE)
manifest = re.sub(r"^replace " + re.escape(module) + r" =>[^\n]*\n", "", manifest, flags=re.MULTILINE)
manifest = re.sub(r"=> \./(third_party/\S+)",
                  lambda match: "=> " + json.dumps((repo / match[1]).as_posix()), manifest)
with tempfile.TemporaryDirectory(prefix="dddd-module-tests-") as folder:
    modfile = Path(folder) / "guard.mod"
    modfile.write_text(manifest, encoding="utf-8")
    modfile.with_suffix(".sum").write_bytes((repo / "go.sum").read_bytes())
    # Auto-selection runs before GOFLAGS can redirect the nested module file.
    environment = dict(os.environ,
                       GOTOOLCHAIN=subprocess.check_output(["go", "env", "GOVERSION"], text=True).strip(),
                       GOFLAGS=shlex.join(["-mod=mod", f"-modfile={modfile}"]))
    subprocess.run(["go", "test", "-p=2", "-count=1", "-v", "-run",
                    "^TestResolverConnectionsGoThroughDial$", "."],
                   cwd=repo / "third_party/retryabledns", env=environment, check=True)
PY
