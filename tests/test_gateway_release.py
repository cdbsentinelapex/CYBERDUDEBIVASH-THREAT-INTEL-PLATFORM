"""Gateway release script: offline checks with a fake Cloudflare tool and a local web server."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "ops" / "gateway_release" / "Publish-Gateway.ps1"
TEXT = SCRIPT.read_text(encoding="utf-8")
PIN = dict(re.findall(r"\[string\]\$(\w+) = '([^']*)'", TEXT))
NEW = "11111111-2222-4333-8444-555555555555"
OLD = PIN["ExpectedLive"]
LIVE = re.search(r'^LIVE = "([0-9a-f]{40})"', TEXT, re.M)[1]
PWSH = os.environ.get("CDB_PWSH") or shutil.which("pwsh")
SETTINGS = [{"type": "secret_text", "name": "A"}, {"type": "plain_text", "name": "V", "text": "1"}, {"type": "kv_namespace", "name": "K", "namespace_id": "n"},
            {"type": "durable_object_namespace", "name": "D", "class_name": "C", "namespace_id": "d"}]
SWITCH = {"type": "plain_text", "name": "MALWARE_TITAN_ENABLED", "text": "false"}


@pytest.fixture(scope="module")
def tool(tmp_path_factory):
    path = tmp_path_factory.mktemp("tool") / "tool.py"
    path.write_text(TEXT.split("$Python = @'\n")[1].split("\n'@")[0], encoding="utf-8")
    return lambda *a: subprocess.run([sys.executable, "-B", str(path), *map(str, a)], capture_output=True, text=True, timeout=60)


def test_pins_name_the_reviewed_source_and_nothing_risky_is_run():
    assert re.fullmatch(r"[0-9a-f]{64}", PIN["Bundle"])
    git = subprocess.run(["git", "rev-parse", f"{PIN['Sha']}:workers/intel-gateway"], cwd=REPO, capture_output=True, text=True)
    if git.returncode == 0:
        assert git.stdout.strip() == PIN["Tree"]
    assert not re.search(r"secret (put|delete|bulk)|purge|wrangler deploy (?!--dry-run)|--no-bundle|kv key|r2 object", TEXT)


def test_prepare_stamps_the_version_and_refuses_an_unexpected_file(tool, tmp_path):
    src = tmp_path / "in" / "src"
    src.mkdir(parents=True)
    body = (REPO / "workers/intel-gateway/src/build-info.js").read_text(encoding="utf-8")
    (src / "build-info.js").write_text(body, encoding="utf-8")
    assert tool("prepare", "c" * 40, "t", "run-1", tmp_path / "out", tmp_path / "in").returncode == 0
    out = (tmp_path / "out/src/build-info.js").read_text(encoding="utf-8")
    assert "c" * 40 in out and '"run-1"' in out and "development" not in re.findall(r'DEPLOY_COMMIT_SHA = "(\w+)"', out)
    (src / "build-info.js").write_text("export const X = 1;\n", encoding="utf-8")
    assert "unexpected form" in tool("prepare", "c" * 40, "t", "run-1", tmp_path / "out2", tmp_path / "in").stderr


@pytest.mark.parametrize("new, ok", [
    (SETTINGS, True), (SETTINGS + [SWITCH], False), (SETTINGS[1:], False),
    (SETTINGS + [{"type": "plain_text", "name": "OTHER", "text": "x"}], False), ([{**b, "text": "2"} if b["name"] == "V" else b for b in SETTINGS], False)])
def test_settings_must_stay_the_same(tool, tmp_path, new, ok):
    for name, rows in (("old", SETTINGS), ("new", new)):
        (tmp_path / name).write_text(json.dumps({"resources": {"bindings": rows}}), encoding="utf-8")
    assert (tool("bindings", tmp_path / "old", tmp_path / "new").returncode == 0) is ok


def pack(*names):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name in names:
            info = tarfile.TarInfo(name)
            info.size = 2
            tar.addfile(info, io.BytesIO(b"ok"))
    return out.getvalue()


@pytest.mark.parametrize("names, right_hash, ok", [(["package/lib/main.js"], True, True), (["package/lib/main.js"], False, False), (["package/../../x"], True, False), (["other/x"], True, False)])
def test_the_build_tool_is_replaced_only_by_the_reviewed_one(tool, tmp_path, names, right_hash, ok):
    (tmp_path / "tool.tgz").write_bytes(pack(*names))
    old = tmp_path / "pkg/node_modules/esbuild/bin/esbuild"
    old.parent.mkdir(parents=True)
    old.write_text("old")
    want = hashlib.sha512((tmp_path / "tool.tgz").read_bytes()).hexdigest() if right_hash else "0" * 128
    run = tool("buildtool", tmp_path / "pkg", (tmp_path / "tool.tgz").as_uri(), want)
    assert (run.returncode == 0) is ok and (tmp_path / "pkg/node_modules/esbuild/lib/main.js").exists() is ok and not (tmp_path / "x").exists()
    assert old.exists() is (not right_hash)


FAKE = r'''
import json, os, pathlib, sys
state = pathlib.Path(os.environ["FAKE_STATE"]); s = json.loads(state.read_text()); a = sys.argv[1:]
a = a[a.index("wrangler") + 1:] if "wrangler" in a else a
def version(i): return {"id": i, "number": 2 if i == s["new"] else 1, "resources": {"bindings": s["settings"]}}
if a[:1] == ["ci"]: pass
elif a[0] == "deploy":
    assert "--dry-run" in a; out = pathlib.Path(a[a.index("--outdir") + 1]); out.mkdir(); (out / "production-entry.js").write_text("bundle")
elif a[:2] == ["deployments", "status"]: print(json.dumps({"versions": s["live"]}))
elif a[:2] == ["versions", "list"]: print(json.dumps([version(i) for i in s["versions"]]))
elif a[:2] == ["versions", "view"]: print(json.dumps(version(a[2])))
elif a[:2] == ["versions", "upload"]: s["versions"].append(s["new"]); print("Worker Version ID: " + s["new"])
elif a[:2] == ["versions", "deploy"]:
    s["live"] = [{"version_id": x.split("@")[0], "percentage": int(x.split("@")[1])} for x in a[2:] if "@" in x]; s["log"].append(s["live"])
else: sys.exit("unexpected " + " ".join(a))
state.write_text(json.dumps(s))
'''


@pytest.mark.skipif(not PWSH or os.name == "nt", reason="needs PowerShell 7 on Linux or macOS")
@pytest.mark.parametrize("case", ["check", "good", "bad test", "bad live", "other live version"])
def test_whole_script(case, tmp_path):
    state = tmp_path / "state.json"
    live = NEW.replace("1", "2") if case == "other live version" else OLD
    state.write_text(json.dumps({"new": NEW, "versions": [OLD], "live": [{"version_id": live, "percentage": 100}], "settings": SETTINGS, "log": []}))
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (tmp_path / "fake.py").write_text(FAKE)
    for name, target in (("npm", f'"{sys.executable}" "{tmp_path / "fake.py"}"'), ("npx", f'"{sys.executable}" "{tmp_path / "fake.py"}"'), ("python", f'"{sys.executable}"')):
        (bin_ / name).write_text(f'#!/bin/sh\nexec {target} "$@"\n')
        (bin_ / name).chmod(0o755)

    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            path, override = self.path.split("?")[0], self.headers.get("Cloudflare-Workers-Version-Overrides", "")
            main = json.loads(state.read_text())["live"]
            new = NEW in override or [v["version_id"] for v in main if v["percentage"] == 100] == [NEW]
            code, body = (200, {"status": "ok"}) if path in ("/api/health", "/api/health/live") else (401, {"error": "authentication_required"})
            if path == "/api/health/live":
                body = {"deploy_commit_sha": PIN["Sha"] if new else LIVE, "deploy_run_id": f"gateway-release-{PIN['Sha'][:9]}" if new else "local"}
            elif new and path.endswith("malware-titan/capabilities"):
                code, body = 200, {"enabled": False}
            elif new and path == "/feed.json" and (case == "bad test" or case == "bad live" and not override):
                code = 200
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    package = pack("package/lib/main.js")
    (tmp_path / "tool.tgz").write_bytes(package)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {**os.environ, "PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}", "FAKE_STATE": str(state), "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
    env.pop("CDB_VERIFY_PAID_KEY", None)
    try:
        run = subprocess.run([PWSH, "-NoProfile", "-File", str(SCRIPT), "-Root", str(tmp_path / "work"), "-SourceDir", str(REPO / "workers/intel-gateway"),
                              "-Site", f"http://127.0.0.1:{server.server_port}", "-Bundle", hashlib.sha256(b"bundle").hexdigest(), "-Tries", "1", "-Wait", "0",
                              "-ToolUrl", (tmp_path / "tool.tgz").as_uri(), "-ToolHash", hashlib.sha512(package).hexdigest(),
                              *(["-CheckOnly"] if case == "check" else [])], env=env, capture_output=True, text=True, timeout=120)
    finally:
        server.shutdown()
    end, out = json.loads(state.read_text()), run.stdout + run.stderr
    steps = [[(v["version_id"], v["percentage"]) for v in d] for d in end["log"]]
    test, switch, back = [(NEW, 0), (OLD, 100)], [(NEW, 100)], [(OLD, 100)]
    want, code, words = {"check": ([], 0, "CHECKS PASSED"), "good": ([test, switch], 0, "PUBLISHED"), "bad test": ([test, back], 1, "ROLLED BACK"),
                         "bad live": ([test, switch, back], 1, "ROLLED BACK"), "other live version": ([], 1, "NOT PUBLISHED")}[case]
    assert steps == want and run.returncode == code and words in out, out
    assert end["versions"] == ([OLD] if case in ("check", "other live version") else [OLD, NEW])
