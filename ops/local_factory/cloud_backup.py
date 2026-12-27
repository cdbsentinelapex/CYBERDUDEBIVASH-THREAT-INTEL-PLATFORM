"""Encrypted weekly backup of the customer data on Cloudflare and of this computer's own scripts, state and job definitions.

  setup   --home DIR --copy-to DIR   make the recovery code, show it once, and remember where the second copy goes
  run     --home DIR                 make a backup, open it again as a test, and copy it to the second place
  verify  --home DIR                 open the newest second copy and check every file in it
  code    --home DIR                 show the recovery code again (only on this computer, only this Windows account)
  restore --file F --to DIR          unpack a backup, on any computer with Python and Node.js. Asks for the recovery code

It only reads from Cloudflare. Restoring there is a separate, manual step: kv/*.json is the format of `wrangler kv bulk put`,
d1/*.sql that of `wrangler d1 execute --file`. Reads are capped (LIMITS), because the account is billed by use: over a cap,
the run stops with an error and is never reported as complete. Not included: Worker secrets (Cloudflare never returns them),
report and feed files (large, and made again by the publisher), rate limits and analytics, and files that hold credentials.
Exit code 0: backup and second copy are fine. 3: the backup is fine, but the second place was not reachable.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE))   # `python -I` leaves the script folder out

API = "https://api.cloudflare.com/client/v4"
KV = ("API_KEYS_KV", "REVENUE_CRM_KV", "EMAIL_QUEUE_KV", "SWARM_MISSIONS_KV")
D1 = ("sentinel-crm", "sentinel-apex-core")
LIMITS = {"keys": 5000, "d1_bytes": 20_000_000, "file": 5_000_000, "files": 100_000_000}
KEEP = 12
COMPUTER = (r"C:\CDB\ops", r"C:\CDB\factory-live\portable\state")
SKIP_FOLDERS = {"secrets", "logs", "backups", "archive", "tmp", "cache", "node_modules", ".git", "__pycache__", "cloud-backup"}
SKIP_FILES = re.compile(r"credential|secret|token|password|\.dpapi$|^\.env|\.(pem|key|pfx|p12|lock)$", re.I)
MAGIC = b"CDBBAK1\n"
NAME = re.compile(r"cdb-backup-\d{8}T\d{6}Z\.cdbbak")
# AES-256-GCM in Node.js, which this computer already has and lets run. First 32 bytes of the input: the key.
CRYPTO = """const c=require('crypto'),i=require('fs').readFileSync(0),k=i.subarray(0,32),d=i.subarray(32),m=Buffer.from('CDBBAK1\\n');
if(process.argv[1]==='seal'){const v=c.randomBytes(12),e=c.createCipheriv('aes-256-gcm',k,v);e.setAAD(m);const b=Buffer.concat([e.update(d),e.final()]);
process.stdout.write(Buffer.concat([v,e.getAuthTag(),b]))}else{const e=c.createDecipheriv('aes-256-gcm',k,d.subarray(0,12),{authTagLength:16});e.setAAD(m);
e.setAuthTag(d.subarray(12,28));let b;try{b=Buffer.concat([e.update(d.subarray(28)),e.final()])}catch{process.exit(9)}process.stdout.write(b)}"""


class Stop(Exception):
    pass


# --- encryption ---------------------------------------------------------------------------------------------------------
def new_code() -> str:
    text = base64.b32encode(secrets.token_bytes(20)).decode()   # 160 random bits
    return "-".join(text[i:i + 4] for i in range(0, 32, 4))


def key(code: str, salt: bytes) -> bytes:
    text = re.sub(r"[\s-]", "", code).upper()
    if not re.fullmatch(r"[A-Z2-7]{32}", text):
        raise Stop("This is not a recovery code. It has 8 groups of 4 letters or digits")
    return hmac.new(base64.b32decode(text), MAGIC + salt, hashlib.sha256).digest()


def node(mode: str, data: bytes) -> bytes:
    program = shutil.which("node")
    if not program:
        raise Stop("Node.js was not found")
    run = subprocess.run([program, "-e", CRYPTO, mode], input=data, capture_output=True, timeout=300)
    if run.returncode == 9:
        raise Stop("The backup cannot be opened: the recovery code does not fit, or the file is damaged")
    if run.returncode:
        raise Stop(f"Node.js could not process the backup (code {run.returncode})")
    return run.stdout


def seal(code: str, data: bytes) -> bytes:
    salt = secrets.token_bytes(16)
    return MAGIC + salt + node("seal", key(code, salt) + data)


def unseal(code: str, data: bytes) -> bytes:
    if not data.startswith(MAGIC):
        raise Stop("This file is not one of these backups")
    return node("open", key(code, data[8:24]) + data[24:])


# --- Cloudflare, read only ----------------------------------------------------------------------------------------------
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):   # never send the sign-in to another address
        return None


def sign_in() -> str:
    """The existing wrangler sign-in. Kept in memory only; wrangler's own log goes to a folder that is removed."""
    npx = shutil.which("npx.cmd") or shutil.which("npx")
    if not npx:
        raise Stop("Node.js was not found")
    with tempfile.TemporaryDirectory() as folder:
        run = subprocess.run([npx, "--yes", "wrangler@4.177.0", "auth", "token", "--json"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                             stdin=subprocess.DEVNULL, cwd=folder, timeout=240, env={**os.environ, "WRANGLER_SEND_METRICS": "false", "WRANGLER_LOG_PATH": folder})
    try:
        return json.loads(run.stdout[run.stdout.index("{"):])["token"]
    except (ValueError, KeyError):
        raise Stop("Cloudflare sign-in is missing. Run: npx.cmd --yes wrangler@4.177.0 login") from None


class Cloudflare:
    def __init__(self, token: str, api: str = API):
        self.token, self.api, self.opener = token, api, urllib.request.build_opener(NoRedirect)
        accounts = self.call("/accounts")["result"]
        if len(accounts) != 1:
            raise Stop(f"The Cloudflare sign-in shows {len(accounts)} accounts, not one")
        self.base = f"/accounts/{accounts[0]['id']}"

    def call(self, path: str, body=None, raw: bool = False):
        """Errors name the kind of request only: a path can hold a customer's key."""
        headers = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json", "User-Agent": "cdb-cloud-backup/1"}
        data = None if body is None else json.dumps(body).encode()
        for attempt in range(3):
            try:
                with self.opener.open(urllib.request.Request(self.api + path, data=data, headers=headers), timeout=60) as r:
                    answer = r.read()
                if raw:
                    return answer
                answer = json.loads(answer)
                if not answer.get("success"):
                    raise Stop("Cloudflare refused a request")
                return answer
            except urllib.error.HTTPError as err:
                if attempt == 2 or err.code not in (429, 500, 502, 503, 504):
                    raise Stop(f"Cloudflare answered {err.code}") from None
            except (OSError, ValueError) as err:
                if attempt == 2:
                    raise Stop(f"Cloudflare could not be reached ({type(err).__name__})") from None
            time.sleep(5 * 3 ** attempt)

    def kv(self, now: float) -> dict:
        spaces = {n["title"]: n["id"] for n in self.call(f"{self.base}/storage/kv/namespaces?per_page=100")["result"]}
        return {name: self.space(name, spaces.get(name), now) for name in KV}

    def space(self, name: str, ident, now: float) -> list:
        if not ident:
            raise Stop(f"{name} was not found on Cloudflare")
        base, rows, cursor = f"{self.base}/storage/kv/namespaces/{ident}", [], ""
        while True:
            page = self.call(f"{base}/keys?" + urllib.parse.urlencode({"limit": 1000, **({"cursor": cursor} if cursor else {})}))
            rows += page["result"]
            cursor = (page.get("result_info") or {}).get("cursor") or ""
            if len(rows) > LIMITS["keys"] or cursor and len(rows) >= LIMITS["keys"]:
                raise Stop(f"{name} has more than {LIMITS['keys']} entries. The limit protects against costs; it needs a decision")
            if not cursor:
                break
        rows = [r for r in rows if not r.get("expiration") or r["expiration"] > now + 86400]   # gone within a day anyway
        out, gone = [], 0
        for start in range(0, len(rows), 100):
            part = rows[start:start + 100]
            values = self.call(f"{base}/bulk/get", {"keys": [r["name"] for r in part], "type": "text"})["result"]["values"]
            for row in part:
                value = values.get(row["name"])
                if value is None:
                    gone += 1   # deleted since the list was read
                    continue
                entry = {"key": row["name"], "value": value}
                if "\ufffd" in value:   # not text: read the exact bytes
                    entry.update(value=base64.b64encode(self.call(f"{base}/values/{urllib.parse.quote(row['name'], safe='')}", raw=True)).decode(), base64=True)
                entry.update({k: row[k] for k in ("expiration", "metadata") if row.get(k)})
                out.append(entry)
        if gone > 5:
            raise Stop(f"{name}: {gone} entries were not returned")
        return out

    def d1(self) -> dict:
        found = {d["name"]: d for d in self.call(f"{self.base}/d1/database?per_page=100")["result"]}
        out = {}
        for name in D1:
            if name not in found:
                raise Stop(f"The database {name} was not found on Cloudflare")
            if (found[name].get("file_size") or 0) > LIMITS["d1_bytes"]:   # an export holds up the database while it runs
                raise Stop(f"The database {name} is larger than the limit")
            body = {"output_format": "polling"}
            for _ in range(120):
                state = self.call(f"{self.base}/d1/database/{found[name]['uuid']}/export", body)["result"]
                if state.get("status") == "complete":
                    break
                if state.get("status") == "error":
                    raise Stop(f"Cloudflare could not export {name}")
                body["current_bookmark"] = state.get("at_bookmark")
                time.sleep(1)
            else:
                raise Stop(f"The export of {name} took too long")
            url = state["result"]["signed_url"]
            if not url.startswith("https://") and self.api == API:
                raise Stop("The export has an unexpected address")
            try:
                out[name] = urllib.request.urlopen(url, timeout=120).read()   # no sign-in: the address itself is the permission
            except OSError as err:
                raise Stop(f"The export of {name} could not be downloaded ({type(err).__name__})") from None
        return out


# --- this computer ------------------------------------------------------------------------------------------------------
def computer(roots) -> tuple[dict, int]:
    """Small files that exist nowhere else. Returns them and the number left out for size or because they were in use."""
    found, left_out = [], 0
    for root in map(Path, roots):
        for folder, folders, names in os.walk(root):
            folders[:] = [f for f in folders if f.lower() not in SKIP_FOLDERS and not (Path(folder) / f).is_junction() and not (Path(folder) / f).is_symlink()]
            for name in names:
                path = Path(folder) / name
                if SKIP_FILES.search(name) or path.is_symlink():
                    continue
                try:
                    found.append((path.stat().st_size, path))
                except OSError:
                    left_out += 1
    files, total = {}, 0
    for size, path in sorted(found):
        if size > LIMITS["file"] or total + size > LIMITS["files"]:
            left_out += 1
            continue
        try:
            files["computer/" + path.as_posix().replace(":", "").lstrip("/")] = path.read_bytes()
            total += size
        except OSError:
            left_out += 1
    return files, left_out


def jobs() -> bytes:
    run = subprocess.run(["schtasks.exe", "/query", "/xml", "ONE"], capture_output=True, timeout=120)
    if run.returncode or not run.stdout:
        raise Stop("The scheduled jobs could not be read")
    return run.stdout


# --- backup -------------------------------------------------------------------------------------------------------------
def pack(files: dict, now: float) -> bytes:
    files = {**files, "manifest.json": json.dumps({"made": stamp(now), "sha256": {n: hashlib.sha256(b).hexdigest() for n, b in files.items()}}, indent=1).encode()}
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(body), int(now)
            tar.addfile(info, io.BytesIO(body))
    return out.getvalue()


def unpack(data: bytes) -> dict:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        files = {m.name: tar.extractfile(m).read() for m in tar if m.isfile()}
    want = json.loads(files["manifest.json"])["sha256"]
    if want != {n: hashlib.sha256(b).hexdigest() for n, b in files.items() if n != "manifest.json"}:
        raise Stop("The backup is not complete")
    return files


def stamp(now: float) -> str:
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def backups(folder: Path) -> list:
    return sorted(p for p in folder.glob("cdb-backup-*.cdbbak") if NAME.fullmatch(p.name))


def write(path: Path, data: bytes) -> None:
    part = path.with_suffix(".part")
    part.write_bytes(data)
    os.replace(part, path)
    if path.read_bytes() != data:
        path.unlink()
        raise OSError("the written file differs")


def second_copy(local: Path, target: Path) -> bool:
    """Copies every backup that is missing there, with the tool that opens them. False when the place is not reachable."""
    try:
        if not target.is_dir():
            return False
        for path in backups(local):
            if not (target / path.name).exists() or (target / path.name).stat().st_size != path.stat().st_size:
                write(target / path.name, path.read_bytes())
        write(target / "cloud_backup.py", Path(__file__).read_bytes())
        write(target / "HOW-TO-RESTORE.txt", (__doc__ + "\nOn any computer with Python 3.12 or newer and Node.js:\n"
              "  python cloud_backup.py restore --file <newest cdb-backup file> --to <new empty folder>\n").encode())
        for old in backups(target)[:-KEEP]:
            old.unlink()
        return True
    except OSError:
        return False


def stored(home: Path) -> tuple[str, Path]:
    from uptime_check import unprotect
    try:
        config = json.loads((home / "config.json").read_text(encoding="utf-8"))
        return unprotect(base64.b64decode((home / "code.txt").read_text(encoding="ascii"))).decode(), Path(config["copy_to"])
    except FileNotFoundError:
        raise Stop("The backup is not set up yet") from None


def log(home: Path, text: str) -> None:
    with (home / "backup.log").open("a", encoding="utf-8") as out:
        out.write(f"{stamp(time.time())} {text}\n")
    print(text)


def run(home: Path, roots=COMPUTER, cloud=None, read_jobs=jobs) -> int:
    code, target = stored(home)
    local = home / "backups"
    local.mkdir(exist_ok=True)
    now = time.time()
    try:
        cloud = cloud or Cloudflare(sign_in())
        spaces, databases = cloud.kv(now), cloud.d1()
        files, left_out = computer(roots)
        files |= {f"kv/{n}.json": json.dumps(rows, ensure_ascii=False).encode() for n, rows in spaces.items()}
        files |= {f"d1/{n}.sql": body for n, body in databases.items()}
        files["scheduled-jobs.xml"] = read_jobs()
        path = local / f"cdb-backup-{stamp(now)}.cdbbak"
        write(path, seal(code, pack(files, now)))
        unpack(unseal(code, path.read_bytes()))   # a backup counts only when it opens again
    except Exception as err:
        log(home, f"FAILED: {err if isinstance(err, Stop) else type(err).__name__}. Older backups stay as they are")
        return 2
    for old in backups(local)[:-KEEP]:
        old.unlink()
    log(home, f"BACKUP OK: {sum(map(len, spaces.values()))} customer data entries, {len(databases)} databases, "
              f"{len([n for n in files if n.startswith('computer/')])} files of this computer ({left_out} too large or in use), {path.stat().st_size / 1e6:.1f} MB, opened again as a test")
    if not second_copy(local, target):
        log(home, "SECOND COPY WAITING: the place for it was not reachable. The next run copies it")
        return 3
    log(home, f"SECOND COPY OK: {len(backups(target))} backups there")
    return 0


def confirm_code(code: str, ask=getpass.getpass, clear=lambda: os.system("cls" if os.name == "nt" else "clear")) -> None:
    print("\nRECOVERY CODE. Write it on paper or save it in your phone's password manager.\nWithout it, nobody can open the backups once this computer is gone."
          f"\nNever send it to anyone, and make no screenshot.\n\n    {code}\n")
    ask("Saved? Press Enter. The code then disappears from this window: ")
    clear()
    print("\033[3J", end="")   # also from the part that can be scrolled back
    groups = code.split("-")
    for number in (3, 7):
        for _ in range(3):
            if ask(f"Type group {number} of the code (it stays invisible): ").strip().upper() == groups[number - 1]:
                break
        else:
            raise Stop("The code was not confirmed. Nothing was set up")


def setup(home: Path, target: Path, confirm=confirm_code) -> int:
    from uptime_check import protect, unprotect
    if not target.is_dir():
        raise Stop("The folder for the second copy does not exist")
    probe = target / f"cdb-write-test-{secrets.token_hex(4)}"
    try:
        probe.write_bytes(b"x")
        probe.unlink()
    except OSError:
        raise Stop("The folder for the second copy cannot be written") from None
    if not (home / "code.txt").exists():   # a new code would leave the older backups with another one
        code = new_code()
        sealed = protect(code.encode())
        if unprotect(sealed).decode() != code or unpack(unseal(code, seal(code, pack({"a": b"b"}, 0))))["a"] != b"b":
            raise Stop("Encryption does not work here. Nothing was set up")
        confirm(code)
        (home / "code.txt").write_text(base64.b64encode(sealed).decode(), encoding="ascii")
    (home / "config.json").write_text(json.dumps({"copy_to": str(target)}), encoding="utf-8")
    print("SET UP.")
    return 0


def verify(home: Path) -> int:
    code, target = stored(home)
    found = backups(target) if target.is_dir() else []
    if not found:
        raise Stop("No backup was found in the second place")
    files = unpack(unseal(code, found[-1].read_bytes()))
    print(f"VERIFIED: {found[-1].name} opens, and all {len(files) - 1} files in it are intact")
    return 0


def restore(file: Path, to: Path, ask=getpass.getpass) -> int:
    if to.exists() and any(to.iterdir()):
        raise Stop("The folder is not empty")
    files, now = unpack(unseal(ask("Recovery code (it stays invisible): "), file.read_bytes())), time.time()
    for name, body in files.items():
        path = (to / name).resolve()
        if not path.is_relative_to(to.resolve()):
            raise Stop("The backup has an unexpected file name")
        if name.startswith("kv/"):   # Cloudflare refuses a whole upload that has an expired entry
            body = json.dumps([r for r in json.loads(body) if r.get("expiration", now + 999) > now + 120], ensure_ascii=False).encode()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    print(f"RESTORED: {len(files)} files. The folder now holds customer data that is not encrypted. Delete it when you are done")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("setup", "run", "verify", "code", "restore"))
    parser.add_argument("--home", type=Path, default=HERE)
    parser.add_argument("--copy-to", type=Path)
    parser.add_argument("--file", type=Path)
    parser.add_argument("--to", type=Path)
    args = parser.parse_args(argv)
    if args.command == "restore":
        if not args.file or not args.to:
            parser.error("restore needs --file and --to")
        return restore(args.file, args.to)
    if args.command == "setup":
        if not args.copy_to:
            parser.error("setup needs --copy-to")
        return setup(args.home, args.copy_to)
    if args.command == "code":
        confirm_code(stored(args.home)[0])
        return 0
    if args.command == "verify":
        return verify(args.home)
    from locking import FileLock
    lock = FileLock(args.home / "run.lock")
    if not lock.try_acquire():
        raise Stop("A backup is already running")
    try:
        return run(args.home)
    finally:
        lock.release()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Stop as stop:
        print(f"STOPPED: {stop}", file=sys.stderr)
        sys.exit(2)
