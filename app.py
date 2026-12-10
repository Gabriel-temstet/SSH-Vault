#!/usr/bin/env python3
"""SSHVault - client SSH multi-onglets avec coffre chiffré (type MTPuTTY / Termius).

Fonctionne sur Windows / macOS / Linux, AMD64 et ARM64.
UI locale (127.0.0.1 uniquement) servie dans le navigateur, terminaux xterm.js.
"""
import argparse
import asyncio
import base64
import hashlib
import io
import json
import os
import secrets
import shutil
import sys
import threading
import time
import uuid
import webbrowser
from pathlib import Path

import paramiko
from aiohttp import WSMsgType, web
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

APP = "SSHVault"
MAGIC = b"SSHV1"
SCRYPT_N = 2 ** 17  # ~128 Mo de RAM, ~0.5 s : coûteux pour un attaquant
SECRETS = ("password", "key", "passphrase")
AUTHS = ("password", "key", "agent")
BASE = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
STATIC = BASE / "static"


def default_home() -> Path:
    if os.environ.get("SSHVAULT_HOME"):
        return Path(os.environ["SSHVAULT_HOME"])
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA", Path.home())) / APP
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / APP.lower()


# --------------------------------------------------------------------------
# Coffre chiffré : scrypt -> AES-256-GCM, écriture atomique + sauvegarde .bak
# --------------------------------------------------------------------------
class Vault:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.key = self.salt = self.data = None
        self.mu = threading.RLock()

    @property
    def exists(self):
        return self.path.exists()

    @property
    def unlocked(self):
        return self.data is not None

    @staticmethod
    def _kdf(pw: str, salt: bytes) -> bytes:
        return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=8, p=1).derive(pw.encode())

    def create(self, pw: str):
        with self.mu:
            self.salt = os.urandom(16)
            self.key = self._kdf(pw, self.salt)
            self.data = {"hosts": [], "known_hosts": {}, "settings": {"lock_minutes": 15}}
            self._save()

    def unlock(self, pw: str):
        raw = self.path.read_bytes()
        if raw[:5] != MAGIC:
            raise ValueError("Fichier de coffre invalide")
        salt, nonce, ct = raw[5:21], raw[21:33], raw[33:]
        key = self._kdf(pw, salt)
        try:
            pt = AESGCM(key).decrypt(nonce, ct, MAGIC + salt)
        except InvalidTag:
            raise PermissionError("Mot de passe maître incorrect") from None
        with self.mu:
            self.salt, self.key, self.data = salt, key, json.loads(pt)

    def lock(self):
        with self.mu:
            self.key = self.data = None

    def change_password(self, old: str, new: str):
        with self.mu:
            if not secrets.compare_digest(self._kdf(old, self.salt), self.key):
                raise PermissionError("Mot de passe actuel incorrect")
            self.salt = os.urandom(16)
            self.key = self._kdf(new, self.salt)
            self._save()

    def _save(self):
        nonce = os.urandom(12)
        blob = MAGIC + self.salt + nonce + AESGCM(self.key).encrypt(
            nonce, json.dumps(self.data).encode(), MAGIC + self.salt)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        if self.path.exists():
            shutil.copy2(self.path, self.path.with_suffix(".bak"))
        os.replace(tmp, self.path)

    # ---- hôtes ----
    def get(self, hid):
        with self.mu:
            return next((h for h in self.data["hosts"] if h["id"] == hid), None)

    def public(self, h):
        d = {k: v for k, v in h.items() if k not in SECRETS}
        d["has_password"], d["has_key"] = bool(h.get("password")), bool(h.get("key"))
        d["fingerprint"] = self.data["known_hosts"].get(f"{h['host']}:{h['port']}", "")
        return d

    def list(self):
        with self.mu:
            return [self.public(h) for h in self.data["hosts"]]

    def upsert(self, h: dict):
        with self.mu:
            cur = self.get(h.get("id")) if h.get("id") else None
            c = {k: str(h.get(k, "")).strip() for k in
                 ("name", "group", "host", "user", "auth", "jump", "notes", "startup")}
            try:
                c["port"] = int(h.get("port") or 22)
            except ValueError:
                raise ValueError("Port invalide") from None
            if not c["host"] or not c["user"]:
                raise ValueError("Hôte et utilisateur obligatoires")
            if not 1 <= c["port"] <= 65535 or c["auth"] not in AUTHS:
                raise ValueError("Port ou méthode d'authentification invalide")
            c["name"] = c["name"] or c["host"]
            for s in SECRETS:  # champ vide = on garde le secret existant
                c[s] = h.get(s) or (cur or {}).get(s, "")
            if c["auth"] == "password":
                c["key"] = c["passphrase"] = ""
            elif c["auth"] == "key":
                c["password"] = ""
            else:
                c["password"] = c["key"] = c["passphrase"] = ""
            if cur:
                cur.update(c)
            else:
                c["id"] = uuid.uuid4().hex[:12]
                self.data["hosts"].append(c)
                cur = c
            self._save()
            return self.public(cur)

    def delete(self, hid):
        with self.mu:
            self.data["hosts"] = [h for h in self.data["hosts"] if h["id"] != hid]
            for h in self.data["hosts"]:
                if h.get("jump") == hid:
                    h["jump"] = ""
            self._save()

    def set_known(self, key, fp):
        with self.mu:
            self.data["known_hosts"][key] = fp
            self._save()

    def forget_known(self, hid):
        with self.mu:
            h = self.get(hid)
            if h:
                self.data["known_hosts"].pop(f"{h['host']}:{h['port']}", None)
                self._save()


# --------------------------------------------------------------------------
# SSH
# --------------------------------------------------------------------------
class TofuPolicy(paramiko.MissingHostKeyPolicy):
    """Première connexion : empreinte mémorisée dans le coffre. Changement : refus."""

    def __init__(self, vault, notes, host, port):
        self.vault, self.notes, self.k = vault, notes, f"{host}:{port}"

    def missing_host_key(self, client, hostname, key):
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        k = self.k
        known = self.vault.data["known_hosts"].get(k)
        if known is None:
            self.vault.set_known(k, fp)
            self.notes.append(f"Nouvelle empreinte enregistrée ({key.get_name()}) : {fp}")
        elif known != fp:
            raise paramiko.SSHException(
                f"ALERTE : l'empreinte de {k} a CHANGÉ (attendu {known}, reçu {fp}). "
                "Possible attaque MITM. Si le changement est légitime, utilisez "
                "« Oublier l'empreinte » dans la fiche de l'hôte.")


def load_pkey(pem: str, passphrase: str):
    last = None
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(pem), password=passphrase or None)
        except Exception as e:  # mauvais type ou mauvaise passphrase
            last = e
    raise paramiko.SSHException(f"Clé privée illisible (passphrase incorrecte ?) : {last}")


def open_ssh(vault, h, notes):
    opened = []

    def one(x, sock=None):
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(TofuPolicy(vault, notes, x["host"], x["port"]))
        kw = dict(hostname=x["host"], port=x["port"], username=x["user"], sock=sock,
                  timeout=15, banner_timeout=15, auth_timeout=20,
                  allow_agent=x["auth"] == "agent", look_for_keys=False)
        if x["auth"] == "password":
            kw["password"] = x["password"]
        elif x["auth"] == "key":
            kw["pkey"] = load_pkey(x["key"], x["passphrase"])
        c.connect(**kw)
        c.get_transport().set_keepalive(30)
        opened.append(c)
        return c

    try:
        sock = None
        if h.get("jump"):
            j = vault.get(h["jump"])
            if not j:
                raise paramiko.SSHException("Hôte de rebond introuvable")
            jc = one(j)
            sock = jc.get_transport().open_channel(
                "direct-tcpip", (h["host"], h["port"]), ("127.0.0.1", 0))
        return one(h, sock), opened
    except Exception:
        for c in opened:
            c.close()
        raise


# --------------------------------------------------------------------------
# Serveur web local
# --------------------------------------------------------------------------
def err(msg, status=400):
    return web.json_response({"error": msg}, status=status)


@web.middleware
async def guard(request, handler):
    host = request.headers.get("Host", "")
    if host.split(":")[0] not in ("127.0.0.1", "localhost"):  # anti DNS-rebinding
        return err("host", 403)
    if request.path.startswith(("/api/", "/ws/")):
        tok = request.headers.get("X-Token") or request.query.get("t", "")
        if not secrets.compare_digest(tok, request.app["token"]):
            return err("token", 403)
        if request.path.startswith("/ws/") and request.headers.get("Origin", f"http://{host}") != f"http://{host}":
            return err("origin", 403)
        request.app["last"] = time.time()
    resp = await handler(request)
    if not resp.prepared:
        resp.headers.update({
            "Cache-Control": "no-store",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": f"default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                       f"connect-src 'self' ws://{host}",
        })
    return resp


def need_unlocked(request):
    v = request.app["vault"]
    if not v.unlocked:
        raise web.HTTPUnauthorized(text=json.dumps({"error": "locked"}), content_type="application/json")
    return v


async def body(request):
    try:
        return await request.json()
    except Exception:
        raise web.HTTPBadRequest(text=json.dumps({"error": "JSON invalide"}), content_type="application/json")


async def index(request):
    return web.FileResponse(STATIC / "index.html")


async def status(request):
    v = request.app["vault"]
    return web.json_response({"exists": v.exists, "unlocked": v.unlocked})


async def unlock_or_init(request):
    app, v = request.app, request.app["vault"]
    pw = (await body(request)).get("password", "")
    loop = asyncio.get_running_loop()
    if request.path.endswith("/init"):
        if v.exists:
            return err("Le coffre existe déjà", 409)
        if len(pw) < 12:
            return err("Mot de passe maître : 12 caractères minimum")
        await loop.run_in_executor(None, v.create, pw)
        return web.json_response({"ok": True})
    await asyncio.sleep(min(app["fails"], 5))  # freinage anti brute-force
    try:
        await loop.run_in_executor(None, v.unlock, pw)
    except PermissionError as e:
        app["fails"] += 1
        return err(str(e), 401)
    except Exception as e:
        return err(str(e), 500)
    app["fails"] = 0
    return web.json_response({"ok": True})


async def lock(request):
    request.app["vault"].lock()
    return web.json_response({"ok": True})


async def hosts_list(request):
    return web.json_response(need_unlocked(request).list())


async def hosts_save(request):
    v = need_unlocked(request)
    try:
        return web.json_response(v.upsert(await body(request)))
    except ValueError as e:
        return err(str(e))


async def hosts_delete(request):
    need_unlocked(request).delete(request.match_info["id"])
    return web.json_response({"ok": True})


async def hosts_forget(request):
    need_unlocked(request).forget_known(request.match_info["id"])
    return web.json_response({"ok": True})


async def change_pw(request):
    v, b = need_unlocked(request), await body(request)
    if len(b.get("new", "")) < 12:
        return err("12 caractères minimum")
    try:
        await asyncio.get_running_loop().run_in_executor(None, v.change_password, b.get("old", ""), b["new"])
    except PermissionError as e:
        return err(str(e), 401)
    return web.json_response({"ok": True})


async def backup(request):
    need_unlocked(request)
    return web.Response(body=request.app["vault"].path.read_bytes(),
                        headers={"Content-Disposition": 'attachment; filename="sshvault-backup.enc"',
                                 "Content-Type": "application/octet-stream"})


async def quit_app(request):
    request.app["vault"].lock()
    request.app["stop"].set()
    return web.json_response({"ok": True})


async def ws_terminal(request):
    app, v = request.app, request.app["vault"]
    ws = web.WebSocketResponse(heartbeat=20)
    await ws.prepare(request)
    loop = asyncio.get_running_loop()
    h = v.get(request.match_info["id"]) if v.unlocked else None
    if not h:
        await ws.send_str("\r\n\x1b[31m[coffre verrouillé ou hôte introuvable]\x1b[0m\r\n")
        return ws
    cols, rows = int(request.query.get("cols", 80)), int(request.query.get("rows", 24))
    notes = []
    await ws.send_str(f"\x1b[90mConnexion à {h['user']}@{h['host']}:{h['port']}…\x1b[0m\r\n")
    clients = []
    try:
        client, clients = await loop.run_in_executor(None, open_ssh, v, dict(h), notes)
        chan = client.invoke_shell(term="xterm-256color", width=cols, height=rows)
    except Exception as e:
        await ws.send_str(f"\r\n\x1b[31m[échec] {e}\x1b[0m\r\n")
        await ws.close()
        return ws
    for n in notes:
        await ws.send_str(f"\x1b[33m{n}\x1b[0m\r\n")
    app["sessions"].add(ws)
    q = asyncio.Queue()

    def reader():
        try:
            while True:
                d = chan.recv(32768)
                if not d:
                    break
                loop.call_soon_threadsafe(q.put_nowait, d)
        except Exception:
            pass
        loop.call_soon_threadsafe(q.put_nowait, None)

    threading.Thread(target=reader, daemon=True).start()

    async def pump():
        while (d := await q.get()) is not None:
            await ws.send_bytes(d)
        await ws.send_str("\r\n\x1b[90m[session terminée]\x1b[0m\r\n")
        await ws.close()

    task = asyncio.create_task(pump())
    if h.get("startup"):
        chan.send(h["startup"] + "\n")
    try:
        async for msg in ws:
            if msg.type != WSMsgType.TEXT:
                continue
            m = json.loads(msg.data)
            if m["t"] == "i":
                await loop.run_in_executor(None, chan.sendall, m["d"].encode())
            elif m["t"] == "r":
                chan.resize_pty(width=int(m["c"]), height=int(m["r"]))
    finally:
        task.cancel()
        app["sessions"].discard(ws)
        chan.close()
        for c in clients:
            c.close()
    return ws


async def autolock(app):
    while True:
        await asyncio.sleep(15)
        v = app["vault"]
        if v.unlocked and not app["sessions"]:
            mins = v.data["settings"].get("lock_minutes", 15)
            if mins and time.time() - app["last"] > mins * 60:
                v.lock()


def make_app(home: Path) -> web.Application:
    app = web.Application(middlewares=[guard])
    app.update(vault=Vault(home / "vault.enc"), token=secrets.token_urlsafe(32), last=time.time(),
               fails=0, sessions=set(), stop=asyncio.Event())
    app.add_routes([
        web.get("/", index), web.static("/static", STATIC),
        web.get("/api/status", status), web.post("/api/init", unlock_or_init),
        web.post("/api/unlock", unlock_or_init), web.post("/api/lock", lock),
        web.get("/api/hosts", hosts_list), web.post("/api/hosts", hosts_save),
        web.delete("/api/hosts/{id}", hosts_delete), web.post("/api/hosts/{id}/forget", hosts_forget),
        web.post("/api/password", change_pw), web.get("/api/backup", backup),
        web.post("/api/quit", quit_app), web.get("/ws/{id}", ws_terminal),
    ])
    return app


async def run(args):
    home = Path(args.home) if args.home else default_home()
    app = make_app(home)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", args.port)
    await site.start()
    port = runner.addresses[0][1]
    url = f"http://127.0.0.1:{port}/#{app['token']}"
    print(f"{APP} — coffre : {home / 'vault.enc'}\nOuvrez : {url}\n(Ctrl+C pour quitter)", flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    t = asyncio.create_task(autolock(app))
    try:
        await app["stop"].wait()
    finally:
        t.cancel()
        await runner.cleanup()


def main():
    p = argparse.ArgumentParser(description=APP)
    p.add_argument("--port", type=int, default=0, help="port local (0 = aléatoire)")
    p.add_argument("--home", help="dossier du coffre (défaut : dossier de config de l'OS)")
    p.add_argument("--no-browser", action="store_true")
    try:
        asyncio.run(run(p.parse_args()))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
