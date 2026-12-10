"""Test de bout en bout : coffre, API, session SSH (faux serveur paramiko), TOFU, MITM."""
import asyncio, json, socket, sys, tempfile, threading
from pathlib import Path

import aiohttp
import paramiko
from aiohttp.test_utils import TestServer

sys.path.insert(0, str(Path(__file__).parent.parent))
import app as sv  # noqa: E402

sv.SCRYPT_N = 2 ** 14  # tests rapides


class FakeSSH(paramiko.ServerInterface):
    def __init__(self): self.ev = threading.Event()
    def check_auth_password(self, u, p): return paramiko.AUTH_SUCCESSFUL if (u, p) == ("bob", "s3cret!") else paramiko.AUTH_FAILED
    def get_allowed_auths(self, u): return "password"
    def check_channel_request(self, k, c): return paramiko.OPEN_SUCCEEDED
    def check_channel_pty_request(self, *a): return True
    def check_channel_shell_request(self, ch): self.ev.set(); return True


def start_ssh(hostkey, port=0):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(5)
    def serve():
        while True:
            try: c, _ = s.accept()
            except OSError: return
            def handle(c=c):
                t = paramiko.Transport(c); t.add_server_key(hostkey)
                srv = FakeSSH(); t.start_server(server=srv)
                ch = t.accept(10)
                if ch and srv.ev.wait(5):
                    ch.send(b"welcome\r\n")
                    while (d := ch.recv(1024)): ch.send(b"echo:" + d)
            threading.Thread(target=handle, daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    return s, s.getsockname()[1]


async def ws_read(ws, needle, t=8):
    buf = b""
    async with asyncio.timeout(t):
        while needle.encode() not in buf:
            m = await ws.receive()
            if m.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED): break
            buf += m.data if isinstance(m.data, bytes) else m.data.encode()
    return buf.decode(errors="replace")


async def main():
    home = Path(tempfile.mkdtemp())
    app = sv.make_app(home)
    srv = TestServer(app); await srv.start_server()
    base, H = f"http://127.0.0.1:{srv.port}", {"X-Token": app["token"]}
    key1 = paramiko.RSAKey.generate(2048)
    sock, sshport = start_ssh(key1)
    async with aiohttp.ClientSession() as s:
        async def call(m, u, j=None, h=H): 
            async with s.request(m, base + u, json=j, headers=h) as r: return r.status, await r.json(content_type=None)
        assert (await call("GET", "/api/status"))[1] == {"exists": False, "unlocked": False}
        assert (await call("GET", "/api/status", h={}))[0] == 403, "token requis"
        async with s.get(base + "/api/status", headers={**H, "Host": "evil.com"}) as r: assert r.status == 403, "anti DNS-rebinding"
        assert (await call("POST", "/api/init", {"password": "court"}))[0] == 400
        assert (await call("POST", "/api/init", {"password": "un-bon-mot-de-passe"}))[0] == 200
        await call("POST", "/api/lock")
        assert (await call("GET", "/api/hosts"))[0] == 401, "verrouillé après lock"
        assert (await call("POST", "/api/unlock", {"password": "faux"}))[0] == 401
        assert (await call("POST", "/api/unlock", {"password": "un-bon-mot-de-passe"}))[0] == 200
        st, h = await call("POST", "/api/hosts", {"name": "test", "group": "G", "host": "127.0.0.1", "port": sshport,
                                                  "user": "bob", "auth": "password", "password": "s3cret!"})
        assert st == 200 and "password" not in h and h["has_password"], h
        assert "s3cret" not in json.dumps((await call("GET", "/api/hosts"))[1]), "secret jamais renvoyé au navigateur"
        # édition sans retaper le secret
        await call("POST", "/api/hosts", {**h, "name": "test2", "password": ""})
        assert app["vault"].get(h["id"])["password"] == "s3cret!"

        async def term():
            return await s.ws_connect(f"{base}/ws/{h['id']}?t={app['token']}&cols=100&rows=30")
        ws = await term()
        out = await ws_read(ws, "welcome"); assert "Nouvelle empreinte" in out, out
        await ws.send_str(json.dumps({"t": "i", "d": "ping\n"}))
        assert "echo:ping" in await ws_read(ws, "echo:ping")
        await ws.send_str(json.dumps({"t": "r", "c": 120, "r": 40})); await ws.close()
        print("✔ session SSH + TOFU + écho OK")

        # WS sans bon Origin -> refusé
        try:
            await s.ws_connect(f"{base}/ws/{h['id']}?t={app['token']}", headers={"Origin": "http://evil.com"}); assert False
        except aiohttp.WSServerHandshakeError as e: assert e.status == 403
        # MITM : nouvelle clé hôte sur le même port
        sock.shutdown(socket.SHUT_RDWR); sock.close(); await asyncio.sleep(.5)
        start_ssh(paramiko.RSAKey.generate(2048), sshport)
        ws = await term()
        assert "CHANGÉ" in await ws_read(ws, "CHANGÉ"), "MITM non détecté"
        await ws.close()
        print("✔ changement d'empreinte (MITM) refusé")
        assert (await call("POST", f"/api/hosts/{h['id']}/forget"))[0] == 200
        ws = await term(); assert "welcome" in await ws_read(ws, "welcome"); await ws.close()
        print("✔ « oublier l'empreinte » puis reconnexion OK")
    # fichier chiffré : aucun clair
    raw = (home / "vault.enc").read_bytes()
    for needle in (b"s3cret", b"127.0.0.1", b"bob", b"test2"): assert needle not in raw, needle
    # altération détectée
    bad = bytearray(raw); bad[-5] ^= 1; (home / "t.enc").write_bytes(bytes(bad))
    v = sv.Vault(home / "t.enc")
    try: v.unlock("un-bon-mot-de-passe"); assert False
    except PermissionError: pass
    # changement de mot de passe maître
    v2 = sv.Vault(home / "vault.enc"); v2.unlock("un-bon-mot-de-passe"); v2.change_password("un-bon-mot-de-passe", "nouveau-mdp-solide")
    v3 = sv.Vault(home / "vault.enc"); v3.unlock("nouveau-mdp-solide"); assert v3.list()[0]["name"] == "test2"
    print("✔ coffre chiffré, altération détectée, changement de mot de passe OK")
    await srv.close()


asyncio.run(main())
