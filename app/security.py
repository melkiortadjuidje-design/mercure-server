"""Mots de passe, sessions du panneau, génération des codes."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # identique à l'application
SECRET = os.environ.get("MERCURE_SECRET", "")
SESSION_DAYS = 7


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def check_password(pw: str, stored: str) -> bool:
    try:
        _, s, h = stored.split("$")
        salt = base64.b64decode(s)
        calc = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(h))
    except Exception:
        return False


def _sign(data: bytes) -> str:
    return hmac.new(SECRET.encode(), data, hashlib.sha256).hexdigest()


def make_session(user_id: int, pw_hash: str) -> str:
    # l'empreinte du mot de passe invalide la session si le mot de passe change
    payload = json.dumps({"u": user_id, "e": int(time.time()) + SESSION_DAYS * 86400,
                          "p": pw_hash[-12:]}).encode()
    b = base64.urlsafe_b64encode(payload).decode()
    return b + "." + _sign(b.encode())


def read_session(cookie: str):
    try:
        b, sig = cookie.rsplit(".", 1)
        if not hmac.compare_digest(sig, _sign(b.encode())):
            return None
        data = json.loads(base64.urlsafe_b64decode(b.encode()))
        if data["e"] < time.time():
            return None
        return data
    except Exception:
        return None


def csrf_token(session_cookie: str) -> str:
    return _sign(("csrf:" + session_cookie).encode())[:32]


def code(n=4):
    return "".join(secrets.choice(ALPHABET) for _ in range(n))


def new_token(kind: str) -> str:
    return f"DEMS-{kind}-{code()}-{code()}-{code()}"


def valid_device_id(d: str) -> bool:
    return isinstance(d, str) and len(d) == 20 and d.startswith("DEMS") and all(c in ALPHABET for c in d[4:])


def valid_token(t: str, kind: str) -> bool:
    if not isinstance(t, str):
        return False
    parts = t.split("-")
    return (len(parts) == 5 and parts[0] == "DEMS" and parts[1] == kind
            and all(len(p) == 4 and all(c in ALPHABET for c in p) for p in parts[2:]))
