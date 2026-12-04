"""Règles métier : activation, forfaits, accès VPN, décompte des données."""
import logging
import os

from . import db, wg
from .security import new_token

log = logging.getLogger("mercure")
GB = 1_000_000_000
DAY = 86400

ENDPOINT_HOST = os.environ.get("MERCURE_ENDPOINT", "")
DNS = os.environ.get("MERCURE_DNS", "1.1.1.1, 8.8.8.8")


class ApiError(Exception):
    def __init__(self, code, message, status=400):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


# ---------------------------------------------------------------- état d'un compte

def plan_ok(acc) -> bool:
    n = db.now()
    return bool(acc) and acc["plan_expires_at"] > n and acc["used_bytes"] < acc["quota_bytes"]


def account_ok(acc) -> bool:
    return bool(acc) and acc["active"] == 1 and acc["expires_at"] > db.now()


def can_connect(acc, dev) -> bool:
    return account_ok(acc) and plan_ok(acc) and dev is not None and not dev["blocked"]


def blocked_reason(acc, dev):
    if dev is None or acc is None:
        return "not_activated"
    if dev["blocked"]:
        return "device_blocked"
    if acc["active"] != 1:
        return "account_disabled"
    if acc["expires_at"] <= db.now():
        return "account_expired"
    if acc["plan_expires_at"] <= db.now() or acc["quota_bytes"] == 0:
        return "no_plan" if acc["quota_bytes"] == 0 else "plan_expired"
    if acc["used_bytes"] >= acc["quota_bytes"]:
        return "quota_exhausted"
    return None


def status(device_id: str) -> dict:
    dev = db.one("SELECT * FROM devices WHERE device_id=?", (device_id,))
    acc = db.one("SELECT * FROM accounts WHERE id=?", (dev["account_id"],)) if dev and dev["account_id"] else None
    if dev:
        db.run("UPDATE devices SET last_seen=? WHERE id=?", (db.now(), dev["id"]))
    if not acc:
        return {"activated": False, "device_id": device_id, "can_connect": False, "reason": "not_activated"}
    events = db.q("SELECT type, title, created_at FROM events WHERE account_id=? ORDER BY id DESC LIMIT 50", (acc["id"],))
    n_dev = db.one("SELECT COUNT(*) FROM devices WHERE account_id=?", (acc["id"],))[0]
    return {
        "activated": True,
        "device_id": device_id,
        "user_name": acc["name"],
        "token_masked": (acc["token"][:14] + "••••-••••") if acc["token"] else "",
        "account_expires_at": acc["expires_at"] * 1000,
        "account_active": account_ok(acc),
        "max_devices": acc["max_devices"],
        "devices_used": n_dev,
        "plan": {
            "name": acc["plan_name"],
            "total_gb": round(acc["quota_bytes"] / GB, 2),
            "quota_bytes": acc["quota_bytes"],
            "used_bytes": acc["used_bytes"],
            "expires_at": acc["plan_expires_at"] * 1000,
            "active": plan_ok(acc),
        },
        "can_connect": can_connect(acc, dev),
        "reason": blocked_reason(acc, dev),
        "events": [{"type": e["type"], "title": e["title"], "time": e["created_at"] * 1000} for e in events],
    }


# ---------------------------------------------------------------- actions de l'application

def activate(device_id: str, token: str) -> dict:
    with db.transaction() as c:
        acc = c.execute("SELECT * FROM accounts WHERE token=?", (token,)).fetchone()
        if not acc:
            raise ApiError("invalid_token", "Token d'activation inconnu.", 404)
        if acc["active"] != 1:
            raise ApiError("account_disabled", "Ce compte a été désactivé.", 403)
        if acc["expires_at"] <= db.now():
            raise ApiError("account_expired", "Ce token d'activation a expiré.", 403)
        dev = c.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
        if dev and dev["account_id"] == acc["id"]:
            pass  # déjà lié : réactivation après réinstallation
        else:
            n = c.execute("SELECT COUNT(*) FROM devices WHERE account_id=?", (acc["id"],)).fetchone()[0]
            if n >= acc["max_devices"]:
                raise ApiError("device_limit", f"Ce token est déjà utilisé sur {n} appareil(s), le maximum autorisé.", 403)
            if dev:
                if dev["wg_public"]:
                    wg.remove_peer(dev["wg_public"])
                c.execute("UPDATE devices SET account_id=?, blocked=0 WHERE id=?", (acc["id"], dev["id"]))
            else:
                c.execute("INSERT INTO devices(device_id, account_id, created_at) VALUES (?,?,?)",
                          (device_id, acc["id"], db.now()))
            c.execute("INSERT INTO events(account_id, device_id, type, title, created_at) VALUES (?,?,?,?,?)",
                      (acc["id"], device_id, "activation", "Appareil activé", db.now()))
    return status(device_id)


def apply_plan(c, account_id, plan, source):
    """Ajoute un forfait : les Go s'ajoutent au reste s'il est encore valable, la durée repart d'aujourd'hui ou se prolonge."""
    acc = c.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
    n = db.now()
    quota = int(plan["quota_gb"] * GB)
    if plan_ok(acc):
        remaining = acc["quota_bytes"] - acc["used_bytes"]
        new_quota, new_used = remaining + quota, 0
        new_exp = max(acc["plan_expires_at"], n) + plan["days"] * DAY
    else:
        new_quota, new_used = quota, 0
        new_exp = n + plan["days"] * DAY
    c.execute("UPDATE accounts SET plan_name=?, quota_bytes=?, used_bytes=?, plan_expires_at=?, "
              "expires_at=MAX(expires_at, ?) WHERE id=?",
              (plan["name"], new_quota, new_used, new_exp, new_exp, account_id))
    c.execute("INSERT INTO events(account_id, device_id, type, title, created_at) VALUES (?,?,?,?,?)",
              (account_id, None, "forfait", f"Forfait activé : {plan['name']} ({source})", n))


def redeem(device_id: str, token: str) -> dict:
    with db.transaction() as c:
        dev = c.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
        if not dev or not dev["account_id"]:
            raise ApiError("not_activated", "Activez d'abord votre appareil avec un token DEMS-USER.", 403)
        t = c.execute("SELECT * FROM data_tokens WHERE token=?", (token,)).fetchone()
        if not t:
            raise ApiError("invalid_token", "Token de forfait inconnu.", 404)
        if t["used_by"]:
            raise ApiError("token_used", "Ce token de forfait a déjà été utilisé.", 409)
        plan = c.execute("SELECT * FROM plans WHERE id=?", (t["plan_id"],)).fetchone()
        apply_plan(c, dev["account_id"], plan, "token")
        c.execute("UPDATE data_tokens SET used_by=?, used_at=? WHERE id=?", (dev["account_id"], db.now(), t["id"]))
    sync_account(dev["account_id"])
    return status(device_id)


def connect(device_id: str) -> dict:
    dev = db.one("SELECT * FROM devices WHERE device_id=?", (device_id,))
    acc = db.one("SELECT * FROM accounts WHERE id=?", (dev["account_id"],)) if dev and dev["account_id"] else None
    reason = blocked_reason(acc, dev)
    if reason:
        messages = {
            "not_activated": "Appareil non activé.",
            "device_blocked": "Cet appareil a été bloqué. Contactez votre revendeur.",
            "account_disabled": "Compte désactivé. Contactez votre revendeur.",
            "account_expired": "Votre activation a expiré. Contactez votre revendeur.",
            "no_plan": "Aucun forfait actif. Activez un token DEMS-DATA.",
            "plan_expired": "Votre forfait a expiré. Activez un nouveau token DEMS-DATA.",
            "quota_exhausted": "Votre forfait est épuisé. Activez un nouveau token DEMS-DATA.",
        }
        raise ApiError(reason, messages[reason], 403)
    with db.transaction() as c:
        dev = c.execute("SELECT * FROM devices WHERE id=?", (dev["id"],)).fetchone()
        if not dev["wg_public"]:
            priv, pub = wg.genkeys()
            used = [r[0] for r in c.execute("SELECT ip FROM devices WHERE ip IS NOT NULL")]
            ip = wg.next_ip(used)
            c.execute("UPDATE devices SET wg_private=?, wg_public=?, ip=?, rx_last=0, tx_last=0 WHERE id=?",
                      (priv, pub, ip, dev["id"]))
            dev = c.execute("SELECT * FROM devices WHERE id=?", (dev["id"],)).fetchone()
    if dev["wg_public"] not in wg.peers():
        wg.add_peer(dev["wg_public"], dev["ip"])
    db.log_event(acc["id"], device_id, "connexion", "Connexion VPN")
    return {
        "interface": {"private_key": dev["wg_private"], "address": f"{dev['ip']}/32", "dns": DNS, "mtu": 1280},
        "peer": {"public_key": wg.server_public_key(), "endpoint": f"{ENDPOINT_HOST}:{wg.listen_port()}",
                 "allowed_ips": "0.0.0.0/0", "persistent_keepalive": 25},
        "status": status(device_id),
    }


# ---------------------------------------------------------------- synchronisation avec WireGuard

def sync_account(account_id):
    acc = db.one("SELECT * FROM accounts WHERE id=?", (account_id,))
    live = wg.peers()
    for dev in db.q("SELECT * FROM devices WHERE account_id=? AND wg_public IS NOT NULL", (account_id,)):
        ok = can_connect(acc, dev)
        if ok and dev["wg_public"] not in live:
            wg.add_peer(dev["wg_public"], dev["ip"])
        elif not ok and dev["wg_public"] in live:
            wg.remove_peer(dev["wg_public"])


def account_tick():
    """Toutes les 30 s : compte les données, coupe les forfaits épuisés ou expirés, remet les pairs autorisés."""
    stats = wg.dump()
    accounts = {a["id"]: a for a in db.q("SELECT * FROM accounts")}
    added = {}
    for dev in db.q("SELECT * FROM devices WHERE wg_public IS NOT NULL"):
        s = stats.get(dev["wg_public"])
        if s is None:
            continue
        hs, rx, tx = s
        # compteurs remis à zéro (pair retiré puis remis, redémarrage) : on repart de la nouvelle valeur
        d_rx = rx - dev["rx_last"] if rx >= dev["rx_last"] else rx
        d_tx = tx - dev["tx_last"] if tx >= dev["tx_last"] else tx
        delta = d_rx + d_tx
        db.run("UPDATE devices SET rx_last=?, tx_last=?, used_bytes=used_bytes+?, last_handshake=? WHERE id=?",
               (rx, tx, delta, hs, dev["id"]))
        if delta and dev["account_id"]:
            added[dev["account_id"]] = added.get(dev["account_id"], 0) + delta
    for aid, delta in added.items():
        db.run("UPDATE accounts SET used_bytes=used_bytes+? WHERE id=?", (delta, aid))
    live = set(stats.keys())
    for dev in db.q("SELECT * FROM devices WHERE wg_public IS NOT NULL"):
        acc = db.one("SELECT * FROM accounts WHERE id=?", (dev["account_id"],)) if dev["account_id"] else None
        ok = can_connect(acc, dev)
        if not ok and dev["wg_public"] in live:
            wg.remove_peer(dev["wg_public"])
            r = blocked_reason(acc, dev)
            if acc and r in ("quota_exhausted", "plan_expired", "account_expired"):
                titles = {"quota_exhausted": "Forfait épuisé", "plan_expired": "Forfait expiré",
                          "account_expired": "Activation expirée"}
                db.log_event(acc["id"], dev["device_id"], "alerte", titles[r])
        elif ok and dev["wg_public"] not in live:
            wg.add_peer(dev["wg_public"], dev["ip"])


# ---------------------------------------------------------------- crédits et création de tokens (panneau)

def spend(c, user, amount, reason):
    if user["role"] == "admin" or amount <= 0:
        return
    cur = c.execute("SELECT credits FROM users WHERE id=?", (user["id"],)).fetchone()[0]
    if cur < amount:
        raise ApiError("credits", f"Crédits insuffisants : il faut {amount} crédit(s), vous en avez {cur}.", 402)
    c.execute("UPDATE users SET credits=credits-? WHERE id=?", (amount, user["id"]))
    c.execute("INSERT INTO credit_log(user_id, delta, reason, created_at) VALUES (?,?,?,?)",
              (user["id"], -amount, reason, db.now()))


def create_user_tokens(user, count, name, max_devices, days, plan_id=None):
    unit = int(db.setting("user_token_credits", "1")) * max(1, days // 30 or 1)
    plan = db.one("SELECT * FROM plans WHERE id=? AND active=1", (plan_id,)) if plan_id else None
    if plan:
        unit += plan["credit_cost"]
    tokens = []
    with db.transaction() as c:
        spend(c, user, unit * count, f"{count} token(s) USER")
        for _ in range(count):
            while True:
                t = new_token("USER")
                if not c.execute("SELECT 1 FROM accounts WHERE token=?", (t,)).fetchone():
                    break
            exp = db.now() + days * DAY
            c.execute("INSERT INTO accounts(token, name, max_devices, expires_at, created_by, created_at) "
                      "VALUES (?,?,?,?,?,?)", (t, name or "Client Mercure", max_devices, exp, user["id"], db.now()))
            aid = c.execute("SELECT last_insert_rowid()").fetchone()[0]
            if plan:
                apply_plan(c, aid, plan, "inclus")
            tokens.append(t)
    return tokens, unit * count


def create_data_tokens(user, plan_id, count):
    plan = db.one("SELECT * FROM plans WHERE id=? AND active=1", (plan_id,))
    if not plan:
        raise ApiError("plan", "Forfait introuvable.")
    tokens = []
    with db.transaction() as c:
        spend(c, user, plan["credit_cost"] * count, f"{count} token(s) DATA {plan['name']}")
        for _ in range(count):
            while True:
                t = new_token("DATA")
                if not c.execute("SELECT 1 FROM data_tokens WHERE token=?", (t,)).fetchone():
                    break
            c.execute("INSERT INTO data_tokens(token, plan_id, created_by, created_at) VALUES (?,?,?,?)",
                      (t, plan_id, user["id"], db.now()))
            tokens.append(t)
    return tokens, plan["credit_cost"] * count


def activate_device_remote(user, device_id, name, max_devices, days, plan_id=None):
    """Le revendeur active un appareil directement par son ID (sans token à saisir)."""
    dev = db.one("SELECT * FROM devices WHERE device_id=?", (device_id,))
    if dev and dev["account_id"]:
        acc = db.one("SELECT * FROM accounts WHERE id=?", (dev["account_id"],))
        if account_ok(acc):
            raise ApiError("already", "Cet appareil est déjà activé.", 409)
    tokens, cost = create_user_tokens(user, 1, name, max_devices, days, plan_id)
    acc = db.one("SELECT * FROM accounts WHERE token=?", (tokens[0],))
    with db.transaction() as c:
        if dev:
            if dev["wg_public"]:
                wg.remove_peer(dev["wg_public"])
            c.execute("UPDATE devices SET account_id=?, blocked=0 WHERE id=?", (acc["id"], dev["id"]))
        else:
            c.execute("INSERT INTO devices(device_id, account_id, created_at) VALUES (?,?,?)",
                      (device_id, acc["id"], db.now()))
        c.execute("INSERT INTO events(account_id, device_id, type, title, created_at) VALUES (?,?,?,?,?)",
                  (acc["id"], device_id, "activation", "Appareil activé par le revendeur", db.now()))
    return tokens[0], cost


def startup_sync():
    try:
        account_tick()
    except Exception as e:
        log.warning("synchronisation initiale : %s", e)
