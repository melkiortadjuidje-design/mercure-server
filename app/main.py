"""Mercure VPN — API de l'application et panneau web (admin et revendeurs)."""
import asyncio
import csv
import io
import logging
import os
import time
import urllib.parse
from collections import defaultdict, deque

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from . import db, service, wg
from .security import (check_password, csrf_token, hash_password, make_session, read_session,
                       valid_device_id, valid_token)
from .service import GB, ApiError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("mercure")

BASE = os.path.dirname(__file__)
templates = Jinja2Templates(directory=os.path.join(BASE, "templates"))
app = FastAPI(title="Mercure VPN", docs_url=None, redoc_url=None, openapi_url=None)
COOKIE = "mercure_session"
SECURE_COOKIE = os.environ.get("MERCURE_SECURE_COOKIE", "1") == "1"


# ---------------------------------------------------------------- outils d'affichage

def fmt_bytes(b):
    b = b or 0
    if b >= GB:
        return f"{b / GB:.2f} Go".replace(".", ",")
    if b >= 1_000_000:
        return f"{b / 1_000_000:.1f} Mo".replace(".", ",")
    return f"{b / 1000:.0f} Ko"


def fmt_date(ts):
    if not ts:
        return "—"
    return time.strftime("%d/%m/%Y %H:%M", time.localtime(ts))


def ago(ts):
    if not ts:
        return "jamais"
    d = int(time.time() - ts)
    if d < 120:
        return "à l'instant"
    if d < 3600:
        return f"il y a {d // 60} min"
    if d < 86400:
        return f"il y a {d // 3600} h"
    return f"il y a {d // 86400} j"


templates.env.filters.update(bytes=fmt_bytes, date=fmt_date, ago=ago)
templates.env.globals.update(now=lambda: int(time.time()))


# ---------------------------------------------------------------- démarrage et tâche de fond

@app.on_event("startup")
async def startup():
    db.init()
    service.startup_sync()

    async def loop():
        while True:
            await asyncio.sleep(30)
            try:
                await asyncio.to_thread(service.account_tick)
            except Exception as e:
                log.exception("décompte des données : %s", e)

    asyncio.create_task(loop())


# ---------------------------------------------------------------- limite d'essais

_hits = defaultdict(deque)


def rate_limited(key, limit, window=60):
    q = _hits[key]
    t = time.time()
    while q and q[0] < t - window:
        q.popleft()
    if len(q) >= limit:
        return True
    q.append(t)
    return False


def client_ip(request: Request):
    return request.headers.get("x-forwarded-for", request.client.host if request.client else "?").split(",")[0].strip()


# ---------------------------------------------------------------- API de l'application

def api_error(e: ApiError):
    return JSONResponse({"ok": False, "error": e.code, "message": e.message}, status_code=e.status)


async def body_json(request: Request):
    try:
        data = await request.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def need_device(data):
    d = str(data.get("device_id", "")).strip().upper()
    if not valid_device_id(d):
        raise ApiError("invalid_device", "Identifiant d'appareil invalide.")
    return d


@app.get("/api/v1/health")
def health():
    return {"ok": True, "service": "mercure-vpn"}


@app.get("/api/v1/info")
def info():
    ann = db.q("SELECT title, body, created_at FROM announcements ORDER BY id DESC LIMIT 20")
    return {"ok": True, "support_url": db.setting("support_url"),
            "announcements": [{"title": a["title"], "body": a["body"], "time": a["created_at"] * 1000} for a in ann]}


@app.post("/api/v1/status")
async def api_status(request: Request):
    try:
        data = await body_json(request)
        return {"ok": True, **service.status(need_device(data))}
    except ApiError as e:
        return api_error(e)


@app.post("/api/v1/activate")
async def api_activate(request: Request):
    try:
        if rate_limited("act:" + client_ip(request), 10):
            raise ApiError("too_many", "Trop d'essais. Réessayez dans une minute.", 429)
        data = await body_json(request)
        dev = need_device(data)
        tok = str(data.get("token", "")).strip().upper()
        if not valid_token(tok, "USER"):
            raise ApiError("invalid_token", "Format attendu : DEMS-USER-XXXX-XXXX-XXXX.")
        return {"ok": True, **service.activate(dev, tok)}
    except ApiError as e:
        return api_error(e)


@app.post("/api/v1/redeem")
async def api_redeem(request: Request):
    try:
        if rate_limited("red:" + client_ip(request), 10):
            raise ApiError("too_many", "Trop d'essais. Réessayez dans une minute.", 429)
        data = await body_json(request)
        dev = need_device(data)
        tok = str(data.get("token", "")).strip().upper()
        if not valid_token(tok, "DATA"):
            raise ApiError("invalid_token", "Format attendu : DEMS-DATA-XXXX-XXXX-XXXX.")
        return {"ok": True, **service.redeem(dev, tok)}
    except ApiError as e:
        return api_error(e)


@app.post("/api/v1/connect")
async def api_connect(request: Request):
    try:
        if rate_limited("con:" + client_ip(request), 30):
            raise ApiError("too_many", "Trop d'essais. Réessayez dans une minute.", 429)
        data = await body_json(request)
        return {"ok": True, **await asyncio.to_thread(service.connect, need_device(data))}
    except ApiError as e:
        return api_error(e)
    except RuntimeError as e:
        log.error("connexion : %s", e)
        return JSONResponse({"ok": False, "error": "server", "message": "Erreur du serveur VPN. Réessayez."}, 500)


# ---------------------------------------------------------------- panneau : session

def current_user(request: Request):
    c = request.cookies.get(COOKIE)
    s = read_session(c) if c else None
    if not s:
        return None
    u = db.one("SELECT * FROM users WHERE id=? AND active=1", (s["u"],))
    if not u or u["password_hash"][-12:] != s["p"]:
        return None
    return u


def page(request, name, user, **ctx):
    flash = request.cookies.get("flash")
    resp = templates.TemplateResponse(request, name, {
        "user": user, "csrf": csrf_token(request.cookies.get(COOKIE, "")), "flash": flash,
        "path": request.url.path, **ctx})
    if flash:
        resp.delete_cookie("flash")
    return resp


def redirect(url, msg=None):
    r = RedirectResponse(url, status_code=303)
    if msg:
        r.set_cookie("flash", _flash_safe(msg), max_age=30, httponly=True, samesite="lax")
    return r


def _flash_safe(msg):
    # les cookies n'acceptent pas tous les caractères : encodage simple
    return urllib.parse.quote(msg[:300])


templates.env.filters["unquote"] = lambda s: urllib.parse.unquote(s or "")


def guard(request: Request, csrf: str = None, admin=False):
    u = current_user(request)
    if not u:
        return None, redirect("/login")
    if admin and u["role"] != "admin":
        return None, redirect("/", "Réservé à l'administrateur.")
    if csrf is not None and csrf != csrf_token(request.cookies.get(COOKIE, "")):
        return None, redirect(request.url.path, "Session expirée, recommencez.")
    return u, None


def scope(user, alias="a"):
    """Un revendeur ne voit que ses propres clients."""
    if user["role"] == "admin":
        return "1=1", ()
    return f"{alias}.created_by=?", (user["id"],)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return page(request, "login.html", None)


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    if rate_limited("login:" + client_ip(request), 8, 300):
        return redirect("/login", "Trop d'essais. Patientez 5 minutes.")
    u = db.one("SELECT * FROM users WHERE username=? AND active=1", (username.strip(),))
    if not u or not check_password(password, u["password_hash"]):
        return redirect("/login", "Identifiant ou mot de passe incorrect.")
    r = redirect("/")
    r.set_cookie(COOKIE, make_session(u["id"], u["password_hash"]), max_age=7 * 86400,
                 httponly=True, secure=SECURE_COOKIE, samesite="lax")
    return r


@app.get("/logout")
def logout():
    r = redirect("/login")
    r.delete_cookie(COOKIE)
    return r


# ---------------------------------------------------------------- panneau : tableau de bord

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    u, r = guard(request)
    if r:
        return r
    w, a = scope(u)
    n = int(time.time())
    stats = {
        "accounts": db.one(f"SELECT COUNT(*) FROM accounts a WHERE {w}", a)[0],
        "active_accounts": db.one(f"SELECT COUNT(*) FROM accounts a WHERE {w} AND a.active=1 AND a.expires_at>? "
                                  "AND a.plan_expires_at>? AND a.used_bytes<a.quota_bytes", (*a, n, n))[0],
        "devices": db.one(f"SELECT COUNT(*) FROM devices d JOIN accounts a ON a.id=d.account_id WHERE {w}", a)[0],
        "online": db.one(f"SELECT COUNT(*) FROM devices d JOIN accounts a ON a.id=d.account_id WHERE {w} "
                         "AND d.last_handshake>?", (*a, n - 180))[0],
        "used": db.one(f"SELECT COALESCE(SUM(a.used_bytes),0) FROM accounts a WHERE {w}", a)[0],
        "data_tokens_free": db.one("SELECT COUNT(*) FROM data_tokens t WHERE used_by IS NULL" +
                                   ("" if u["role"] == "admin" else " AND t.created_by=?"),
                                   () if u["role"] == "admin" else (u["id"],))[0],
    }
    events = db.q(f"SELECT e.*, a.name AS acc_name, a.id AS acc_id FROM events e JOIN accounts a ON a.id=e.account_id "
                  f"WHERE {w} ORDER BY e.id DESC LIMIT 15", a)
    vpn_ok = True
    try:
        wg.server_public_key()
    except Exception:
        vpn_ok = False
    return page(request, "dashboard.html", u, stats=stats, events=events, vpn_ok=vpn_ok)


# ---------------------------------------------------------------- panneau : tokens

@app.get("/tokens", response_class=HTMLResponse)
def tokens_page(request: Request):
    u, r = guard(request)
    if r:
        return r
    w, a = scope(u)
    plans = db.q("SELECT * FROM plans WHERE active=1 ORDER BY id")
    users_t = db.q(f"SELECT a.*, (SELECT COUNT(*) FROM devices d WHERE d.account_id=a.id) AS n_dev "
                   f"FROM accounts a WHERE {w} AND a.token IS NOT NULL ORDER BY a.id DESC LIMIT 100", a)
    w2, a2 = scope(u, "t")
    data_t = db.q(f"SELECT t.*, p.name AS plan_name, ac.name AS acc_name FROM data_tokens t JOIN plans p ON p.id=t.plan_id "
                  f"LEFT JOIN accounts ac ON ac.id=t.used_by WHERE {w2} ORDER BY t.id DESC LIMIT 100", a2)
    new = request.cookies.get("new_tokens")
    resp = page(request, "tokens.html", u, plans=plans, users_t=users_t, data_t=data_t,
                new_tokens=(new or "").split(",") if new else [],
                user_cost=int(db.setting("user_token_credits", "1")),
                default_days=int(db.setting("default_validity_days", "30")))
    if new:
        resp.delete_cookie("new_tokens")
    return resp


def with_tokens(url, tokens, msg):
    r = redirect(url, msg)
    r.set_cookie("new_tokens", ",".join(tokens), max_age=60, httponly=True, samesite="lax")
    return r


@app.post("/tokens/user")
def tokens_user(request: Request, csrf: str = Form(""), count: int = Form(1), name: str = Form(""),
                max_devices: int = Form(1), days: int = Form(30), plan_id: str = Form("")):
    u, r = guard(request, csrf)
    if r:
        return r
    count, max_devices, days = max(1, min(count, 100)), max(1, min(max_devices, 10)), max(1, min(days, 3650))
    try:
        toks, cost = service.create_user_tokens(u, count, name.strip()[:60], max_devices, days,
                                                int(plan_id) if plan_id else None)
    except ApiError as e:
        return redirect("/tokens", e.message)
    return with_tokens("/tokens", toks, f"{len(toks)} token(s) d'activation créé(s)." +
                       (f" {cost} crédit(s) utilisé(s)." if u["role"] != "admin" else ""))


@app.post("/tokens/data")
def tokens_data(request: Request, csrf: str = Form(""), plan_id: int = Form(...), count: int = Form(1)):
    u, r = guard(request, csrf)
    if r:
        return r
    try:
        toks, cost = service.create_data_tokens(u, plan_id, max(1, min(count, 100)))
    except ApiError as e:
        return redirect("/tokens", e.message)
    return with_tokens("/tokens", toks, f"{len(toks)} token(s) de forfait créé(s)." +
                       (f" {cost} crédit(s) utilisé(s)." if u["role"] != "admin" else ""))


@app.get("/tokens/export.csv")
def tokens_export(request: Request):
    u, r = guard(request)
    if r:
        return r
    w2, a2 = scope(u, "t")
    rows = db.q(f"SELECT t.token, p.name, t.created_at, t.used_at FROM data_tokens t JOIN plans p ON p.id=t.plan_id "
                f"WHERE {w2} AND t.used_by IS NULL ORDER BY t.id DESC", a2)
    buf = io.StringIO()
    wr = csv.writer(buf, delimiter=";")
    wr.writerow(["token", "forfait", "créé le"])
    for x in rows:
        wr.writerow([x["token"], x["name"], fmt_date(x["created_at"])])
    return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=tokens-disponibles.csv"})


# ---------------------------------------------------------------- panneau : clients et appareils

@app.get("/clients", response_class=HTMLResponse)
def clients(request: Request, q: str = ""):
    u, r = guard(request)
    if r:
        return r
    w, a = scope(u)
    args = list(a)
    extra = ""
    if q.strip():
        extra = " AND (a.name LIKE ? OR a.token LIKE ? OR a.id IN (SELECT account_id FROM devices WHERE device_id LIKE ?))"
        s = f"%{q.strip().upper() if q.strip().upper().startswith('DEMS') else q.strip()}%"
        args += [s, s, s]
    rows = db.q(f"SELECT a.*, (SELECT COUNT(*) FROM devices d WHERE d.account_id=a.id) AS n_dev, "
                f"(SELECT MAX(last_handshake) FROM devices d WHERE d.account_id=a.id) AS hs "
                f"FROM accounts a WHERE {w}{extra} ORDER BY a.id DESC LIMIT 200", args)
    plans = db.q("SELECT * FROM plans WHERE active=1 ORDER BY id")
    return page(request, "clients.html", u, rows=rows, q=q, plans=plans,
                default_days=int(db.setting("default_validity_days", "30")))


def own_account(u, account_id):
    acc = db.one("SELECT * FROM accounts WHERE id=?", (account_id,))
    if not acc or (u["role"] != "admin" and acc["created_by"] != u["id"]):
        return None
    return acc


@app.get("/clients/{account_id}", response_class=HTMLResponse)
def client_detail(request: Request, account_id: int):
    u, r = guard(request)
    if r:
        return r
    acc = own_account(u, account_id)
    if not acc:
        return redirect("/clients", "Client introuvable.")
    devices = db.q("SELECT * FROM devices WHERE account_id=? ORDER BY id", (account_id,))
    events = db.q("SELECT * FROM events WHERE account_id=? ORDER BY id DESC LIMIT 50", (account_id,))
    plans = db.q("SELECT * FROM plans WHERE active=1 ORDER BY id")
    return page(request, "client.html", u, acc=acc, devices=devices, events=events, plans=plans,
                reason=service.blocked_reason(acc, devices[0] if devices else None) if devices else None)


@app.post("/clients/{account_id}/action")
def client_action(request: Request, account_id: int, csrf: str = Form(""), action: str = Form(...),
                  plan_id: str = Form(""), days: int = Form(0), max_devices: int = Form(0), name: str = Form(""),
                  device: int = Form(0)):
    u, r = guard(request, csrf)
    if r:
        return r
    acc = own_account(u, account_id)
    if not acc:
        return redirect("/clients", "Client introuvable.")
    back = f"/clients/{account_id}"
    try:
        if action == "plan" and plan_id:
            plan = db.one("SELECT * FROM plans WHERE id=? AND active=1", (int(plan_id),))
            with db.transaction() as c:
                service.spend(c, u, plan["credit_cost"], f"forfait {plan['name']} pour le client {account_id}")
                service.apply_plan(c, account_id, plan, "revendeur")
            msg = f"Forfait {plan['name']} ajouté."
        elif action == "extend" and days > 0:
            cost = int(db.setting("user_token_credits", "1")) * max(1, days // 30)
            with db.transaction() as c:
                service.spend(c, u, cost, f"prolongation de {days} j pour le client {account_id}")
                c.execute("UPDATE accounts SET expires_at=MAX(expires_at, ?)+? WHERE id=?",
                          (db.now(), days * 86400, account_id))
            db.log_event(account_id, None, "activation", f"Activation prolongée de {days} jours")
            msg = f"Activation prolongée de {days} jours."
        elif action == "toggle":
            db.run("UPDATE accounts SET active=1-active WHERE id=?", (account_id,))
            msg = "Compte réactivé." if acc["active"] == 0 else "Compte désactivé."
        elif action == "edit":
            if name.strip():
                db.run("UPDATE accounts SET name=? WHERE id=?", (name.strip()[:60], account_id))
            if 1 <= max_devices <= 10:
                db.run("UPDATE accounts SET max_devices=? WHERE id=?", (max_devices, account_id))
            msg = "Client mis à jour."
        elif action == "reset_quota" and u["role"] == "admin":
            db.run("UPDATE accounts SET used_bytes=0 WHERE id=?", (account_id,))
            msg = "Consommation remise à zéro."
        elif action in ("block", "unlink") and device:
            dev = db.one("SELECT * FROM devices WHERE id=? AND account_id=?", (device, account_id))
            if not dev:
                return redirect(back, "Appareil introuvable.")
            if action == "block":
                db.run("UPDATE devices SET blocked=1-blocked WHERE id=?", (device,))
                msg = "Appareil débloqué." if dev["blocked"] else "Appareil bloqué."
            else:
                if dev["wg_public"]:
                    wg.remove_peer(dev["wg_public"])
                db.run("UPDATE devices SET account_id=NULL, wg_public=NULL, wg_private=NULL, ip=NULL WHERE id=?", (device,))
                db.log_event(account_id, dev["device_id"], "activation", "Appareil retiré du compte")
                msg = "Appareil retiré : la place est libérée pour un autre appareil."
        else:
            return redirect(back)
    except ApiError as e:
        return redirect(back, e.message)
    service.sync_account(account_id)
    return redirect(back, msg)


@app.post("/clients/activate-device")
def activate_device(request: Request, csrf: str = Form(""), device_id: str = Form(...), name: str = Form(""),
                    max_devices: int = Form(1), days: int = Form(30), plan_id: str = Form("")):
    u, r = guard(request, csrf)
    if r:
        return r
    d = device_id.strip().upper().replace(" ", "")
    if not valid_device_id(d):
        return redirect("/clients", "ID d'appareil invalide : il commence par DEMS et compte 20 caractères.")
    try:
        tok, cost = service.activate_device_remote(u, d, name.strip()[:60], max(1, min(max_devices, 10)),
                                                   max(1, min(days, 3650)), int(plan_id) if plan_id else None)
    except ApiError as e:
        return redirect("/clients", e.message)
    acc = db.one("SELECT id FROM accounts WHERE token=?", (tok,))
    return redirect(f"/clients/{acc['id']}", f"Appareil {d} activé." +
                    (f" {cost} crédit(s) utilisé(s)." if u["role"] != "admin" else ""))


# ---------------------------------------------------------------- panneau : administration

@app.get("/plans", response_class=HTMLResponse)
def plans_page(request: Request):
    u, r = guard(request, admin=True)
    if r:
        return r
    return page(request, "plans.html", u, plans=db.q("SELECT * FROM plans ORDER BY active DESC, id"))


@app.post("/plans")
def plans_save(request: Request, csrf: str = Form(""), id: str = Form(""), name: str = Form(...),
               quota_gb: float = Form(...), days: int = Form(...), price: str = Form(""),
               credit_cost: int = Form(1), active: str = Form("")):
    u, r = guard(request, csrf, admin=True)
    if r:
        return r
    vals = (name.strip()[:60], max(0.1, quota_gb), max(1, days), price.strip()[:40], max(0, credit_cost), 1 if active else 0)
    if id:
        db.run("UPDATE plans SET name=?, quota_gb=?, days=?, price=?, credit_cost=?, active=? WHERE id=?", (*vals, int(id)))
    else:
        db.run("INSERT INTO plans(name, quota_gb, days, price, credit_cost, active) VALUES (?,?,?,?,?,?)", vals)
    return redirect("/plans", "Forfait enregistré.")


@app.get("/revendeurs", response_class=HTMLResponse)
def resellers_page(request: Request):
    u, r = guard(request, admin=True)
    if r:
        return r
    rows = db.q("SELECT u.*, (SELECT COUNT(*) FROM accounts a WHERE a.created_by=u.id) AS n_acc, "
                "(SELECT COUNT(*) FROM data_tokens t WHERE t.created_by=u.id) AS n_tok "
                "FROM users u ORDER BY u.role, u.id")
    log_rows = db.q("SELECT c.*, u.username FROM credit_log c JOIN users u ON u.id=c.user_id ORDER BY c.id DESC LIMIT 30")
    return page(request, "resellers.html", u, rows=rows, log_rows=log_rows)


@app.post("/revendeurs")
def resellers_action(request: Request, csrf: str = Form(""), action: str = Form(...), uid: int = Form(0),
                     username: str = Form(""), password: str = Form(""), credits: int = Form(0)):
    u, r = guard(request, csrf, admin=True)
    if r:
        return r
    if action == "create":
        un = username.strip()
        if len(un) < 3 or len(password) < 8:
            return redirect("/revendeurs", "Identifiant d'au moins 3 caractères et mot de passe d'au moins 8.")
        if db.one("SELECT 1 FROM users WHERE username=?", (un,)):
            return redirect("/revendeurs", "Cet identifiant existe déjà.")
        nid = db.run("INSERT INTO users(username, password_hash, role, credits, created_at) VALUES (?,?,?,?,?)",
                     (un, hash_password(password), "reseller", max(0, credits), db.now()))
        if credits > 0:
            db.run("INSERT INTO credit_log(user_id, delta, reason, created_at) VALUES (?,?,?,?)",
                   (nid, credits, "crédits de départ", db.now()))
        return redirect("/revendeurs", f"Revendeur {un} créé.")
    target = db.one("SELECT * FROM users WHERE id=?", (uid,))
    if not target or target["id"] == u["id"] and action in ("toggle",):
        return redirect("/revendeurs", "Action impossible.")
    if action == "credits" and credits != 0:
        db.run("UPDATE users SET credits=MAX(0, credits+?) WHERE id=?", (credits, uid))
        db.run("INSERT INTO credit_log(user_id, delta, reason, created_at) VALUES (?,?,?,?)",
               (uid, credits, "ajout par l'administrateur" if credits > 0 else "retrait par l'administrateur", db.now()))
        return redirect("/revendeurs", f"{credits:+d} crédit(s) pour {target['username']}.")
    if action == "toggle":
        db.run("UPDATE users SET active=1-active WHERE id=?", (uid,))
        return redirect("/revendeurs", "Compte revendeur mis à jour.")
    if action == "password" and len(password) >= 8:
        db.run("UPDATE users SET password_hash=? WHERE id=?", (hash_password(password), uid))
        return redirect("/revendeurs", f"Mot de passe de {target['username']} changé.")
    return redirect("/revendeurs", "Rien à faire (mot de passe : 8 caractères minimum).")


@app.get("/annonces", response_class=HTMLResponse)
def ann_page(request: Request):
    u, r = guard(request, admin=True)
    if r:
        return r
    return page(request, "announcements.html", u, rows=db.q("SELECT * FROM announcements ORDER BY id DESC"))


@app.post("/annonces")
def ann_action(request: Request, csrf: str = Form(""), action: str = Form(...), title: str = Form(""),
               body: str = Form(""), aid: int = Form(0)):
    u, r = guard(request, csrf, admin=True)
    if r:
        return r
    if action == "create" and title.strip():
        db.run("INSERT INTO announcements(title, body, created_at) VALUES (?,?,?)", (title.strip()[:120], body.strip()[:2000], db.now()))
        return redirect("/annonces", "Annonce publiée dans l'application.")
    if action == "delete":
        db.run("DELETE FROM announcements WHERE id=?", (aid,))
        return redirect("/annonces", "Annonce supprimée.")
    return redirect("/annonces")


@app.get("/reglages", response_class=HTMLResponse)
def settings_page(request: Request):
    u, r = guard(request)
    if r:
        return r
    s = {k: db.setting(k) for k in ("user_token_credits", "default_validity_days", "support_url")}
    my_log = db.q("SELECT * FROM credit_log WHERE user_id=? ORDER BY id DESC LIMIT 30", (u["id"],))
    return page(request, "settings.html", u, s=s, my_log=my_log)


@app.post("/reglages")
def settings_save(request: Request, csrf: str = Form(""), action: str = Form(...), user_token_credits: int = Form(1),
                  default_validity_days: int = Form(30), support_url: str = Form(""), old: str = Form(""),
                  new: str = Form("")):
    u, r = guard(request, csrf)
    if r:
        return r
    if action == "password":
        if not check_password(old, u["password_hash"]):
            return redirect("/reglages", "Ancien mot de passe incorrect.")
        if len(new) < 8:
            return redirect("/reglages", "Le nouveau mot de passe doit faire au moins 8 caractères.")
        h = hash_password(new)
        db.run("UPDATE users SET password_hash=? WHERE id=?", (h, u["id"]))
        resp = redirect("/reglages", "Mot de passe changé.")
        resp.set_cookie(COOKIE, make_session(u["id"], h), max_age=7 * 86400, httponly=True,
                        secure=SECURE_COOKIE, samesite="lax")
        return resp
    if action == "general" and u["role"] == "admin":
        db.set_setting("user_token_credits", max(0, user_token_credits))
        db.set_setting("default_validity_days", max(1, default_validity_days))
        db.set_setting("support_url", support_url.strip()[:300])
        return redirect("/reglages", "Réglages enregistrés.")
    return redirect("/reglages")
