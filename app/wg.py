"""Pilotage de WireGuard : clés, pairs, compteurs de données."""
import ipaddress
import logging
import os
import subprocess

log = logging.getLogger("mercure.wg")

WG = os.environ.get("MERCURE_WG_BIN", "wg")
IFACE = os.environ.get("MERCURE_WG_IFACE", "wg0")
NETWORK = ipaddress.ip_network(os.environ.get("MERCURE_WG_NET", "10.8.0.0/16"))
SERVER_IP = os.environ.get("MERCURE_WG_SERVER_IP", "10.8.0.1")
FIRST_HOST = 10  # 10.8.0.2–9 réservés aux tests manuels


def _run(args, input_=None):
    r = subprocess.run([WG, *args], input=input_, capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        raise RuntimeError(f"wg {' '.join(args)} : {r.stderr.strip()}")
    return r.stdout.strip()


def genkeys():
    priv = _run(["genkey"])
    pub = _run(["pubkey"], input_=priv + "\n")
    return priv, pub


def server_public_key():
    return _run(["show", IFACE, "public-key"])


def listen_port():
    try:
        return int(_run(["show", IFACE, "listen-port"]))
    except Exception:
        return 51820


def next_ip(used):
    used = set(used)
    for i, host in enumerate(NETWORK.hosts()):
        if i + 1 < FIRST_HOST:
            continue
        s = str(host)
        if s == SERVER_IP or s in used:
            continue
        return s
    raise RuntimeError("Plus d'adresse libre dans le réseau WireGuard")


def add_peer(pub, ip):
    _run(["set", IFACE, "peer", pub, "allowed-ips", f"{ip}/32"])


def remove_peer(pub):
    try:
        _run(["set", IFACE, "peer", pub, "remove"])
    except Exception as e:
        log.warning("suppression du pair impossible : %s", e)


def dump():
    """{clé publique: (dernier handshake, octets reçus, octets envoyés)} pour chaque pair."""
    out = {}
    try:
        text = _run(["show", IFACE, "dump"])
    except Exception as e:
        log.warning("wg dump impossible : %s", e)
        return out
    for line in text.splitlines()[1:]:  # la 1re ligne décrit l'interface
        parts = line.split("\t")
        if len(parts) >= 7:
            out[parts[0]] = (int(parts[4] or 0), int(parts[5] or 0), int(parts[6] or 0))
    return out


def peers():
    return set(dump().keys())
