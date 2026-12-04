"""Commandes d'administration :  python -m app.manage create-admin <identifiant>  |  reset-password <identifiant>"""
import getpass
import sys

from . import db
from .security import hash_password


def ask_password():
    while True:
        p1 = getpass.getpass("Mot de passe (8 caractères minimum) : ")
        if len(p1) < 8:
            print("Trop court.")
            continue
        if getpass.getpass("Confirmez le mot de passe : ") != p1:
            print("Les deux mots de passe ne correspondent pas.")
            continue
        return p1


def main():
    db.init()
    if len(sys.argv) < 3 or sys.argv[1] not in ("create-admin", "reset-password"):
        print(__doc__)
        sys.exit(1)
    cmd, name = sys.argv[1], sys.argv[2]
    pw = ask_password()
    if cmd == "create-admin":
        if db.one("SELECT 1 FROM users WHERE username=?", (name,)):
            db.run("UPDATE users SET password_hash=?, role='admin', active=1 WHERE username=?", (hash_password(pw), name))
        else:
            db.run("INSERT INTO users(username, password_hash, role, created_at) VALUES (?,?,?,?)",
                   (name, hash_password(pw), "admin", db.now()))
        print(f"Administrateur « {name} » prêt.")
    else:
        if not db.one("SELECT 1 FROM users WHERE username=?", (name,)):
            print("Identifiant inconnu.")
            sys.exit(1)
        db.run("UPDATE users SET password_hash=? WHERE username=?", (hash_password(pw), name))
        print("Mot de passe changé.")


if __name__ == "__main__":
    main()
