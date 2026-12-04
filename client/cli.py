"""
Client en ligne de commande de PQC-Messenger.

    python -m client.cli --profile alice register --username alice --email alice@example.com
    python -m client.cli --profile alice login --email alice@example.com
    python -m client.cli --profile alice init
    python -m client.cli --profile alice connect bob
    python -m client.cli --profile alice sync
    python -m client.cli --profile alice send bob "Bonjour"

La phrase de passe du keystore est demandée à chaque commande, sauf si la
variable d'environnement PQC_PASSPHRASE est définie (à utiliser uniquement pour le dev)
"""

import argparse
import base64
import getpass
import json
import os
import sys
from pathlib import Path

from client import protocol
from client.api import ApiClient, ApiError
from client.keystore import Keystore, KeystoreError

DEFAULT_SERVER = "http://127.0.0.1:5000"
PREKEY_BATCH = 5


# ------------------------------------------------------------
# Profil : configuration et keystore
# ------------------------------------------------------------

class Profile:

    def __init__(self, name: str):
        base = Path(os.environ.get("PQC_HOME", Path.home() / ".pqc-messenger"))
        self.dir = base / name
        self.config_path = self.dir / "config.json"
        self.keystore_path = self.dir / "keystore.json"
        self.config = self._load()

    def _load(self) -> dict:
        try:
            return json.loads(self.config_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"server": DEFAULT_SERVER, "contacts": {}}

    def save(self) -> None:
        # Le fichier contient le jeton JWT : lisible par son propriétaire seul
        self.dir.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(self.config, indent=2), encoding="utf-8")
        os.chmod(self.config_path, 0o600)

    def api(self, logged_in: bool = True) -> ApiClient:
        token = self.config.get("token")
        if logged_in and not token:
            raise protocol.ProtocolError("Non connecté : lancez d'abord la commande login.")
        return ApiClient(self.config["server"], token)

    def user_id(self) -> int:
        if "user_id" not in self.config:
            raise protocol.ProtocolError("Non connecté : lancez d'abord la commande login.")
        return self.config["user_id"]

    def keystore(self) -> Keystore:
        return Keystore.open(self.keystore_path, _passphrase())

    def contact_id(self, api: ApiClient, username: str) -> int:
        user_id = api.find_user(username)["id"]
        self.config["contacts"][str(user_id)] = username
        self.save()
        return user_id

    def name(self, user_id: int, api: ApiClient | None = None) -> str:
        key = str(user_id)
        if key not in self.config["contacts"] and api is not None:
            try:
                self.config["contacts"][key] = api.get_username(user_id)
                self.save()
            except ApiError:
                pass
        return self.config["contacts"].get(key, f"#{user_id}")


def _passphrase(confirm: bool = False) -> str:
    env = os.environ.get("PQC_PASSPHRASE")
    if env:
        return env
    passphrase = getpass.getpass("Phrase de passe du keystore : ")
    if confirm and getpass.getpass("Confirmation : ") != passphrase:
        raise protocol.ProtocolError("Les phrases de passe ne correspondent pas.")
    return passphrase

def _account_password(prompt: str = "Mot de passe : ") -> str:
    return os.environ.get("PQC_PASSWORD") or getpass.getpass(prompt)

# ------------------------------------------------------------
# Commandes
# ------------------------------------------------------------

def cmd_register(profile: Profile, args) -> None:
    password = _account_password("Mot de passe du compte : ")
    user_id = profile.api(logged_in=False).register(args.username, args.email, password)
    print(f"Compte créé (id {user_id}). Connectez-vous avec la commande login.")


def cmd_login(profile: Profile, args) -> None:
    api = profile.api(logged_in=False)
    profile.config["token"] = api.login(args.email, _account_password("Mot de passe : "))
    me = api.me()
    profile.config["user_id"] = me["id"]
    profile.config["contacts"][str(me["id"])] = me["username"]
    profile.save()
    print(f"Connecté en tant que {me['username']} (id {me['id']}).")


def cmd_init(profile: Profile, args) -> None:
    api, my_id = profile.api(), profile.user_id()
    keystore = Keystore.create(profile.keystore_path, _passphrase(confirm=True))
    protocol.setup_identity(api, keystore)
    ids = protocol.publish_prekeys(api, keystore, my_id, PREKEY_BATCH)
    print(f"Identité publiée, {len(ids)} PreKeys publiées.")
    print(f"Votre empreinte : {protocol.fingerprint(keystore.identity_public_key())}")


def cmd_prekeys(profile: Profile, args) -> None:
    api, my_id, keystore = profile.api(), profile.user_id(), profile.keystore()
    ids = protocol.publish_prekeys(api, keystore, my_id, args.count)
    print(f"{len(ids)} PreKeys publiées.")


def cmd_connect(profile: Profile, args) -> None:
    api, my_id, keystore = profile.api(), profile.user_id(), profile.keystore()
    contact_id = profile.contact_id(api, args.username)
    handshake_id = protocol.connect(api, keystore, my_id, contact_id)
    print(f"Handshake #{handshake_id} envoyé à {args.username}. "
          "Attendez sa réponse, puis lancez sync.")


def cmd_sync(profile: Profile, args) -> None:
    api, my_id, keystore = profile.api(), profile.user_id(), profile.keystore()

    for contact_id in protocol.finalize_outgoing(api, keystore, my_id):
        print(f"Session établie avec {profile.name(contact_id, api)}.")

    for contact_id, error in protocol.accept_incoming(api, keystore, my_id):
        if error is None:
            print(f"Handshake de {profile.name(contact_id, api)} accepté.")
        else:
            print(f"Handshake de {profile.name(contact_id, api)} REFUSÉ : {error}", file=sys.stderr)

    messages = protocol.receive(api, keystore, my_id)
    for contact_id, text in messages:
        print(f"[{profile.name(contact_id)}] {text}")
    if not messages:
        print("Aucun nouveau message.")


def cmd_send(profile: Profile, args) -> None:
    api, keystore = profile.api(), profile.keystore()
    contact_id = profile.contact_id(api, args.username)
    protocol.send(api, keystore, contact_id, args.message)
    print("Message envoyé.")


def cmd_fingerprint(profile: Profile, args) -> None:
    keystore = profile.keystore()
    if args.username is None:
        print(f"Votre empreinte : {protocol.fingerprint(keystore.identity_public_key())}")
        return

    contact_id = profile.contact_id(profile.api(), args.username)
    pinned = keystore.known_identity(contact_id)
    if pinned is None:
        print(f"Aucune clé enregistrée pour {args.username} (pas encore de contact).")
    else:
        print(f"Empreinte de {args.username} : {protocol.fingerprint(pinned)}")


def cmd_trust(profile: Profile, args) -> None:
    api, keystore = profile.api(), profile.keystore()
    contact_id = profile.contact_id(api, args.username)
    pinned = keystore.known_identity(contact_id)
    served = base64.b64decode(api.get_identity(contact_id), validate=True)

    if pinned is None:
        print(f"Aucune clé enregistrée pour {args.username} : rien à remplacer.")
        return
    if pinned == served:
        print(f"La clé de {args.username} n'a pas changé.")
        return

    print(f"Ancienne empreinte : {protocol.fingerprint(pinned)}")
    print(f"Nouvelle empreinte : {protocol.fingerprint(served)}")
    print(f"Comparez la nouvelle empreinte avec {args.username} HORS du serveur "
          "(en personne, par téléphone).")
    if input("Les empreintes correspondent-elles ? Tapez « oui » : ").strip() != "oui":
        print("Clé non remplacée.")
        return

    keystore.replace_identity(contact_id, served)
    print(f"Nouvelle clé de {args.username} enregistrée.")


# ------------------------------------------------------------
# Point d'entrée
# ------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pqc", description="Client PQC-Messenger")
    parser.add_argument("--profile", default="default",
                        help="profil local (un dossier par utilisateur)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("register", help="créer un compte")
    p.add_argument("--username", required=True)
    p.add_argument("--email", required=True)
    p.set_defaults(func=cmd_register)

    p = sub.add_parser("login", help="se connecter")
    p.add_argument("--email", required=True)
    p.set_defaults(func=cmd_login)

    p = sub.add_parser("init", help="créer le keystore, publier identité et PreKeys")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("prekeys", help="publier de nouvelles PreKeys")
    p.add_argument("--count", type=int, default=PREKEY_BATCH)
    p.set_defaults(func=cmd_prekeys)

    p = sub.add_parser("connect", help="initier une conversation")
    p.add_argument("username")
    p.set_defaults(func=cmd_connect)

    p = sub.add_parser("sync", help="traiter les handshakes et lire les messages")
    p.set_defaults(func=cmd_sync)

    p = sub.add_parser("send", help="envoyer un message")
    p.add_argument("username")
    p.add_argument("message")
    p.set_defaults(func=cmd_send)

    p = sub.add_parser("fingerprint", help="afficher une empreinte")
    p.add_argument("username", nargs="?")
    p.set_defaults(func=cmd_fingerprint)

    p = sub.add_parser("trust", help="accepter une nouvelle clé après vérification")
    p.add_argument("username")
    p.set_defaults(func=cmd_trust)

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    profile = Profile(args.profile)

    try:
        args.func(profile, args)
    except protocol.TrustError as exc:
        print("\n!!! ALERTE DE SÉCURITÉ !!!", file=sys.stderr)
        print(f"La clé d'identité de {profile.name(exc.contact_id)} a changé.", file=sys.stderr)
        print(f"  enregistrée : {protocol.fingerprint(exc.pinned)}", file=sys.stderr)
        print(f"  reçue       : {protocol.fingerprint(exc.served)}", file=sys.stderr)
        print("Opération annulée. Vérifiez l'empreinte hors serveur, "
              f"puis : trust {profile.name(exc.contact_id)}", file=sys.stderr)
        return 2
    except ApiError as exc:
        if exc.status == 401:
            print("Session expirée ou invalide : relancez la commande login.", file=sys.stderr)
        else:
            print(f"Erreur du serveur ({exc.status}) : {exc.message}", file=sys.stderr)
        return 1
    except (protocol.ProtocolError, KeystoreError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
