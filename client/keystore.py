"""
Keystore local chiffré (côté client).

Les clés privées (PreKeys ML-KEM) ne sont jamais écrites en clair sur le
disque. Elles sont regroupées dans un seul fichier JSON, chiffré avec
AES-256-GCM. La clé de chiffrement est dérivée d'une phrase de passe avec
scrypt.

Format du fichier :

    {
      "version": 3,
      "n": 32768, "r": 8, "p": 1,      paramètres scrypt
      "salt": "...",                    sel scrypt (base64)
      "nonce": "...",                   nonce AES-GCM (base64)
      "ciphertext": "..."               contenu chiffré + tag (base64)
    }

Les paramètres (version, n, r, p, sel) sont authentifiés comme AAD : les
modifier fait échouer le déchiffrement.

Stocke aussi l'identité du propriétaire (clé publique et privé ML-DSA) et
celles des utilisateurs avec qui le propriétaire a été en contact.

Limites connues :
- Python ne permet pas d'effacer proprement les octets d'une clé en mémoire.
- Après `pop_prekey`, le fichier est réécrit sans la clé, mais l'ancien
  contenu peut subsister physiquement sur un SSD ou dans une sauvegarde
  (pas d'effacement sécurisé). Le chiffrement limite ce risque : un ancien
  bloc reste illisible sans la phrase de passe.
"""

import base64
import json
import os
import tempfile
import unicodedata
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from app.services.pqc_service import ML_DSA_ALGORITHM, ML_DSA_PUBLIC_KEY_SIZE, generate_mldsa_keypair
from app.services.pqc_service import sign as mldsa_sign

FORMAT_VERSION = 3

SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1

# Bornes acceptées à la lecture, pour qu'un fichier malveillant ne puisse pas
# imposer un coût mémoire démesuré (n = 2**18 -> environ 256 Mo).
SCRYPT_N_MIN = 2 ** 14
SCRYPT_N_MAX = 2 ** 18

SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32


class KeystoreError(Exception):
    """Erreur générale du keystore (fichier absent, format invalide...)."""


class WrongPassphrase(KeystoreError):
    """Phrase de passe incorrecte, ou fichier altéré."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)

def _chain_to_json(state: dict) -> dict:
    """État de RatchetChain (bytes) -> dictionnaire sérialisable en JSON."""
    return {
        "chain_key": _b64(state["chain_key"]),
        "sender_id": int(state["sender_id"]),
        "recipient_id": int(state["recipient_id"]),
        "handshake_id": int(state["handshake_id"]),
        "counter": int(state["counter"]),
    }


def _chain_from_json(data: dict) -> dict:
    """Inverse de _chain_to_json."""
    return {
        "chain_key": _unb64(data["chain_key"]),
        "sender_id": int(data["sender_id"]),
        "recipient_id": int(data["recipient_id"]),
        "handshake_id": int(data["handshake_id"]),
        "counter": int(data["counter"]),
    }

def _normalize(passphrase: str) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise KeystoreError("La phrase de passe ne peut pas être vide")
    return unicodedata.normalize("NFKC", passphrase).encode("utf-8")


def _check_n(n: int) -> None:
    if n < SCRYPT_N_MIN or n > SCRYPT_N_MAX or n & (n - 1):
        raise KeystoreError(
            f"Paramètre scrypt n invalide : {n} "
            f"(puissance de 2 entre {SCRYPT_N_MIN} et {SCRYPT_N_MAX})"
        )


def _derive_key(passphrase: bytes, salt: bytes, n: int) -> bytes:
    return Scrypt(
        salt=salt, length=KEY_SIZE, n=n, r=SCRYPT_R, p=SCRYPT_P
    ).derive(passphrase)


def _aad(n: int, salt: bytes) -> bytes:
    return (
        f"pqc-messenger/keystore|v{FORMAT_VERSION}|"
        f"{n}|{SCRYPT_R}|{SCRYPT_P}|"
    ).encode("ascii") + salt


class Keystore:
    """Ne pas instancier directement : utiliser create, open ou open_or_create."""

    def __init__(self, path: Path, key: bytes, salt: bytes, n: int, prekeys: dict, identity: dict, known_identities: dict, pending_handshakes: dict, sessions: dict):
        self._path = path
        self._key = key
        self._salt = salt
        self._n = n
        self._prekeys = prekeys                    # {"id serveur": clé privée (bytes)}
        self._identity = identity                  # {"algorithm": str, "public_key": bytes, "secret_key": bytes}
        self._known_identities = known_identities  # {"user_id": {"algorithm": str, "public_key": bytes}}
        self._pending_handshakes = pending_handshakes
        self._sessions = sessions

    # ------------------------------------------------------------
    # Création / ouverture
    # ------------------------------------------------------------

    @classmethod
    def create(cls, path, passphrase: str, scrypt_n: int = SCRYPT_N) -> "Keystore":
        path = Path(path)
        secret = _normalize(passphrase)
        _check_n(scrypt_n)

        if path.exists():
            raise KeystoreError(f"Le keystore existe déjà : {path}")

        mldsa_pk, mldsa_sk = generate_mldsa_keypair()
        identity = { "algorithm": ML_DSA_ALGORITHM, "public_key": mldsa_pk, "secret_key": mldsa_sk }

        salt = os.urandom(SALT_SIZE)
        key = _derive_key(secret, salt, scrypt_n)

        keystore = cls(path, key, salt, scrypt_n, {}, identity, {}, {}, {})
        keystore._save()
        return keystore

    @classmethod
    def open(cls, path, passphrase: str) -> "Keystore":
        path = Path(path)
        secret = _normalize(passphrase)

        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise KeystoreError(f"Keystore introuvable : {path}") from None
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise KeystoreError("Keystore illisible") from None

        try:
            if document["version"] != FORMAT_VERSION:
                raise KeystoreError(
                    f"Version de keystore non prise en charge : {document['version']}"
                )
            n, r, p = int(document["n"]), int(document["r"]), int(document["p"])
            salt = _unb64(document["salt"])
            nonce = _unb64(document["nonce"])
            ciphertext = _unb64(document["ciphertext"])
        except KeystoreError:
            raise
        except (KeyError, TypeError, ValueError):
            raise KeystoreError("Format de keystore invalide") from None

        _check_n(n)

        if (r, p) != (SCRYPT_R, SCRYPT_P):
            raise KeystoreError("Paramètres scrypt non pris en charge")

        if len(salt) != SALT_SIZE or len(nonce) != NONCE_SIZE:
            raise KeystoreError("Format de keystore invalide")

        key = _derive_key(secret, salt, n)

        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, _aad(n, salt))
        except InvalidTag:
            raise WrongPassphrase(
                "Phrase de passe incorrecte ou keystore altéré"
            ) from None

        try:
            payload = json.loads(plaintext)
            prekeys = {
                str(int(prekey_id)): _unb64(value)
                for prekey_id, value in payload["prekeys"].items()
            }
            identity = {
                "algorithm": payload["identity"]["algorithm"],
                "public_key": _unb64(payload["identity"]["public_key"]),
                "secret_key": _unb64(payload["identity"]["secret_key"])
            }
            known_identities = {
                str(int(user_id)): {"algorithm": contact["algorithm"], "public_key": _unb64(contact["public_key"])}
                for user_id, contact in payload["known_identities"].items()
            }
            pending_handshakes = {
                str(int(handshake_id)): {
                    "recipient_id": int(pending["recipient_id"]),
                    "ephemeral_secret_key": _unb64(pending["ephemeral_secret_key"]),
                    "s1": _unb64(pending["s1"]),
                }
                for handshake_id, pending in payload["pending_handshakes"].items()
            }
            sessions = {
                str(int(contact_id)): {
                    "handshake_id": int(session["handshake_id"]),
                    "send_chain": _chain_from_json(session["send_chain"]),
                    "recv_chain": _chain_from_json(session["recv_chain"]),
                }
                for contact_id, session in payload["sessions"].items()
            }

            if identity["algorithm"] != ML_DSA_ALGORITHM:
                raise KeystoreError("Algorithme d'identité non pris en charge")
        except (KeyError, TypeError, ValueError):
            raise KeystoreError("Contenu du keystore invalide") from None

        return cls(path, key, salt, n, prekeys, identity, known_identities, pending_handshakes, sessions)

    @classmethod
    def open_or_create(
        cls, path, passphrase: str, scrypt_n: int = SCRYPT_N
    ) -> "Keystore":
        if Path(path).exists():
            return cls.open(path, passphrase)
        return cls.create(path, passphrase, scrypt_n=scrypt_n)

    # ------------------------------------------------------------
    # PreKeys
    # ------------------------------------------------------------

    def add_prekey(self, server_id: int, private_key: bytes) -> None:
        """Enregistre la clé privée de la PreKey publiée sous cet id serveur."""
        if not isinstance(private_key, (bytes, bytearray)) or not private_key:
            raise KeystoreError("Clé privée invalide")

        key = str(int(server_id))

        if key in self._prekeys:
            raise KeystoreError(f"La PreKey #{key} existe déjà dans le keystore")

        self._prekeys[key] = bytes(private_key)

        try:
            self._save()
        except BaseException:
            del self._prekeys[key]
            raise

    def has_prekey(self, server_id: int) -> bool:
        return str(int(server_id)) in self._prekeys

    def prekey_ids(self) -> list:
        return sorted(int(key) for key in self._prekeys)

    def get_prekey(self, server_id: int) -> bytes:
        """Lit la clé privée sans la supprimer."""
        try:
            return self._prekeys[str(int(server_id))]
        except KeyError:
            raise KeyError(
                f"Aucune clé privée pour la PreKey #{server_id}"
            ) from None

    def pop_prekey(self, server_id: int) -> bytes:
        """
        Retourne la clé privée ET la supprime du fichier.

        À appeler dès que Bob répond au handshake : la clé n'existe plus
        après usage (propriété de Forward Secrecy de la PreKey).
        """
        key = str(int(server_id))

        try:
            private_key = self._prekeys.pop(key)
        except KeyError:
            raise KeyError(
                f"Aucune clé privée pour la PreKey #{server_id}"
            ) from None

        try:
            self._save()
        except BaseException:
            self._prekeys[key] = private_key
            raise

        return private_key

    # ------------------------------------------------------------
    # Identité
    # ------------------------------------------------------------

    def identity_public_key(self) -> bytes:
        """Renvoi la clé publque du propriétaire du keystore"""
        return self._identity["public_key"]

    def sign(self, message: bytes) -> bytes:
        """Renvoi la signature du message"""
        return mldsa_sign(self._identity["secret_key"], message)

    # ------------------------------------------------------------
    # Contacts
    # ------------------------------------------------------------

    def known_identity(self, user_id) -> bytes | None:
        """Renvoi la clé publique d'une personne connu None sinon"""
        user = self._known_identities.get(str(int(user_id)))
        if user is None: return None
        return user.get("public_key")

    def pin_identity(self, user_id, public_key: bytes) -> None:
        """Enregistre la clé publique d'un nouveau contact"""
        if not isinstance(public_key, (bytes, bytearray)) or not public_key:
            raise KeystoreError("Clé ML-DSA invalide")

        key = str(int(user_id))

        if key in self._known_identities:
            raise KeystoreError("Le contact existe déjà dans le keystore")

        if len(bytes(public_key)) !=  ML_DSA_PUBLIC_KEY_SIZE:
            raise KeystoreError("La clé ML-DSA n'a pas la bonne longueur")

        self._known_identities[key] = {
            "algorithm": ML_DSA_ALGORITHM,
            "public_key": bytes(public_key)
        }

        try:
            self._save()
        except BaseException:
            del self._known_identities[key]
            raise

    def replace_identity(self, user_id, public_key: bytes) -> None:
        """Remplace la clé publique d'un contact existant"""
        if not isinstance(public_key, (bytes, bytearray)) or not public_key:
            raise KeystoreError("Clé ML-DSA invalide")

        key = str(int(user_id))

        if key not in self._known_identities:
            raise KeystoreError("Le contact n'existe pas dans le keystore")

        if len(bytes(public_key)) !=  ML_DSA_PUBLIC_KEY_SIZE:
            raise KeystoreError("La clé ML-DSA n'a pas la bonne longueur")

        old_identity = self._known_identities[key]

        self._known_identities[key] = {
            "algorithm": ML_DSA_ALGORITHM,
            "public_key": bytes(public_key)
        }

        try:
            self._save()
        except BaseException:
            self._known_identities[key] = old_identity
            raise

    # ------------------------------------------------------------
    # Handshakes en attente (côté initiateur)
    # ------------------------------------------------------------

    def add_pending_handshake(self, handshake_id, recipient_id,
                              ephemeral_secret_key: bytes, s1: bytes) -> None:
        """Alice mémorise ce qu'il lui faut pour finaliser le handshake."""
        for value in (ephemeral_secret_key, s1):
            if not isinstance(value, (bytes, bytearray)) or not value:
                raise KeystoreError("Secret de handshake invalide")

        key = str(int(handshake_id))

        if key in self._pending_handshakes:
            raise KeystoreError(f"Le handshake #{key} est déjà en attente")

        self._pending_handshakes[key] = {
            "recipient_id": int(recipient_id),
            "ephemeral_secret_key": bytes(ephemeral_secret_key),
            "s1": bytes(s1),
        }

        try:
            self._save()
        except BaseException:
            del self._pending_handshakes[key]
            raise

    def pending_handshake_ids(self) -> list:
        return sorted(int(key) for key in self._pending_handshakes)

    def get_pending_handshake(self, handshake_id) -> dict:
        """Lit un handshake en attente sans le supprimer."""
        try:
            return dict(self._pending_handshakes[str(int(handshake_id))])
        except KeyError:
            raise KeyError(f"Aucun handshake en attente #{handshake_id}") from None

    # ------------------------------------------------------------
    # Sessions
    # ------------------------------------------------------------

    def _set_session(self, contact_id, handshake_id, send_state, recv_state):
        """Remplace la session et renvoie (clé, ancienne session ou None)."""
        key = str(int(contact_id))
        old = self._sessions.get(key)
        self._sessions[key] = {
            "handshake_id": int(handshake_id),
            "send_chain": dict(send_state),
            "recv_chain": dict(recv_state),
        }
        return key, old

    def _restore_session(self, key, old):
        if old is None:
            del self._sessions[key]
        else:
            self._sessions[key] = old

    def complete_handshake(self, handshake_id, contact_id,
                           send_state: dict, recv_state: dict) -> None:
        """
        Côté Alice : supprime le handshake en attente ET crée la session,
        en une seule écriture (jamais l'un sans l'autre sur le disque).
        """
        hs_key = str(int(handshake_id))

        if hs_key not in self._pending_handshakes:
            raise KeyError(f"Aucun handshake en attente #{handshake_id}")

        pending = self._pending_handshakes.pop(hs_key)
        key, old = self._set_session(contact_id, handshake_id, send_state, recv_state)

        try:
            self._save()
        except BaseException:
            self._pending_handshakes[hs_key] = pending
            self._restore_session(key, old)
            raise

    def accept_handshake(self, prekey_id, handshake_id, contact_id,
                         send_state: dict, recv_state: dict) -> None:
        """
        Côté Bob : supprime la clé privée de la PreKey ET crée la session,
        en une seule écriture.
        """
        pk_key = str(int(prekey_id))

        if pk_key not in self._prekeys:
            raise KeyError(f"Aucune clé privée pour la PreKey #{prekey_id}")

        private_key = self._prekeys.pop(pk_key)
        key, old = self._set_session(contact_id, handshake_id, send_state, recv_state)

        try:
            self._save()
        except BaseException:
            self._prekeys[pk_key] = private_key
            self._restore_session(key, old)
            raise

    def save_session(self, contact_id, send_state: dict, recv_state: dict) -> None:
        """Met à jour les chaînes d'une session existante (après chaque message)."""
        key = str(int(contact_id))

        if key not in self._sessions:
            raise KeyError(f"Aucune session avec le contact #{contact_id}")

        old = self._sessions[key]
        self._sessions[key] = {
            "handshake_id": old["handshake_id"],
            "send_chain": dict(send_state),
            "recv_chain": dict(recv_state),
        }

        try:
            self._save()
        except BaseException:
            self._sessions[key] = old
            raise

    def get_session(self, contact_id) -> dict | None:
        """Renvoie {"handshake_id", "send_chain", "recv_chain"}, ou None."""
        session = self._sessions.get(str(int(contact_id)))
        if session is None:
            return None
        return {
            "handshake_id": session["handshake_id"],
            "send_chain": dict(session["send_chain"]),
            "recv_chain": dict(session["recv_chain"]),
        }

    # ------------------------------------------------------------
    # Écriture
    # ------------------------------------------------------------

    def _save(self) -> None:
        payload = json.dumps(
        {
            "identity": {
                "algorithm": self._identity["algorithm"],
                "public_key": _b64(self._identity["public_key"]),
                "secret_key": _b64(self._identity["secret_key"]),
            },
            "prekeys": {k: _b64(v) for k, v in self._prekeys.items()},
            "known_identities": {
                user_id: {"algorithm": contact["algorithm"], "public_key": _b64(contact["public_key"])}
                for user_id, contact in self._known_identities.items()
            },
            "pending_handshakes": {
                handshake_id: {
                    "recipient_id": pending["recipient_id"],
                    "ephemeral_secret_key": _b64(pending["ephemeral_secret_key"]),
                    "s1": _b64(pending["s1"]),
                }
                for handshake_id, pending in self._pending_handshakes.items()
            },
            "sessions": {
                contact_id: {
                    "handshake_id": session["handshake_id"],
                    "send_chain": _chain_to_json(session["send_chain"]),
                    "recv_chain": _chain_to_json(session["recv_chain"]),
                }
                for contact_id, session in self._sessions.items()
            },
        },
        sort_keys=True,
        ).encode("utf-8")

        nonce = os.urandom(NONCE_SIZE)
        ciphertext = AESGCM(self._key).encrypt(
            nonce, payload, _aad(self._n, self._salt)
        )

        document = {
            "version": FORMAT_VERSION,
            "n": self._n,
            "r": SCRYPT_R,
            "p": SCRYPT_P,
            "salt": _b64(self._salt),
            "nonce": _b64(nonce),
            "ciphertext": _b64(ciphertext),
        }

        self._path.parent.mkdir(parents=True, exist_ok=True)

        # Écriture atomique : fichier temporaire puis remplacement.
        fd, tmp_name = tempfile.mkstemp(
            dir=self._path.parent,
            prefix=self._path.name + ".",
            suffix=".tmp",
        )

        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tmp:
                json.dump(document, tmp, indent=2)
                tmp.flush()
                os.fsync(tmp.fileno())

            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass

            os.replace(tmp_name, self._path)

        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
