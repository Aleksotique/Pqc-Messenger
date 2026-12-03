"""
Logique du protocole côté client.
"""

import base64
import hashlib

from cryptography.exceptions import InvalidTag

from app.services.pfs_service import (
    create_ephemeral_secret,
    create_prekey_secret,
    derive_session_key,
    generate_ephemeral_keypair,
    recover_ephemeral_secret,
    recover_prekey_secret,
    session_context,
)
from app.services.pqc_service import (
    InvalidSignature,
    generate_mlkem_keypair,
    handshake_signature_message,
    prekey_signature_message,
    verify,
)
from app.services.ratchet_service import RatchetChain, derive_chains
from client.api import ApiClient, ApiError
from client.keystore import Keystore


class ProtocolError(Exception):
    """Opération impossible ou données invalides."""


class TrustError(ProtocolError):
    """La clé d'identité d'un contact a changé : arrêt jusqu'à vérification."""

    def __init__(self, contact_id: int, pinned: bytes, served: bytes):
        super().__init__(
            f"La clé d'identité du contact #{contact_id} a changé. "
            "Comparez les empreintes hors serveur avant de lui faire confiance."
        )
        self.contact_id = contact_id
        self.pinned = pinned
        self.served = served


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def fingerprint(public_key: bytes) -> str:
    """Empreinte lisible d'une clé d'identité : 32 caractères hexa par groupes de 4."""
    digest = hashlib.sha256(b"pqc-messenger/fingerprint/v1" + public_key).hexdigest()[:32]
    return " ".join(digest[i:i + 4] for i in range(0, 32, 4))


def _chains(session_key: bytes, handshake_id: int,
            my_id: int, contact_id: int, initiator: bool):
    """Les deux chaînes de ce côté : (envoi, réception)."""
    a2b, b2a = derive_chains(session_key, handshake_id)
    if initiator:
        return (RatchetChain(a2b, my_id, contact_id, handshake_id),
                RatchetChain(b2a, contact_id, my_id, handshake_id))
    return (RatchetChain(b2a, my_id, contact_id, handshake_id),
            RatchetChain(a2b, contact_id, my_id, handshake_id))


# ------------------------------------------------------------
# Mise en place
# ------------------------------------------------------------

def setup_identity(api: ApiClient, keystore: Keystore) -> None:
    """Publie la clé d'identité (sans effet si la même est déjà publiée)."""
    try:
        api.publish_identity(_b64(keystore.identity_public_key()))
    except ApiError as exc:
        if exc.status == 409:
            raise ProtocolError(
                "Une autre clé d'identité est déjà publiée pour ce compte."
            ) from None
        raise


def publish_prekeys(api: ApiClient, keystore: Keystore,
                    my_id: int, count: int) -> list:
    """Génère, signe et publie `count` PreKeys. Renvoie leurs id."""
    ids = []
    for _ in range(count):
        public, secret = generate_mlkem_keypair()
        signature = keystore.sign(prekey_signature_message(my_id, public))
        prekey_id = api.publish_prekey(_b64(public), _b64(signature))
        keystore.add_prekey(prekey_id, secret)
        ids.append(prekey_id)
    return ids


# ------------------------------------------------------------
# Confiance
# ------------------------------------------------------------

def check_identity(api: ApiClient, keystore: Keystore, contact_id: int) -> bytes:
    """
    Renvoie la clé d'identité de confiance du contact.
    Premier contact : la clé servie est épinglée.
    Contacts suivants : elle doit être identique à la clé épinglée.
    """
    served = _unb64(api.get_identity(contact_id))
    pinned = keystore.known_identity(contact_id)

    if pinned is None:
        keystore.pin_identity(contact_id, served)
        return served

    if pinned != served:
        raise TrustError(contact_id, pinned, served)

    return pinned


# ------------------------------------------------------------
# Handshake
# ------------------------------------------------------------

def connect(api: ApiClient, keystore: Keystore, my_id: int, contact_id: int) -> int:
    """Alice : initie un handshake vers contact_id. Renvoie son id."""
    identity = check_identity(api, keystore, contact_id)

    prekey = api.get_prekey(contact_id)
    if prekey["user_id"] != contact_id:
        raise ProtocolError("Le serveur a renvoyé la PreKey d'un autre utilisateur.")

    prekey_public = _unb64(prekey["public_key"])
    try:
        verify(identity,
               prekey_signature_message(contact_id, prekey_public),
               _unb64(prekey["signature"]))
    except InvalidSignature:
        raise ProtocolError(
            "Signature de PreKey invalide : le serveur a peut-être substitué la clé."
        ) from None

    # Vérifications passées : on peut encapsuler
    eph_public, eph_secret = generate_ephemeral_keypair()
    prekey_ct, s1 = create_prekey_secret(prekey_public)
    signature = keystore.sign(handshake_signature_message(
        my_id, contact_id, prekey["id"], eph_public, prekey_ct
    ))

    handshake_id = api.create_handshake(
        contact_id, prekey["id"], _b64(eph_public), _b64(prekey_ct), _b64(signature)
    )
    keystore.add_pending_handshake(handshake_id, contact_id, eph_secret, s1)
    return handshake_id


def accept_incoming(api: ApiClient, keystore: Keystore, my_id: int) -> list:
    """
    Bob : traite les handshakes reçus.
    Renvoie une liste de (initiator_id, None si accepté, sinon message d'erreur).
    Une erreur sur un handshake n'empêche pas de traiter les autres.
    """
    results = []

    for h in api.pending_handshakes():
        initiator_id = h["initiator_id"]
        try:
            if h["recipient_id"] != my_id:
                raise ProtocolError("Handshake destiné à un autre utilisateur.")
            if not keystore.has_prekey(h["prekey_id"]):
                raise ProtocolError(f"Clé privée de la PreKey #{h['prekey_id']} absente.")

            identity = check_identity(api, keystore, initiator_id)

            eph_public = _unb64(h["ephemeral_public_key"])
            prekey_ct = _unb64(h["prekey_ciphertext"])
            try:
                verify(identity,
                       handshake_signature_message(
                           initiator_id, my_id, h["prekey_id"], eph_public, prekey_ct),
                       _unb64(h["signature"]))
            except InvalidSignature:
                raise ProtocolError("Signature du handshake invalide.") from None

            s1 = recover_prekey_secret(keystore.get_prekey(h["prekey_id"]), prekey_ct)
            eph_ct, s2 = create_ephemeral_secret(eph_public)
            session_key = derive_session_key(s1, s2, session_context(h))
            send, recv = _chains(session_key, h["id"], my_id, initiator_id, initiator=False)

            # Sauvegarder (PreKey consommée + session) AVANT de répondre
            keystore.accept_handshake(
                h["prekey_id"], h["id"], initiator_id, send.to_state(), recv.to_state()
            )
            api.respond_handshake(h["id"], _b64(eph_ct))
            results.append((initiator_id, None))

        except ProtocolError as exc:   # TrustError compris
            results.append((initiator_id, str(exc)))

    return results


def finalize_outgoing(api: ApiClient, keystore: Keystore, my_id: int) -> list:
    """
    Alice : finalise les handshakes auxquels le destinataire a répondu.
    Renvoie la liste des contact_id avec qui une session vient d'être créée.
    """
    created = []

    for handshake_id in keystore.pending_handshake_ids():
        pending = keystore.get_pending_handshake(handshake_id)
        h = api.get_handshake(handshake_id)

        if h["status"] != "responded":
            continue

        contact_id = pending["recipient_id"]
        if h["initiator_id"] != my_id or h["recipient_id"] != contact_id:
            raise ProtocolError(f"Handshake #{handshake_id} incohérent.")

        s2 = recover_ephemeral_secret(
            pending["ephemeral_secret_key"], _unb64(h["ephemeral_ciphertext"])
        )
        session_key = derive_session_key(pending["s1"], s2, session_context(h))
        send, recv = _chains(session_key, handshake_id, my_id, contact_id, initiator=True)

        keystore.complete_handshake(handshake_id, contact_id, send.to_state(), recv.to_state())
        created.append(contact_id)

    return created


# ------------------------------------------------------------
# Messages
# ------------------------------------------------------------

def send(api: ApiClient, keystore: Keystore, contact_id: int, text: str) -> None:
    session = keystore.get_session(contact_id)
    if session is None:
        raise ProtocolError("Aucune session avec ce contact : lancez d'abord connect puis sync.")

    chain = RatchetChain.from_state(session["send_chain"])
    counter = chain.counter
    wire = chain.encrypt(text.encode("utf-8"))

    # Sauvegarder AVANT d'envoyer : un compteur ne doit jamais être réutilisé
    keystore.save_session(contact_id, chain.to_state(), session["recv_chain"])
    api.send_message(contact_id, session["handshake_id"], _b64(wire), counter)


def receive(api: ApiClient, keystore: Keystore, my_id: int) -> list:
    """Renvoie la liste des nouveaux messages : (contact_id, texte)."""
    incoming = sorted(
        (m for m in api.messages() if m["recipient_id"] == my_id),
        key=lambda m: (m["sender_id"], m["counter"]),
    )

    received = []
    by_contact = {}
    for m in incoming:
        by_contact.setdefault(m["sender_id"], []).append(m)

    for contact_id, messages in by_contact.items():
        session = keystore.get_session(contact_id)
        if session is None:
            continue

        recv = RatchetChain.from_state(session["recv_chain"])
        for m in messages:
            if m["handshake_id"] != session["handshake_id"]:
                continue             # ancienne session
            if m["counter"] < recv.counter:
                continue             # déjà lu
            if m["counter"] > recv.counter:
                break                # message manquant : la suite est bloquée
            try:
                text = recv.decrypt(_unb64(m["ciphertext"])).decode("utf-8")
            except (InvalidTag, ValueError):
                break                # message altéré : on s'arrête là
            received.append((contact_id, text))

        keystore.save_session(contact_id, session["send_chain"], recv.to_state())

    return received
