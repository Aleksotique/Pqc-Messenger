import base64, hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.services.pqc_service import (
    generate_mlkem_keypair,
    encapsulate,
    decapsulate,
)

SESSION_KEY_SIZE = 32


def generate_ephemeral_keypair():
    """
    Génère une paire ML-KEM éphémère côté Alice.
    La clé privée ne doit jamais être envoyée au serveur.
    """
    return generate_mlkem_keypair()


def create_prekey_secret(bob_prekey_public_key: bytes):
    """
    Alice encapsule un secret vers la One-Time PreKey
    publique de Bob.

    Retourne :
    - KEM ciphertext
    - secret partagé S1
    """
    return encapsulate(bob_prekey_public_key)


def create_ephemeral_secret(alice_ephemeral_public_key: bytes):
    """
    Bob encapsule un second secret vers la clé publique
    ML-KEM éphémère d'Alice.

    Retourne :
    - KEM ciphertext
    - secret partagé S2
    """
    return encapsulate(alice_ephemeral_public_key)


def recover_prekey_secret(
    bob_prekey_private_key: bytes,
    prekey_ciphertext: bytes,
):
    """
    Bob récupère S1 grâce à sa One-Time PreKey privée.
    """
    return decapsulate(
        bob_prekey_private_key,
        prekey_ciphertext,
    )


def recover_ephemeral_secret(
    alice_ephemeral_private_key: bytes,
    ephemeral_ciphertext: bytes,
):
    """
    Alice récupère S2 grâce à sa clé privée éphémère.
    """
    return decapsulate(
        alice_ephemeral_private_key,
        ephemeral_ciphertext,
    )


def derive_session_key(
    prekey_secret: bytes,
    ephemeral_secret: bytes,
    context: bytes,
) -> bytes:
    """
    Combine les deux secrets ML-KEM puis dérive la clé de session
    avec HKDF-SHA256, en liant explicitement le contexte du handshake
    (identifiants, clés publiques, ciphertexts).

    Cette clé n'est PAS utilisée directement pour chiffrer des messages :
    elle alimente le ratchet (voir ratchet_service.py).
    """
    return HKDF(
        algorithm=hashes.SHA256(),
        length=SESSION_KEY_SIZE,
        salt=None,
        info=b"pqc-messenger/session/v2|" + context,
    ).derive(prekey_secret + ephemeral_secret)

def session_context(handshake: dict) -> bytes:
    """
    Contexte de dérivation de la clé de session, commun à Alice et Bob.

    `handshake` est la représentation JSON renvoyée par le serveur
    (champs binaires en base64). Les deux côtés doivent appeler cette
    même fonction : une seule différence d'octet donnerait deux clés
    de session différentes.
    """
    binding = hashlib.sha256(
        base64.b64decode(handshake["ephemeral_public_key"], validate=True)
        + base64.b64decode(handshake["prekey_ciphertext"], validate=True)
    ).digest()
    return (
        f"{handshake['id']}|{handshake['initiator_id']}|"
        f"{handshake['recipient_id']}|{handshake['prekey_id']}|"
    ).encode() + binding
