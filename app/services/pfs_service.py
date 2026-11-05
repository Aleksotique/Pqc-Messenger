import base64
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.services.pqc_service import (
    generate_mlkem_keypair,
    encapsulate,
    decapsulate,
)

AES_KEY_SIZE = 32
NONCE_SIZE = 12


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
) -> bytes:
    """
    Combine les deux secrets ML-KEM puis dérive
    une clé AES-256 de session avec HKDF-SHA256.
    """
    combined_secret = (
        prekey_secret +
        ephemeral_secret
    )

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=None,
        info=b"pqc-messenger/ml-kem-768/otp-prekey-pfs/aes-256-gcm",
    )

    return hkdf.derive(combined_secret)


def encrypt_session_message(
    message: str,
    session_key: bytes,
) -> str:
    if len(session_key) != AES_KEY_SIZE:
        raise ValueError(
            "La clé de session doit faire 32 octets"
        )

    nonce = os.urandom(NONCE_SIZE)

    aesgcm = AESGCM(session_key)

    ciphertext = aesgcm.encrypt(
        nonce,
        message.encode("utf-8"),
        None,
    )

    encrypted_data = nonce + ciphertext

    return base64.b64encode(
        encrypted_data
    ).decode("utf-8")


def decrypt_session_message(
    encrypted_message: str,
    session_key: bytes,
) -> str:
    if len(session_key) != AES_KEY_SIZE:
        raise ValueError(
            "La clé de session doit faire 32 octets"
        )

    encrypted_data = base64.b64decode(
        encrypted_message,
        validate=True,
    )

    if len(encrypted_data) < NONCE_SIZE:
        raise ValueError(
            "Ciphertext invalide"
        )

    nonce = encrypted_data[:NONCE_SIZE]
    ciphertext = encrypted_data[NONCE_SIZE:]

    aesgcm = AESGCM(session_key)

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        None,
    )

    return plaintext.decode("utf-8")