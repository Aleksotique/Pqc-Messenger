import base64

from app.services.pqc_service import (
    encapsulate,
    derive_aes_key,
    encrypt_message,
    decapsulate,
    decrypt_message,
)


def encrypt_for_recipient(
    message: str,
    recipient_public_key: bytes,
):
    """
    Chiffre localement un message destiné à un destinataire.

    Retourne :
        kem_ciphertext_base64
        ciphertext
    """

    kem_ciphertext, shared_secret = encapsulate(
        recipient_public_key
    )

    aes_key = derive_aes_key(
        shared_secret
    )

    ciphertext = encrypt_message(
        message,
        aes_key
    )

    kem_ciphertext_base64 = base64.b64encode(
        kem_ciphertext
    ).decode("utf-8")

    return kem_ciphertext_base64, ciphertext


def decrypt_from_sender(
    kem_ciphertext_base64: str,
    ciphertext: str,
    recipient_secret_key: bytes,
):
    """
    Déchiffre localement un message reçu.
    """

    kem_ciphertext = base64.b64decode(
        kem_ciphertext_base64
    )

    shared_secret = decapsulate(
        recipient_secret_key,
        kem_ciphertext
    )

    aes_key = derive_aes_key(
        shared_secret
    )

    return decrypt_message(
        ciphertext,
        aes_key
    )