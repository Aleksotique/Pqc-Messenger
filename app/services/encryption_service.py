import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_message(message: str, key: bytes) -> str:

    if len(key) != 32:
        raise ValueError("La clé AES doit faire exactement 32 octets")

    nonce = os.urandom(12)

    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(
        nonce,
        message.encode("utf-8"),
        None
    )

    encrypted_data = nonce + ciphertext

    return base64.b64encode(encrypted_data).decode("utf-8")


def decrypt_message(encrypted_message: str, key: bytes) -> str:

    if len(key) != 32:
        raise ValueError("La clé AES doit faire exactement 32 octets")

    encrypted_data = base64.b64decode(encrypted_message)

    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]

    aesgcm = AESGCM(key)

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        None
    )

    return plaintext.decode("utf-8")