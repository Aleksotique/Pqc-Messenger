import base64
import os

import oqs

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


ML_KEM_ALGORITHM = "ML-KEM-768"
ML_DSA_ALGORITHM = "ML-DSA-65" # Même niveau de sécurité que ML-KEM-768
ML_DSA_PUBLIC_KEY_SIZE = 1952 # octets
ML_DSA_SIGNATURE_SIZE = 3309
ML_KEM_PUBLIC_KEY_SIZE = 1184
PREKEY_SIGNATURE_LABEL = b"pqc-messenger/prekey/ml-kem-768/v1"
MLKEM_PUBLIC_KEY_SIZE = 1184
AES_KEY_SIZE = 32
AES_NONCE_SIZE = 12

class InvalidSignature(Exception):
    """Signature ML-DSA invalide"""


def generate_mlkem_keypair():
    """
    Génère une paire de clés ML-KEM-768.

    Retourne :
        public_key : clé publique
        secret_key : clé privée
    """
    kem = oqs.KeyEncapsulation(ML_KEM_ALGORITHM)

    public_key = kem.generate_keypair()
    secret_key = kem.export_secret_key()

    return public_key, secret_key


def encapsulate(public_key: bytes):
    """
    Alice utilise la clé publique de Bob.

    Retourne :
        kem_ciphertext
        shared_secret
    """
    kem = oqs.KeyEncapsulation(ML_KEM_ALGORITHM)

    kem_ciphertext, shared_secret = kem.encap_secret(public_key)

    return kem_ciphertext, shared_secret


def decapsulate(secret_key: bytes, kem_ciphertext: bytes):
    """
    Bob récupère le secret partagé grâce à sa clé privée.
    """
    kem = oqs.KeyEncapsulation(
        ML_KEM_ALGORITHM,
        secret_key=secret_key,
    )

    shared_secret = kem.decap_secret(kem_ciphertext)

    return shared_secret


def generate_mldsa_keypair():
    """
    Génère une paire de clés ML-DSA-65.

    Retourne :
        public_key : clé publique
        secret_key : clé privée
    """
    dsa = oqs.Signature(ML_DSA_ALGORITHM)

    public_key = dsa.generate_keypair()
    secret_key = dsa.export_secret_key()

    return public_key, secret_key

def sign(secret_key: bytes, message: bytes) -> bytes:
    """
    Signe un message avec la clé plublique fournie

    Retourne :
        La signature du message
    """
    return oqs.Signature(ML_DSA_ALGORITHM, secret_key=secret_key).sign(message)

def verify(public_key: bytes, message: bytes, signature: bytes) -> None:
    """
    Vérifie la signature d'un message avec la clé publique fournie.
    Lève une Exception : InvalidSignature si la signature ne correspond
    pas à la signature obtenu avec la clé publique fournie. Sinon ne renvoi rien
    """
    if not oqs.Signature(ML_DSA_ALGORITHM).verify(message, signature, public_key):
        raise InvalidSignature


def derive_aes_key(shared_secret: bytes) -> bytes:
    """
    Transforme le secret partagé ML-KEM
    en clé AES-256 avec HKDF-SHA256.
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=None,
        info=b"pqc-messenger/ml-kem-768/aes-256-gcm",
    )

    return hkdf.derive(shared_secret)


def encrypt_message(message: str, aes_key: bytes) -> str:
    """
    Chiffre un message avec AES-256-GCM.
    """
    if len(aes_key) != AES_KEY_SIZE:
        raise ValueError("La clé AES doit faire 32 octets")

    nonce = os.urandom(AES_NONCE_SIZE)

    aesgcm = AESGCM(aes_key)

    ciphertext = aesgcm.encrypt(
        nonce,
        message.encode("utf-8"),
        None,
    )

    encrypted_data = nonce + ciphertext

    return base64.b64encode(encrypted_data).decode("utf-8")


def decrypt_message(encrypted_message: str, aes_key: bytes) -> str:
    """
    Déchiffre un message avec AES-256-GCM.
    """
    if len(aes_key) != AES_KEY_SIZE:
        raise ValueError("La clé AES doit faire 32 octets")

    encrypted_data = base64.b64decode(encrypted_message)

    if len(encrypted_data) < AES_NONCE_SIZE:
        raise ValueError("Ciphertext invalide")

    nonce = encrypted_data[:AES_NONCE_SIZE]
    ciphertext = encrypted_data[AES_NONCE_SIZE:]

    aesgcm = AESGCM(aes_key)

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        None,
    )

    return plaintext.decode("utf-8")

def prekey_signature_message(user_id: int, prekey_public_key: bytes) -> bytes:
    """
    Construit le message que Bob signe pour une PreKey, et qu'Alice
    reconstruit pour vérifier la signature.

    Format : LIBELLÉ || user_id (8 octets, big-endian) || clé publique ML-KEM
    Chaque partie a une taille fixe : aucune ambiguïté possible.
    """
    if not isinstance(user_id, int) or user_id <= 0:
        raise ValueError("user_id invalide")

    if len(prekey_public_key) != MLKEM_PUBLIC_KEY_SIZE:
        raise ValueError("Clé publique ML-KEM-768 invalide")

    user_id_bytes = user_id.to_bytes(8, "big")

    return PREKEY_SIGNATURE_LABEL + user_id_bytes + bytes(prekey_public_key)
