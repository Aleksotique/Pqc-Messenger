import base64
import os

import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


ALGORITHM = "ML-KEM-768"


def derive_aes_key(shared_secret: bytes) -> bytes:
    """
    Transforme le secret partagé ML-KEM en clé AES-256
    avec HKDF-SHA256.
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"pqc-messenger/ml-kem-768/aes-256-gcm",
    )

    return hkdf.derive(shared_secret)


def encrypt_message(message: str, aes_key: bytes) -> str:
    """
    Chiffrement AES-256-GCM.
    Le nonce est généré aléatoirement et placé devant le ciphertext.
    """
    nonce = os.urandom(12)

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
    Déchiffrement AES-256-GCM.
    """
    encrypted_data = base64.b64decode(encrypted_message)

    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]

    aesgcm = AESGCM(aes_key)

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        None,
    )

    return plaintext.decode("utf-8")


print("======================================")
print(" ML-KEM-768 + HKDF + AES-256-GCM")
print("======================================")

# ============================================================
# 1. BOB : génération de sa paire de clés ML-KEM
# ============================================================

print("\n[1] BOB - Génération de la paire ML-KEM")

bob = oqs.KeyEncapsulation(ALGORITHM)

bob_public_key = bob.generate_keypair()
bob_secret_key = bob.export_secret_key()

print(f"Clé publique Bob : {len(bob_public_key)} octets")
print(f"Clé privée Bob   : {len(bob_secret_key)} octets")


# ============================================================
# 2. ALICE : encapsulation
# ============================================================

print("\n[2] ALICE - Encapsulation")

alice = oqs.KeyEncapsulation(ALGORITHM)

kem_ciphertext, alice_shared_secret = alice.encap_secret(
    bob_public_key
)

print(f"Ciphertext ML-KEM : {len(kem_ciphertext)} octets")
print(f"Secret partagé Alice : {len(alice_shared_secret)} octets")


# ============================================================
# 3. Alice dérive une clé AES
# ============================================================

print("\n[3] ALICE - Dérivation de la clé AES")

alice_aes_key = derive_aes_key(alice_shared_secret)

print(f"Clé AES Alice : {len(alice_aes_key)} octets")


# ============================================================
# 4. Alice chiffre le message
# ============================================================

message = "Bonjour Bob, ceci est un message post-quantique !"

print("\n[4] ALICE - Chiffrement")

encrypted_message = encrypt_message(
    message,
    alice_aes_key,
)

print(f"Message original : {message}")
print(f"Ciphertext AES   : {encrypted_message}")


# ============================================================
# 5. BOB : décapsulation
# ============================================================

print("\n[5] BOB - Décapsulation")

bob_shared_secret = bob.decap_secret(
    kem_ciphertext
)

print(f"Secret partagé Bob : {len(bob_shared_secret)} octets")


# ============================================================
# 6. Bob dérive sa clé AES
# ============================================================

print("\n[6] BOB - Dérivation de la clé AES")

bob_aes_key = derive_aes_key(bob_shared_secret)

print(f"Clé AES Bob : {len(bob_aes_key)} octets")


# ============================================================
# 7. Vérification du secret partagé
# ============================================================

print("\n[7] VÉRIFICATION DU SECRET")

if alice_shared_secret == bob_shared_secret:
    print("✅ Alice et Bob ont le même secret ML-KEM.")
else:
    print("❌ Les secrets ML-KEM sont différents.")


# ============================================================
# 8. Vérification des clés AES
# ============================================================

print("\n[8] VÉRIFICATION DES CLÉS AES")

if alice_aes_key == bob_aes_key:
    print("✅ Alice et Bob ont exactement la même clé AES.")
else:
    print("❌ Les clés AES sont différentes.")


# ============================================================
# 9. Bob déchiffre
# ============================================================

print("\n[9] BOB - Déchiffrement")

decrypted_message = decrypt_message(
    encrypted_message,
    bob_aes_key,
)

print(f"Message déchiffré : {decrypted_message}")


# ============================================================
# 10. Vérification finale
# ============================================================

print("\n======================================")
print(" RÉSULTAT FINAL")
print("======================================")

if decrypted_message == message:
    print("✅ SUCCÈS")
    print("ML-KEM-768 → HKDF-SHA256 → AES-256-GCM")
    print("Le message Alice → Bob fonctionne.")
else:
    print("❌ ÉCHEC")


# ============================================================
# 11. Test d'intégrité
# ============================================================

print("\n[10] TEST D'INTÉGRITÉ AES-GCM")

encrypted_bytes = bytearray(
    base64.b64decode(encrypted_message)
)

# Modification volontaire d'un octet
encrypted_bytes[-1] ^= 1

tampered_message = base64.b64encode(
    encrypted_bytes
).decode("utf-8")

try:
    decrypt_message(
        tampered_message,
        bob_aes_key,
    )

    print("❌ ÉCHEC : le message modifié a été accepté.")

except Exception:
    print("✅ SUCCÈS : AES-GCM détecte la modification.")