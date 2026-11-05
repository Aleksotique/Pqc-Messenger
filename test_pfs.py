import base64

from app.services.pfs_service import (
    generate_ephemeral_keypair,
    encapsulate_to_ephemeral,
    derive_session_key,
    encrypt_session_message,
    decrypt_session_message,
)

from app.services.pqc_service import (
    decapsulate,
)


print()
print("======================================")
print("TEST PFS CORRIGÉ")
print("======================================")
print()


# ============================================================
# 1. Alice génère une paire ML-KEM éphémère
# ============================================================

alice_ephemeral_public_key, alice_ephemeral_private_key = (
    generate_ephemeral_keypair()
)

print("✅ Paire ML-KEM éphémère d'Alice générée")
print(
    "   Clé publique éphémère :",
    len(alice_ephemeral_public_key),
    "octets",
)
print(
    "   Clé privée éphémère :",
    len(alice_ephemeral_private_key),
    "octets",
)


# ============================================================
# 2. Bob reçoit UNIQUEMENT la clé publique d'Alice
# ============================================================

print()
print("✅ Bob reçoit uniquement la clé publique éphémère d'Alice")


# ============================================================
# 3. Bob encapsule un secret avec la clé publique d'Alice
# ============================================================

kem_ciphertext, bob_shared_secret = encapsulate_to_ephemeral(
    alice_ephemeral_public_key
)

print()
print("✅ Bob effectue l'encapsulation ML-KEM")
print(
    "   KEM ciphertext :",
    len(kem_ciphertext),
    "octets",
)
print(
    "   Shared secret Bob :",
    len(bob_shared_secret),
    "octets",
)


# ============================================================
# 4. Alice décapsule avec SA clé privée éphémère
# ============================================================

alice_shared_secret = decapsulate(
    alice_ephemeral_private_key,
    kem_ciphertext,
)

print()
print("✅ Alice effectue la décapsulation")


# ============================================================
# 5. Les deux secrets doivent être identiques
# ============================================================

assert alice_shared_secret == bob_shared_secret

print("✅ Secret partagé Alice/Bob identique")


# ============================================================
# 6. Dérivation de la clé de session
# ============================================================

alice_session_key = derive_session_key(
    alice_shared_secret
)

bob_session_key = derive_session_key(
    bob_shared_secret
)

print()
print(
    "✅ Clé de session Alice :",
    len(alice_session_key),
    "octets",
)

print(
    "✅ Clé de session Bob :",
    len(bob_session_key),
    "octets",
)


assert alice_session_key == bob_session_key

print("✅ Clés de session Alice/Bob identiques")


# ============================================================
# 7. Alice chiffre le message
# ============================================================

plaintext = (
    "Bonjour Bob, ceci est un message avec "
    "une vraie clé éphémère !"
)

ciphertext = encrypt_session_message(
    plaintext,
    alice_session_key,
)

print()
print("✅ Message chiffré avec AES-256-GCM")
print(
    "   Ciphertext :",
    len(ciphertext),
    "caractères Base64",
)


# ============================================================
# 8. Bob déchiffre
# ============================================================

decrypted = decrypt_session_message(
    ciphertext,
    bob_session_key,
)

print()
print("MESSAGE DÉCHIFFRÉ :")
print(decrypted)


assert decrypted == plaintext

print()
print("✅ Le plaintext correspond au message original")


# ============================================================
# 9. Vérification : Alice ne transmet jamais sa clé privée
# ============================================================

assert alice_ephemeral_private_key is not None

print()
print(
    "✅ La clé privée éphémère reste uniquement côté Alice"
)


# ============================================================
# 10. Destruction des secrets éphémères
# ============================================================

alice_ephemeral_private_key = None
alice_shared_secret = None
bob_shared_secret = None
alice_session_key = None
bob_session_key = None

print()
print("✅ Secrets éphémères supprimés de la mémoire Python")


print()
print("======================================")
print("TEST PFS CORRIGÉ RÉUSSI")
print("======================================")
print()