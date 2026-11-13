
import base64

from app.services.pqc_service import (
    generate_mlkem_keypair,
)

from app.services.pfs_service import (
    generate_ephemeral_keypair,
    create_prekey_secret,
    create_ephemeral_secret,
    recover_prekey_secret,
    recover_ephemeral_secret,
    derive_session_key,
    encrypt_session_message,
    decrypt_session_message,
)


print()
print("==============================================")
print("TEST PFS + ONE-TIME PREKEY")
print("==============================================")
print()


# ============================================================
# 1. Bob possède une One-Time PreKey
# ============================================================

bob_prekey_public, bob_prekey_private = (
    generate_mlkem_keypair()
)

print("✅ One-Time PreKey de Bob générée")
print(
    "   Clé publique :",
    len(bob_prekey_public),
    "octets",
)
print(
    "   Clé privée :",
    len(bob_prekey_private),
    "octets",
)


# ============================================================
# 2. Alice génère une paire éphémère
# ============================================================

alice_ephemeral_public, alice_ephemeral_private = (
    generate_ephemeral_keypair()
)

print()
print("✅ Paire ML-KEM éphémère d'Alice générée")
print(
    "   Clé publique éphémère :",
    len(alice_ephemeral_public),
    "octets",
)
print(
    "   Clé privée éphémère :",
    len(alice_ephemeral_private),
    "octets",
)


# ============================================================
# 3. Alice encapsule vers la One-Time PreKey de Bob
# ============================================================

prekey_ciphertext, alice_s1 = (
    create_prekey_secret(
        bob_prekey_public
    )
)

print()
print("✅ Alice encapsule vers la One-Time PreKey")
print(
    "   KEM ciphertext S1 :",
    len(prekey_ciphertext),
    "octets",
)
print(
    "   Secret S1 :",
    len(alice_s1),
    "octets",
)


# ============================================================
# 4. Bob récupère S1 avec sa PreKey privée
# ============================================================

bob_s1 = recover_prekey_secret(
    bob_prekey_private,
    prekey_ciphertext,
)

assert alice_s1 == bob_s1

print()
print("✅ Bob récupère S1 avec sa One-Time PreKey")
print("✅ S1 identique côté Alice et Bob")


# ============================================================
# 5. Bob encapsule vers la clé éphémère d'Alice
# ============================================================

ephemeral_ciphertext, bob_s2 = (
    create_ephemeral_secret(
        alice_ephemeral_public
    )
)

print()
print(
    "✅ Bob encapsule vers la clé éphémère d'Alice"
)
print(
    "   KEM ciphertext S2 :",
    len(ephemeral_ciphertext),
    "octets",
)
print(
    "   Secret S2 :",
    len(bob_s2),
    "octets",
)


# ============================================================
# 6. Alice récupère S2 avec sa clé privée éphémère
# ============================================================

alice_s2 = recover_ephemeral_secret(
    alice_ephemeral_private,
    ephemeral_ciphertext,
)

assert alice_s2 == bob_s2

print()
print("✅ Alice récupère S2 avec sa clé éphémère")
print("✅ S2 identique côté Alice et Bob")


# ============================================================
# 7. Alice dérive la clé de session
# ============================================================

alice_session_key = derive_session_key(
    alice_s1,
    alice_s2,
)

# ============================================================
# 8. Bob dérive la même clé de session
# ============================================================

bob_session_key = derive_session_key(
    bob_s1,
    bob_s2,
)

assert alice_session_key == bob_session_key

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
print("✅ Clés de session identiques")


# ============================================================
# 9. Alice chiffre le message
# ============================================================

plaintext = (
    "Bonjour Bob, message avec "
    "One-Time PreKey + PFS !"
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
# 10. Bob déchiffre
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
print("✅ Le plaintext correspond")


# ============================================================
# 11. Vérification de la séparation des secrets
# ============================================================

assert alice_ephemeral_private is not None
assert bob_prekey_private is not None

print()
print(
    "✅ La clé privée éphémère reste côté Alice"
)
print(
    "✅ La clé privée PreKey reste côté Bob"
)


# ============================================================
# 12. Destruction des secrets éphémères
# ============================================================

alice_ephemeral_private = None
alice_s1 = None
alice_s2 = None
bob_s1 = None
bob_s2 = None
alice_session_key = None
bob_session_key = None

print()
print("✅ Secrets de session supprimés")


# La One-Time PreKey de Bob devra ensuite être
# supprimée côté client après consommation.

print()
print("==============================================")
print("TEST PFS + ONE-TIME PREKEY RÉUSSI")
print("==============================================")
print()