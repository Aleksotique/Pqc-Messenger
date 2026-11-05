from app.services.pqc_service import (
    generate_mlkem_keypair,
    encapsulate,
    decapsulate,
    derive_aes_key,
    encrypt_message,
    decrypt_message,
)


print("======================================")
print(" TEST DU SERVICE PQC")
print("======================================")


# 1. Bob génère ses clés
print("\n[1] Bob génère sa paire ML-KEM-768")

bob_public_key, bob_secret_key = generate_mlkem_keypair()

print(f"Clé publique : {len(bob_public_key)} octets")
print(f"Clé privée   : {len(bob_secret_key)} octets")


# 2. Alice encapsule
print("\n[2] Alice encapsule")

kem_ciphertext, alice_shared_secret = encapsulate(
    bob_public_key
)

print(f"Ciphertext ML-KEM : {len(kem_ciphertext)} octets")
print(f"Secret Alice      : {len(alice_shared_secret)} octets")


# 3. Alice dérive AES
print("\n[3] Alice dérive sa clé AES")

alice_aes_key = derive_aes_key(
    alice_shared_secret
)

print(f"Clé AES Alice : {len(alice_aes_key)} octets")


# 4. Alice chiffre
message = "Bonjour Bob, message PQC depuis le service."

print("\n[4] Alice chiffre")

encrypted_message = encrypt_message(
    message,
    alice_aes_key,
)

print(f"Ciphertext : {encrypted_message}")


# 5. Bob décapsule
print("\n[5] Bob décapsule")

bob_shared_secret = decapsulate(
    bob_secret_key,
    kem_ciphertext,
)

print(f"Secret Bob : {len(bob_shared_secret)} octets")


# 6. Bob dérive AES
print("\n[6] Bob dérive sa clé AES")

bob_aes_key = derive_aes_key(
    bob_shared_secret
)

print(f"Clé AES Bob : {len(bob_aes_key)} octets")


# 7. Vérification
print("\n[7] Vérification")

assert alice_shared_secret == bob_shared_secret
print("✅ Secrets ML-KEM identiques")

assert alice_aes_key == bob_aes_key
print("✅ Clés AES identiques")


# 8. Déchiffrement
print("\n[8] Bob déchiffre")

decrypted_message = decrypt_message(
    encrypted_message,
    bob_aes_key,
)

print(f"Message : {decrypted_message}")


# 9. Résultat
assert decrypted_message == message

print("\n======================================")
print("✅ TEST PQC RÉUSSI")
print("======================================")