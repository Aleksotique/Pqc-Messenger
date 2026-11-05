import oqs

print("=== TEST ML-KEM-768 ===")

bob = oqs.KeyEncapsulation("ML-KEM-768")

bob_public_key = bob.generate_keypair()

print("\n[Bob]")
print(f"Clé publique : {len(bob_public_key)} octets")

alice = oqs.KeyEncapsulation("ML-KEM-768")

ciphertext, alice_shared_secret = alice.encap_secret(bob_public_key)

print("\n[Alice]")
print(f"Ciphertext ML-KEM : {len(ciphertext)} octets")
print(f"Shared secret Alice : {len(alice_shared_secret)} octets")

bob_shared_secret = bob.decap_secret(ciphertext)

print("\n[Bob]")
print(f"Shared secret Bob : {len(bob_shared_secret)} octets")

print("\n=== VÉRIFICATION ===")

if alice_shared_secret == bob_shared_secret:
    print("SUCCÈS")
    print("Alice et Bob possèdent exactement le même secret partagé.")
else:
    print("ÉCHEC")
    print("Les secrets sont différents.")