from client.key_storage import get_or_create_prekeys


print("=== PREMIER CHARGEMENT ===")

prekeys_1 = get_or_create_prekeys(10)

print(f"✅ {len(prekeys_1)} PreKeys disponibles")

for prekey in prekeys_1:
    print(
        f"PreKey #{prekey['id']} : "
        f"publique={len(prekey['public_key'])} octets, "
        f"privée={len(prekey['private_key'])} octets"
    )


print()
print("=== DEUXIÈME CHARGEMENT ===")

prekeys_2 = get_or_create_prekeys(10)

print(f"✅ {len(prekeys_2)} PreKeys disponibles")


print()
print("=== VÉRIFICATION DE LA PERSISTANCE ===")

for key1, key2 in zip(prekeys_1, prekeys_2):

    if key1["public_key"] != key2["public_key"]:
        raise SystemExit(
            f"❌ La clé publique de la PreKey #{key1['id']} a changé"
        )

    if key1["private_key"] != key2["private_key"]:
        raise SystemExit(
            f"❌ La clé privée de la PreKey #{key1['id']} a changé"
        )

print("✅ Les 10 paires de clés sont persistantes")

print()
print("=" * 50)
print("✅ TEST PERSISTANCE PREKEYS RÉUSSI")
print("=" * 50)