from client.key_storage import generate_bob_prekeys


prekeys = generate_bob_prekeys(10)

print(f"✅ {len(prekeys)} One-Time PreKeys générées")

for prekey in prekeys:
    print(
        f"PreKey #{prekey['id']} : "
        f"publique={len(prekey['public_key'])} octets, "
        f"privée={len(prekey['private_key'])} octets"
    )