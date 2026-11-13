from app.services.pqc_service import generate_mlkem_keypair
from client.key_storage import (
    save_prekey,
    load_prekey_private,
    delete_prekey_private,
)


PREKEY_ID = 99


# 1. Génération
public_key, private_key = generate_mlkem_keypair()

print("✅ Paire ML-KEM générée")


# 2. Sauvegarde locale
save_prekey(
    PREKEY_ID,
    public_key,
    private_key
)

print("✅ PreKey #99 sauvegardée localement")


# 3. Chargement de la clé privée
loaded_private_key = load_prekey_private(PREKEY_ID)

if loaded_private_key != private_key:
    raise SystemExit(
        "❌ La clé privée chargée est différente"
    )

print("✅ Clé privée correctement rechargée")


# 4. Suppression
delete_prekey_private(PREKEY_ID)

print("✅ Clé privée de la PreKey #99 supprimée")


# 5. Vérification
try:
    load_prekey_private(PREKEY_ID)
    raise SystemExit(
        "❌ La clé privée existe encore après suppression"
    )
except FileNotFoundError:
    print("✅ Suppression confirmée")


print()
print("=" * 50)
print("✅ TEST STOCKAGE PREKEY RÉUSSI")
print("=" * 50)