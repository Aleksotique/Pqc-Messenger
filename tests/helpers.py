import base64
import hashlib
from types import SimpleNamespace

from app.services.pqc_service import generate_mlkem_keypair
from app.services.pfs_service import (
    generate_ephemeral_keypair,
    create_prekey_secret,
    recover_prekey_secret,
    create_ephemeral_secret,
    recover_ephemeral_secret,
    derive_session_key,
)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")


def unb64(data: str) -> bytes:
    return base64.b64decode(data, validate=True)

def session_context(h: dict) -> bytes:
    """
    Contexte commun à Alice et Bob, construit à partir de la
    représentation JSON du handshake renvoyée par le serveur.
    """
    binding = hashlib.sha256(
        unb64(h["ephemeral_public_key"]) + unb64(h["prekey_ciphertext"])
    ).digest()
    return (
        f"{h['id']}|{h['initiator_id']}|{h['recipient_id']}|"
        f"{h['prekey_id']}|"
    ).encode() + binding

def publish_prekey(client, owner):
    """Génère une PreKey ML-KEM et publie sa partie publique."""
    public, private = generate_mlkem_keypair()

    r = client.post(
        "/api/prekeys",
        headers=owner.headers,
        json={"public_key": b64(public)},
    )
    assert r.status_code == 201, r.get_data(as_text=True)

    return r.get_json()["id"], public, private


def initiate_handshake(client, initiator, recipient, prekey_id, prekey_public):
    """Retourne (réponse HTTP, clé privée éphémère, S1)."""
    eph_public, eph_private = generate_ephemeral_keypair()
    prekey_ct, s1 = create_prekey_secret(prekey_public)

    r = client.post(
        "/api/handshakes",
        headers=initiator.headers,
        json={
            "recipient_id": recipient.id,
            "prekey_id": prekey_id,
            "ephemeral_public_key": b64(eph_public),
            "prekey_ciphertext": b64(prekey_ct),
        },
    )
    return r, eph_private, s1


def complete_handshake(client, alice, bob):
    """Handshake complet Alice -> Bob. Retourne les clés de session."""
    prekey_id, _, prekey_private = publish_prekey(client, bob)

    # Alice récupère la PreKey publique depuis le serveur
    r = client.get(
        f"/api/prekeys/{bob.id}/{prekey_id}", headers=alice.headers
    )
    assert r.status_code == 200, r.get_data(as_text=True)
    prekey_public = unb64(r.get_json()["public_key"])

    # Alice crée le handshake
    r, alice_eph_private, alice_s1 = initiate_handshake(
        client, alice, bob, prekey_id, prekey_public
    )
    assert r.status_code == 201, r.get_data(as_text=True)
    handshake_id = r.get_json()["id"]

    # Bob récupère le handshake et calcule S1 localement
    r = client.get("/api/handshakes", headers=bob.headers)
    assert r.status_code == 200, r.get_data(as_text=True)
    bob_handshake = next(
        h for h in r.get_json()["handshakes"] if h["id"] == handshake_id
    )

    bob_s1 = recover_prekey_secret(
        prekey_private, unb64(bob_handshake["prekey_ciphertext"])
    )

    # Bob calcule S2 localement et répond
    eph_ct, bob_s2 = create_ephemeral_secret(
        unb64(bob_handshake["ephemeral_public_key"])
    )

    r = client.post(
        f"/api/handshakes/{handshake_id}/respond",
        headers=bob.headers,
        json={"ephemeral_ciphertext": b64(eph_ct)},
    )
    assert r.status_code == 200, r.get_data(as_text=True)

    # Alice relit le handshake complet et calcule S2
    r = client.get(f"/api/handshakes/{handshake_id}", headers=alice.headers)
    assert r.status_code == 200, r.get_data(as_text=True)
    alice_handshake = r.get_json()

    alice_s2 = recover_ephemeral_secret(
        alice_eph_private, unb64(alice_handshake["ephemeral_ciphertext"])
    )

    # Chaque côté construit le contexte à partir de ses propres données
    alice_ctx = session_context(alice_handshake)
    bob_ctx = session_context(bob_handshake)

    alice_key = derive_session_key(alice_s1, alice_s2, alice_ctx)
    bob_key = derive_session_key(bob_s1, bob_s2, bob_ctx)
    assert alice_key == bob_key

    return SimpleNamespace(
        handshake_id=handshake_id,
        prekey_id=prekey_id,
        alice_key=alice_key,
        bob_key=bob_key,
    )