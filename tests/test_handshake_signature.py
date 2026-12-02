import pytest

from app import db
from app.models.handshake import Handshake
from app.services.pfs_service import create_prekey_secret, generate_ephemeral_keypair
from app.services.pqc_service import (
    InvalidSignature,
    generate_mldsa_keypair,
    handshake_signature_message,
    sign,
    verify,
)
from helpers import b64, unb64, ensure_identity, publish_prekey


def _post_handshake(client, initiator, recipient, prekey_id, prekey_public,
                    signer_secret, signed_recipient_id=None):
    """
    Envoie un handshake signé avec `signer_secret`.
    `signed_recipient_id` permet de signer pour un autre destinataire
    que celui réellement visé (attaque).
    """
    eph_public, _ = generate_ephemeral_keypair()
    prekey_ct, _ = create_prekey_secret(prekey_public)
    signature = sign(
        signer_secret,
        handshake_signature_message(
            initiator.id,
            signed_recipient_id or recipient.id,
            prekey_id,
            eph_public,
            prekey_ct,
        ),
    )
    return client.post(
        "/api/handshakes",
        headers=initiator.headers,
        json={
            "recipient_id": recipient.id,
            "prekey_id": prekey_id,
            "ephemeral_public_key": b64(eph_public),
            "prekey_ciphertext": b64(prekey_ct),
            "signature": b64(signature),
        },
    )


def _bob_verifie(client, alice, bob, handshake_id):
    """Ce que fait Bob : récupérer le handshake et vérifier la signature d'Alice."""
    r = client.get("/api/handshakes", headers=bob.headers)
    h = next(h for h in r.get_json()["handshakes"] if h["id"] == handshake_id)

    r = client.get(f"/api/identity/{alice.id}", headers=bob.headers)
    alice_identity = unb64(r.get_json()["identity_public_key"])

    verify(
        alice_identity,
        handshake_signature_message(
            h["initiator_id"], h["recipient_id"], h["prekey_id"],
            unb64(h["ephemeral_public_key"]), unb64(h["prekey_ciphertext"]),
        ),
        unb64(h["signature"]),
    )


# ------------------------------------------------------------
# Le serveur refuse les handshakes mal signés
# ------------------------------------------------------------

def test_handshake_sans_identite_publiee_refuse(client, alice, bob):
    prekey_id, prekey_public, _ = publish_prekey(client, bob)
    _, secret = generate_mldsa_keypair()  # identité jamais publiée

    r = _post_handshake(client, alice, bob, prekey_id, prekey_public, secret)

    assert r.status_code == 409, r.get_data(as_text=True)


def test_handshake_signe_par_une_autre_cle_refuse(client, alice, bob):
    prekey_id, prekey_public, _ = publish_prekey(client, bob)
    ensure_identity(client, alice)
    _, other_secret = generate_mldsa_keypair()

    r = _post_handshake(client, alice, bob, prekey_id, prekey_public, other_secret)

    assert r.status_code == 400, r.get_data(as_text=True)


def test_handshake_signe_pour_un_autre_destinataire_refuse(client, alice, bob, mallory):
    prekey_id, prekey_public, _ = publish_prekey(client, bob)
    ensure_identity(client, alice)

    # Alice a signé un handshake destiné à Mallory, on le présente à Bob
    r = _post_handshake(
        client, alice, bob, prekey_id, prekey_public,
        alice.identity_secret_key, signed_recipient_id=mallory.id,
    )

    assert r.status_code == 400, r.get_data(as_text=True)


# ------------------------------------------------------------
# Serveur malveillant : Bob détecte la manipulation
# ------------------------------------------------------------

def test_serveur_remplace_le_ciphertext(app, client, alice, bob):
    prekey_id, prekey_public, _ = publish_prekey(client, bob)
    ensure_identity(client, alice)
    r = _post_handshake(
        client, alice, bob, prekey_id, prekey_public, alice.identity_secret_key
    )
    handshake_id = r.get_json()["id"]

    # Le serveur remplace le chiffré par une encapsulation à lui
    attacker_ct, _ = create_prekey_secret(prekey_public)
    with app.app_context():
        db.session.get(Handshake, handshake_id).prekey_ciphertext = b64(attacker_ct)
        db.session.commit()

    with pytest.raises(InvalidSignature):
        _bob_verifie(client, alice, bob, handshake_id)


def test_serveur_fabrique_un_handshake_au_nom_d_alice(app, client, alice, bob):
    prekey_id, prekey_public, _ = publish_prekey(client, bob)
    ensure_identity(client, alice)  # Alice existe, mais n'a rien envoyé

    # Le serveur insère directement un handshake "de la part d'Alice",
    # signé avec une clé qu'il contrôle
    eph_public, _ = generate_ephemeral_keypair()
    prekey_ct, _ = create_prekey_secret(prekey_public)
    _, attacker_secret = generate_mldsa_keypair()
    signature = sign(
        attacker_secret,
        handshake_signature_message(alice.id, bob.id, prekey_id, eph_public, prekey_ct),
    )

    with app.app_context():
        forged = Handshake(
            initiator_id=alice.id,
            recipient_id=bob.id,
            prekey_id=prekey_id,
            ephemeral_public_key=b64(eph_public),
            prekey_ciphertext=b64(prekey_ct),
            signature=b64(signature),
            status="pending",
        )
        db.session.add(forged)
        db.session.commit()
        forged_id = forged.id

    with pytest.raises(InvalidSignature):
        _bob_verifie(client, alice, bob, forged_id)
