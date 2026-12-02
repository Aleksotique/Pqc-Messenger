import base64

import pytest

from app import db
from app.models.prekey import PreKey
from app.models.user import User
from app.services.pqc_service import (
    InvalidSignature,
    generate_mldsa_keypair,
    generate_mlkem_keypair,
    prekey_signature_message,
    sign,
    verify,
)
from client.keystore import Keystore
from helpers import b64, unb64, ensure_identity, publish_prekey


# ------------------------------------------------------------
# Le serveur refuse les PreKeys mal signées
# ------------------------------------------------------------

def _post_prekey(client, user, public_key, signature):
    return client.post(
        "/api/prekeys",
        headers=user.headers,
        json={"public_key": b64(public_key), "signature": b64(signature)},
    )


def test_prekey_sans_identite_publiee_refusee(client, alice):
    public, _ = generate_mlkem_keypair()
    _, secret = generate_mldsa_keypair()
    signature = sign(secret, prekey_signature_message(alice.id, public))

    r = _post_prekey(client, alice, public, signature)

    assert r.status_code == 409, r.get_data(as_text=True)


def test_prekey_signee_par_une_autre_cle_refusee(client, alice):
    ensure_identity(client, alice)
    public, _ = generate_mlkem_keypair()
    _, other_secret = generate_mldsa_keypair()  # pas la clé d'Alice
    signature = sign(other_secret, prekey_signature_message(alice.id, public))

    r = _post_prekey(client, alice, public, signature)

    assert r.status_code == 400, r.get_data(as_text=True)


def test_prekey_signee_pour_un_autre_compte_refusee(client, alice, bob):
    ensure_identity(client, alice)
    public, _ = generate_mlkem_keypair()
    # Bonne clé de signature, mais le message désigne le compte de Bob
    signature = sign(
        alice.identity_secret_key, prekey_signature_message(bob.id, public)
    )

    r = _post_prekey(client, alice, public, signature)

    assert r.status_code == 400, r.get_data(as_text=True)


def test_signature_de_mauvaise_taille_refusee(client, alice):
    ensure_identity(client, alice)
    public, _ = generate_mlkem_keypair()

    r = _post_prekey(client, alice, public, b"\x00" * 100)

    assert r.status_code == 400, r.get_data(as_text=True)


# ------------------------------------------------------------
# Serveur malveillant : Alice détecte la substitution
# ------------------------------------------------------------

def _alice_fetch(client, alice, bob, prekey_id):
    """Ce qu'Alice reçoit du serveur : identité de Bob + PreKey signée."""
    r = client.get(f"/api/identity/{bob.id}", headers=alice.headers)
    identity = unb64(r.get_json()["identity_public_key"])

    r = client.get(f"/api/prekeys/{bob.id}/{prekey_id}", headers=alice.headers)
    prekey = r.get_json()

    return identity, unb64(prekey["public_key"]), unb64(prekey["signature"])


def test_serveur_remplace_la_prekey(app, client, alice, bob):
    """
    Attaque de l'homme du milieu de base : le serveur remplace la PreKey
    de Bob par la sienne. Il ne peut pas produire la signature de Bob.
    """
    prekey_id, _, _ = publish_prekey(client, bob)
    attacker_public, _ = generate_mlkem_keypair()

    # Le serveur modifie directement sa base
    with app.app_context():
        row = db.session.get(PreKey, prekey_id)
        row.public_key = b64(attacker_public)
        db.session.commit()

    identity, prekey_public, signature = _alice_fetch(client, alice, bob, prekey_id)

    assert prekey_public == attacker_public  # Alice reçoit bien la fausse clé…
    with pytest.raises(InvalidSignature):     # …mais la vérification échoue
        verify(identity, prekey_signature_message(bob.id, prekey_public), signature)


def test_serveur_remplace_identite_et_prekey_detecte_par_tofu(
    app, client, alice, bob, tmp_path
):
    """
    Attaque complète : le serveur remplace aussi la clé d'identité de Bob
    et signe la fausse PreKey avec sa propre clé. La signature est valide,
    seul le TOFU d'Alice peut détecter l'attaque.
    """
    prekey_id, _, _ = publish_prekey(client, bob)

    # Premier contact honnête : Alice épingle la vraie identité de Bob
    keystore = Keystore.create(tmp_path / "alice.json", "phrase", scrypt_n=2 ** 14)
    real_identity, _, _ = _alice_fetch(client, alice, bob, prekey_id)
    keystore.pin_identity(bob.id, real_identity)

    # Le serveur fabrique une fausse identité et une fausse PreKey cohérentes
    attacker_identity, attacker_secret = generate_mldsa_keypair()
    attacker_prekey, _ = generate_mlkem_keypair()
    attacker_signature = sign(
        attacker_secret, prekey_signature_message(bob.id, attacker_prekey)
    )

    with app.app_context():
        db.session.get(User, bob.id).identity_public_key = b64(attacker_identity)
        row = db.session.get(PreKey, prekey_id)
        row.public_key = b64(attacker_prekey)
        row.signature = b64(attacker_signature)
        db.session.commit()

    identity, prekey_public, signature = _alice_fetch(client, alice, bob, prekey_id)

    # La signature seule ne suffit pas : elle est cohérente avec la fausse identité
    verify(identity, prekey_signature_message(bob.id, prekey_public), signature)

    # C'est la clé épinglée qui révèle l'attaque
    assert keystore.known_identity(bob.id) != identity
