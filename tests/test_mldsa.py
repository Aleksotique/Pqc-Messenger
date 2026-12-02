import pytest
from app.services.pqc_service import generate_mldsa_keypair, generate_mlkem_keypair, handshake_signature_message, prekey_signature_message, sign, verify, InvalidSignature, encapsulate, handshake_signature_message

PLAINTEXT = "Bonjour Bob, ceci est un vrai message signé avec ML-DSA !".encode("utf-8")
ALICE_ID, BOB_ID, PREKEY_ID = 1, 2, 7

def test_signature_valide():
    public_key, secret_key = generate_mldsa_keypair()
    signature = sign(secret_key, PLAINTEXT)
    verify(public_key, PLAINTEXT, signature)

def test_message_modifie():
    public_key, secret_key = generate_mldsa_keypair()
    signature = sign(secret_key, PLAINTEXT)
    modifie = bytearray(PLAINTEXT)
    modifie[0] ^= 0x01
    modifie = bytes(modifie)
    with pytest.raises(InvalidSignature):
        verify(public_key, modifie, signature)

def test_signature_verifie_avec_autre_cle():
    _, secret_key_1 = generate_mldsa_keypair()
    public_key_2, _ = generate_mldsa_keypair()
    signature = sign(secret_key_1, PLAINTEXT)
    with pytest.raises(InvalidSignature):
        verify(public_key_2, PLAINTEXT, signature)

def test_entre_identique_sortie_identique():
    user_id = 1
    ek, _ = generate_mlkem_keypair()
    first = prekey_signature_message(user_id, ek)
    second = prekey_signature_message(user_id, ek)
    assert first == second

def test_utilisateur_different_sortie_differente():
    user_id_1 = 1
    user_id_2 = 2
    ek, _ = generate_mlkem_keypair()
    first = prekey_signature_message(user_id_1, ek)
    second = prekey_signature_message(user_id_2, ek)
    assert first != second

def test_mauvaise_taille_de_cle():
    public_key, _ = generate_mldsa_keypair()

    with pytest.raises(ValueError):
        prekey_signature_message(1, public_key)

def test_signature_prekey_liee_au_compte():
    user_id = 1
    public_key, secret_key = generate_mldsa_keypair()
    ek, _ = generate_mlkem_keypair()

    signature = sign(secret_key, prekey_signature_message(user_id, ek))

    verify(public_key, prekey_signature_message(user_id, ek), signature)

    with pytest.raises(InvalidSignature):
        verify(public_key, prekey_signature_message(2, ek), signature)

def _handshake_inputs():
    """Les champs qu'Alice envoie dans POST /api/handshakes."""
    bob_prekey_public, _ = generate_mlkem_keypair()
    ephemeral_public, _ = generate_mlkem_keypair()
    prekey_ciphertext, _ = encapsulate(bob_prekey_public)
    return ephemeral_public, prekey_ciphertext


def test_handshake_message_deterministe():
    eph, ct = _handshake_inputs()

    first = handshake_signature_message(ALICE_ID, BOB_ID, PREKEY_ID, eph, ct)
    second = handshake_signature_message(ALICE_ID, BOB_ID, PREKEY_ID, eph, ct)

    assert first == second


def test_handshake_ids_inverses_donnent_messages_differents():
    eph, ct = _handshake_inputs()

    a_vers_b = handshake_signature_message(ALICE_ID, BOB_ID, PREKEY_ID, eph, ct)
    b_vers_a = handshake_signature_message(BOB_ID, ALICE_ID, PREKEY_ID, eph, ct)

    assert a_vers_b != b_vers_a


def test_handshake_ciphertext_de_mauvaise_taille():
    eph, _ = _handshake_inputs()

    with pytest.raises(ValueError):
        handshake_signature_message(ALICE_ID, BOB_ID, PREKEY_ID, eph, b"\x00" * 100)


def test_handshake_signe_par_alice_verifie_par_bob():
    alice_public, alice_secret = generate_mldsa_keypair()
    eph, ct = _handshake_inputs()

    message = handshake_signature_message(ALICE_ID, BOB_ID, PREKEY_ID, eph, ct)
    signature = sign(alice_secret, message)

    verify(
        alice_public,
        handshake_signature_message(ALICE_ID, BOB_ID, PREKEY_ID, eph, ct),
        signature,
    )


def test_handshake_ciphertext_remplace_refuse():
    alice_public, alice_secret = generate_mldsa_keypair()
    eph, ct = _handshake_inputs()
    signature = sign(
        alice_secret,
        handshake_signature_message(ALICE_ID, BOB_ID, PREKEY_ID, eph, ct),
    )

    _, other_ct = _handshake_inputs()

    with pytest.raises(InvalidSignature):
        verify(
            alice_public,
            handshake_signature_message(ALICE_ID, BOB_ID, PREKEY_ID, eph, other_ct),
            signature,
        )
