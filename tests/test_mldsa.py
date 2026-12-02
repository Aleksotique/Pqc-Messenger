import pytest
from app.services.pqc_service import generate_mldsa_keypair, generate_mlkem_keypair, prekey_signature_message, sign, verify, InvalidSignature

PLAINTEXT = "Bonjour Bob, ceci est un vrai message signé avec ML-DSA !".encode("utf-8")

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
