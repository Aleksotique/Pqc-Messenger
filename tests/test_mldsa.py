import pytest
from app.services.pqc_service import generate_mldsa_keypair, sign, verify, InvalidSignature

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
