from app.services.pfs_service import derive_session_key

S1 = b"\x01" * 32
S2 = b"\x02" * 32


def test_contexte_different_donne_cle_differente():
    assert derive_session_key(S1, S2, b"handshake-1") != \
        derive_session_key(S1, S2, b"handshake-2")


def test_meme_contexte_donne_meme_cle():
    assert derive_session_key(S1, S2, b"ctx") == \
        derive_session_key(S1, S2, b"ctx")