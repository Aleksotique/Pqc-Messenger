def login(client, email="inconnu@test.com", password="mauvais"):
    return client.post(
        "/api/auth/login",
        json={"email": email, "password": password},
    )


def test_login_bloque_apres_5_essais(client, rate_limited):
    statuses = [login(client).status_code for _ in range(6)]

    assert statuses == [401, 401, 401, 401, 401, 429]


def test_register_limite_a_10_par_heure(client, rate_limited):
    statuses = []

    for i in range(11):
        r = client.post("/api/auth/register", json={
            "username": f"user{i}",
            "email": f"user{i}@test.com",
            "password": "Secret123!",
        })
        statuses.append(r.status_code)

    assert statuses[:10] == [201] * 10
    assert statuses[10] == 429


def test_creation_de_handshake_limitee_par_utilisateur(
    client, alice, bob, rate_limited
):
    # Requêtes invalides (400) : elles sont refusées par la validation,
    # mais comptent quand même dans la limite.
    for _ in range(10):
        r = client.post("/api/handshakes", headers=alice.headers, json={})
        assert r.status_code == 400

    r = client.post("/api/handshakes", headers=alice.headers, json={})
    assert r.status_code == 429

    # La limite est par utilisateur : Bob n'est pas affecté.
    r = client.post("/api/handshakes", headers=bob.headers, json={})
    assert r.status_code == 400


def test_lecture_des_handshakes_non_limitee(client, alice, rate_limited):
    for _ in range(15):
        r = client.get("/api/handshakes", headers=alice.headers)
        assert r.status_code == 200