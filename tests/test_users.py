def test_trouver_un_utilisateur_par_son_nom(client, alice, bob):
    r = client.get(f"/api/users/{bob.name}", headers=alice.headers)

    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json() == {"id": bob.id, "username": bob.name}


def test_l_email_n_est_pas_expose(client, alice, bob):
    r = client.get(f"/api/users/{bob.name}", headers=alice.headers)

    assert "email" not in r.get_json()


def test_utilisateur_inconnu(client, alice):
    r = client.get("/api/users/personne", headers=alice.headers)

    assert r.status_code == 404


def test_recherche_sans_authentification_refusee(client, bob):
    r = client.get(f"/api/users/{bob.name}")

    assert r.status_code == 401
