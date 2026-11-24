import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from flask_migrate import upgrade
from sqlalchemy import text

TEST_DB_URL = os.getenv(
    "TEST_DATABASE_URL",
    "postgresql+psycopg://pqc_user:pqc_dev_password"
    "@127.0.0.1:5432/pqc_messenger_test?connect_timeout=10",
)

# Garde-fou : ne jamais lancer les tests (TRUNCATE) sur la vraie base.
_db_name = TEST_DB_URL.rsplit("/", 1)[-1].split("?")[0]
assert _db_name.endswith("_test"), "La base de test doit se terminer par _test"


# Avant l'import de l'app : load_dotenv() ne remplace pas
# une variable d'environnement déjà définie.
os.environ["DATABASE_URL"] = TEST_DB_URL
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-at-least-32-bytes!!")

from app import create_app, db, limiter  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PASSWORD = "Secret123!"


@pytest.fixture(scope="session")
def app():
    # Le limiteur doit être initialisé ACTIVÉ (sinon Flask-Limiter n'initialise
    # pas son stockage). On le désactive ensuite à l'exécution : les tests
    # créent beaucoup d'utilisateurs et de connexions depuis la même adresse.
    flask_app = create_app()
    flask_app.config["TESTING"] = True
    limiter.enabled = False

    with flask_app.app_context():
        # Applique les migrations Alembic : on teste aussi elles.
        upgrade(directory=str(ROOT / "migrations"))

    return flask_app


@pytest.fixture(autouse=True)
def clean_db(app):
    yield
    with app.app_context():
        db.session.remove()
        db.session.execute(text(
            "TRUNCATE users, prekeys, handshakes, messages "
            "RESTART IDENTITY CASCADE"
        ))
        db.session.commit()


@pytest.fixture
def rate_limited(app):
    """
    Active le rate limiting pour un test.

    À placer EN DERNIER dans les arguments du test, pour que les
    utilisateurs (alice, bob...) soient créés avant l'activation.
    """
    limiter.enabled = True
    limiter.reset()
    yield
    limiter.enabled = False
    limiter.reset()


@pytest.fixture
def client(app):
    return app.test_client()


def make_user(client, name):
    email = f"{name}@test.com"

    r = client.post("/api/auth/register", json={
        "username": name, "email": email, "password": PASSWORD,
    })
    assert r.status_code == 201, r.get_data(as_text=True)
    user_id = r.get_json()["id"]

    r = client.post("/api/auth/login", json={
        "email": email, "password": PASSWORD,
    })
    assert r.status_code == 200, r.get_data(as_text=True)
    token = r.get_json()["access_token"]

    return SimpleNamespace(
        id=user_id,
        name=name,
        headers={"Authorization": f"Bearer {token}"},
    )


@pytest.fixture
def alice(client):
    return make_user(client, "alice")


@pytest.fixture
def bob(client):
    return make_user(client, "bob")


@pytest.fixture
def mallory(client):
    return make_user(client, "mallory")