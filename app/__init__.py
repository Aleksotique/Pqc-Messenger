import os

from datetime import timedelta
from dotenv import load_dotenv
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_restful import Api
from flask_jwt_extended import (
    JWTManager,
    verify_jwt_in_request,
    get_jwt_identity,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_migrate import Migrate

db = SQLAlchemy()


def rate_limit_key():
    """
    Clé de limitation par défaut : l'utilisateur authentifié (JWT),
    sinon l'adresse IP.
    """
    try:
        verify_jwt_in_request(optional=True)
        identity = get_jwt_identity()
    except Exception:
        identity = None

    if identity:
        return f"user:{identity}"

    return get_remote_address()


# Stockage en mémoire : suffisant pour un processus unique (développement,
# démo). En production avec plusieurs workers, utiliser Redis.
limiter = Limiter(key_func=rate_limit_key, storage_uri="memory://")


def create_app(config: dict | None = None):
    load_dotenv()

    app = Flask(__name__)

    database_url = os.getenv("DATABASE_URL")

    if not database_url:
        raise RuntimeError("DATABASE_URL n'est pas définie")

    app.config["SQLALCHEMY_DATABASE_URI"] = database_url
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    jwt_secret = os.getenv("JWT_SECRET_KEY")

    if not jwt_secret:
        raise RuntimeError("JWT_SECRET_KEY n'est pas définie")

    app.config["JWT_SECRET_KEY"] = jwt_secret
    app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=8) # Uniquement pour la démo (jeton dure plus longtemps que recommandé)

    # Limites de débit (modifiables via la configuration)
    app.config["LOGIN_RATE_LIMIT"] = "5 per minute"
    app.config["REGISTER_RATE_LIMIT"] = "10 per hour"
    app.config["HANDSHAKE_RATE_LIMIT"] = "10 per minute"
    app.config["RATELIMIT_HEADERS_ENABLED"] = True

    # Surcharges (utilisées par les tests)
    app.config.update(config or {})

    db.init_app(app)
    Migrate(app, db)

    JWTManager(app)
    limiter.init_app(app)

    api = Api(app)

    from app.routes.health import HealthResource
    from app.routes.auth import RegisterResource, LoginResource
    from app.routes.user import MeResource, UserByUsernameResource
    from app.routes.messages import MessageListResource
    from app.routes.keys import (
        MyPublicKeyResource,
        UserPublicKeyResource,
        MyIdentityKeyResource,
        UserIdentityKeyResource
    )
    from app.routes.prekeys import (
        PreKeyListResource,
        UserPreKeyResource,
        SpecificPreKeyResource,
        ConsumePreKeyResource
    )
    from app.routes.handshakes import (
        HandshakeListResource,
        HandshakeResponseResource,
        HandshakeResource,
    )

    api.add_resource(HealthResource, "/api/health")
    api.add_resource(RegisterResource, "/api/auth/register")
    api.add_resource(LoginResource, "/api/auth/login")
    api.add_resource(MeResource, "/api/me")
    api.add_resource(UserByUsernameResource, "/api/users/<string:username>")
    api.add_resource(MessageListResource, "/api/messages")
    api.add_resource(MyPublicKeyResource, "/api/keys/me")
    api.add_resource(UserPublicKeyResource, "/api/keys/<int:user_id>")
    api.add_resource(MyIdentityKeyResource, "/api/identity")
    api.add_resource(UserIdentityKeyResource, "/api/identity/<int:user_id>")
    api.add_resource(PreKeyListResource, "/api/prekeys")
    api.add_resource(UserPreKeyResource, "/api/prekeys/<int:user_id>")
    api.add_resource(
        SpecificPreKeyResource,
        "/api/prekeys/<int:user_id>/<int:prekey_id>"
    )
    api.add_resource(
        ConsumePreKeyResource,
        "/api/prekeys/<int:prekey_id>/consume"
    )
    api.add_resource(HandshakeListResource, "/api/handshakes")
    api.add_resource(
        HandshakeResponseResource,
        "/api/handshakes/<int:handshake_id>/respond"
    )
    api.add_resource(
        HandshakeResource,
        "/api/handshakes/<int:handshake_id>"
    )

    # Les modèles doivent être importés pour qu'Alembic les connaisse.
    # Le schéma est créé uniquement par les migrations (flask db upgrade).
    from app.models import user, message, prekey, handshake  # noqa: F401

    return app
