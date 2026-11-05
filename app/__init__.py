import os

from dotenv import load_dotenv
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_restful import Api
from flask_jwt_extended import JWTManager
from flask_migrate import Migrate

db = SQLAlchemy()


def create_app():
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

    db.init_app(app)
    Migrate(app, db)

    JWTManager(app)

    api = Api(app)

    from app.routes.health import HealthResource
    from app.routes.auth import RegisterResource, LoginResource
    from app.routes.user import MeResource
    from app.routes.messages import MessageListResource
    from app.routes.keys import (
        MyPublicKeyResource,
        UserPublicKeyResource
    )
    from app.routes.prekeys import PreKeyListResource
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

    api.add_resource(
        HealthResource,
        "/api/health"
    )

    api.add_resource(
        RegisterResource,
        "/api/auth/register"
    )

    api.add_resource(
        LoginResource,
        "/api/auth/login"
    )

    api.add_resource(
        MeResource,
        "/api/me"
    )

    api.add_resource(
        MessageListResource,
        "/api/messages"
    )

    api.add_resource(
        MyPublicKeyResource,
        "/api/keys/me"
    )

    api.add_resource(
        UserPublicKeyResource,
        "/api/keys/<int:user_id>"
    )

    api.add_resource(
        PreKeyListResource,
        "/api/prekeys"
    )

    api.add_resource(
        UserPreKeyResource,
        "/api/prekeys/<int:user_id>"
    )

    api.add_resource(
        SpecificPreKeyResource,
        "/api/prekeys/<int:user_id>/<int:prekey_id>"
    )

    api.add_resource(
        ConsumePreKeyResource,
        "/api/prekeys/<int:prekey_id>/consume"
    )

    api.add_resource(
        HandshakeListResource,
        "/api/handshakes"
    )

    api.add_resource(
        HandshakeResponseResource,
        "/api/handshakes/<int:handshake_id>/respond"
    )

    api.add_resource(
        HandshakeResource,
        "/api/handshakes/<int:handshake_id>"
    )

    with app.app_context():
        from app.models.user import User
        from app.models.message import Message
        from app.models.prekey import PreKey
        from app.models.handshake import Handshake
        db.create_all()

    return app