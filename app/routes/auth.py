from flask import current_app
from flask_limiter.util import get_remote_address
from flask_restful import Resource, reqparse
from flask_jwt_extended import create_access_token

from app import db, limiter
from app.models.user import User
from app.services.password_service import hash_password, verify_password


class RegisterResource(Resource):

    decorators = [
        limiter.limit(
            lambda: current_app.config["REGISTER_RATE_LIMIT"],
            key_func=get_remote_address,
        )
    ]

    def post(self):

        parser = reqparse.RequestParser()

        parser.add_argument(
            "username",
            required=True
        )

        parser.add_argument(
            "email",
            required=True
        )

        parser.add_argument(
            "password",
            required=True
        )

        data = parser.parse_args()

        existing_user = User.query.filter(
            (User.username == data["username"]) |
            (User.email == data["email"])
        ).first()

        if existing_user:
            return {
                "message": "Utilisateur déjà existant"
            }, 409

        user = User(
            username=data["username"],
            email=data["email"],
            password_hash=hash_password(data["password"])
        )

        db.session.add(user)
        db.session.commit()

        return {
            "message": "Utilisateur créé",
            "id": user.id
        }, 201


class LoginResource(Resource):

    decorators = [
        limiter.limit(
            lambda: current_app.config["LOGIN_RATE_LIMIT"],
            key_func=get_remote_address,
        )
    ]

    def post(self):

        parser = reqparse.RequestParser()

        parser.add_argument(
            "email",
            required=True
        )

        parser.add_argument(
            "password",
            required=True
        )

        data = parser.parse_args()

        user = User.query.filter_by(
            email=data["email"]
        ).first()

        if not user:
            return {
                "message": "Email ou mot de passe incorrect"
            }, 401

        if not verify_password(
            data["password"],
            user.password_hash
        ):
            return {
                "message": "Email ou mot de passe incorrect"
            }, 401

        access_token = create_access_token(
            identity=str(user.id)
        )

        return {
            "message": "Connexion réussie",
            "access_token": access_token
        }, 200