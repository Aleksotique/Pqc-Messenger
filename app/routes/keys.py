import base64

from flask_jwt_extended import jwt_required, get_jwt_identity
from flask_restful import Resource, reqparse

from app import db
from app.models.user import User

from app.services.pqc_service import ML_DSA_PUBLIC_KEY_SIZE

class MyPublicKeyResource(Resource):

    @jwt_required()
    def post(self):
        parser = reqparse.RequestParser()

        parser.add_argument(
            "public_key",
            required=True
        )

        data = parser.parse_args()

        public_key_b64 = data["public_key"]

        try:
            public_key = base64.b64decode(
                public_key_b64,
                validate=True
            )
        except Exception:
            return {
                "message": "Clé publique Base64 invalide"
            }, 400

        # ML-KEM-768 public key = 1184 octets
        if len(public_key) != 1184:
            return {
                "message": "Clé publique ML-KEM-768 invalide"
            }, 400

        user_id = int(get_jwt_identity())

        user = db.session.get(User, user_id)

        if not user:
            return {
                "message": "Utilisateur introuvable"
            }, 404

        user.mlkem_public_key = public_key_b64

        db.session.commit()

        return {
            "message": "Clé publique enregistrée",
            "key_version": user.mlkem_key_version
        }, 201


class UserPublicKeyResource(Resource):

    @jwt_required()
    def get(self, user_id):

        user = db.session.get(User, user_id)

        if not user:
            return {
                "message": "Utilisateur introuvable"
            }, 404

        if not user.mlkem_public_key:
            return {
                "message": "Cet utilisateur n'a pas encore publié de clé"
            }, 404

        return {
            "user_id": user.id,
            "username": user.username,
            "public_key": user.mlkem_public_key,
            "key_version": user.mlkem_key_version
        }, 200


class MyIdentityKeyResource(Resource):

    @jwt_required()
    def post(self):
        """
        Publie la clé publique d'identité ML-DSA de l'utilisateur connecté.

        Une identité publiée ne peut pas être remplacée (409) : sinon le
        serveur, ou quiconque vole le JWT, pourrait substituer sa propre clé.
        """
        parser = reqparse.RequestParser()
        parser.add_argument("public_key", required=True, type=str)
        data = parser.parse_args()

        try:
            public_key = base64.b64decode(data["public_key"], validate=True)
        except Exception:
            return {"message": "Clé d'identité Base64 invalide"}, 400

        if len(public_key) != ML_DSA_PUBLIC_KEY_SIZE:
            return {"message": "Clé d'identité ML-DSA-65 invalide"}, 400

        user = (
            User.query
            .filter_by(id=int(get_jwt_identity()))
            .with_for_update()
            .first()
        )

        if not user:
            return {"message": "Utilisateur introuvable"}, 404

        if user.identity_public_key is not None:
            db.session.rollback()

            if base64.b64decode(user.identity_public_key) == public_key:
                return {"message": "Clé d'identité déjà enregistrée"}, 200

            return {
                "message": "Une clé d'identité est déjà enregistrée pour cet utilisateur"
            }, 409

        user.identity_public_key = base64.b64encode(public_key).decode("ascii")
        db.session.commit()

        return {"message": "Clé d'identité enregistrée"}, 201

class UserIdentityKeyResource(Resource):

    @jwt_required()
    def get(self, user_id):
        """Renvoie la clé publique d'identité ML-DSA d'un utilisateur."""
        user = db.session.get(User, user_id)

        if not user:
            return {"message": "Utilisateur introuvable"}, 404

        if not user.identity_public_key:
            return {
                "message": "Cet utilisateur n'a pas encore publié de clé d'identité"
            }, 404

        return {
            "user_id": user.id,
            "username": user.username,
            "identity_public_key": user.identity_public_key,
        }, 200
