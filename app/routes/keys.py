import base64

from flask_jwt_extended import jwt_required, get_jwt_identity
from flask_restful import Resource, reqparse

from app import db
from app.models.user import User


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

        user = User.query.get(user_id)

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

        user = User.query.get(user_id)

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