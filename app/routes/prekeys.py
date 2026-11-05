import base64

from flask_restful import Resource, reqparse
from flask_jwt_extended import jwt_required, get_jwt_identity

from app import db
from app.models.prekey import PreKey


class PreKeyListResource(Resource):

    @jwt_required()
    def post(self):
        parser = reqparse.RequestParser()
        parser.add_argument(
            "public_key",
            required=True,
            type=str
        )

        data = parser.parse_args()

        user_id = int(get_jwt_identity())

        try:
            public_key = base64.b64decode(
                data["public_key"],
                validate=True
            )
        except Exception:
            return {"message": "Clé publique Base64 invalide"}, 400

        if len(public_key) != 1184:
            return {
                "message": "Clé publique ML-KEM-768 invalide"
            }, 400

        prekey = PreKey(
            user_id=user_id,
            public_key=data["public_key"],
            used=False
        )

        db.session.add(prekey)
        db.session.commit()

        return {
            "message": "PreKey publique enregistrée",
            "id": prekey.id
        }, 201

    @jwt_required()
    def get(self):
        prekey = PreKey.query.filter_by(
            used=False
        ).first()

        if not prekey:
            return {
                "message": "Aucune PreKey disponible"
            }, 404

        return {
            "id": prekey.id,
            "user_id": prekey.user_id,
            "public_key": prekey.public_key
        }, 200

class UserPreKeyResource(Resource):

    @jwt_required()
    def get(self, user_id):
        prekey = PreKey.query.filter_by(
            user_id=user_id,
            used=False
        ).first()

        if not prekey:
            return {
                "message": "Aucune PreKey disponible pour cet utilisateur"
            }, 404

        return {
            "id": prekey.id,
            "user_id": prekey.user_id,
            "public_key": prekey.public_key
        }, 200

class SpecificPreKeyResource(Resource):
    @jwt_required()
    def get(self, user_id, prekey_id):
        prekey = PreKey.query.filter_by(
            id=prekey_id,
            user_id=user_id,
            used=False
        ).first()

        if not prekey:
            return {
                "message": "PreKey introuvable ou déjà utilisée"
            }, 404

        return {
            "id": prekey.id,
            "user_id": prekey.user_id,
            "public_key": prekey.public_key
        }, 200

from datetime import datetime, timezone

class ConsumePreKeyResource(Resource):
    @jwt_required()
    def post(self, prekey_id):
        user_id = int(get_jwt_identity())

        prekey = PreKey.query.filter_by(
            id=prekey_id,
            user_id=user_id,
            used=False
        ).first()

        if not prekey:
            return {
                "message": "PreKey introuvable ou déjà utilisée"
            }, 404

        prekey.used = True
        prekey.used_at = datetime.now(timezone.utc)

        db.session.commit()

        return {
            "message": "PreKey consommée",
            "id": prekey.id
        }, 200