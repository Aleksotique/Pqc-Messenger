from flask_jwt_extended import jwt_required, get_jwt_identity
from flask_restful import Resource

from app.models.user import User


class MeResource(Resource):

    @jwt_required()
    def get(self):

        user_id = get_jwt_identity()

        user = User.query.get(user_id)

        if not user:
            return {
                "message": "Utilisateur introuvable"
            }, 404

        return {
            "id": user.id,
            "username": user.username,
            "email": user.email
        }, 200