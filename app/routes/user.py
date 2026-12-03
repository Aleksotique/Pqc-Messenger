from flask_jwt_extended import jwt_required, get_jwt_identity
from flask_restful import Resource

from app import db
from app.models.user import User


class MeResource(Resource):

    @jwt_required()
    def get(self):
        user = db.session.get(User, int(get_jwt_identity()))

        if not user:
            return {"message": "Utilisateur introuvable"}, 404

        return {
            "id": user.id,
            "username": user.username,
            "email": user.email,
        }, 200


class UserByUsernameResource(Resource):

    @jwt_required()
    def get(self, username):
        """
        Retrouve l'id d'un utilisateur à partir de son nom.
        Ne renvoie pas l'e-mail : seul l'utilisateur lui-même y a accès (/api/me).
        """
        user = User.query.filter_by(username=username).first()

        if not user:
            return {"message": "Utilisateur introuvable"}, 404

        return {"id": user.id, "username": user.username}, 200
