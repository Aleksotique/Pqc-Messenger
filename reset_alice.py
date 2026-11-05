from app import create_app, db
from app.models.user import User
from app.services.password_service import hash_password

app = create_app()

with app.app_context():
    alice = User.query.filter_by(email="alice@test.com").first()

    if not alice:
        print("Alice introuvable")
    else:
        alice.password_hash = hash_password("Secret123!")
        db.session.commit()
        print("✅ Mot de passe d'Alice réinitialisé")