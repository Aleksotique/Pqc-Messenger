# PQC Messenger

Messagerie chiffrée post-quantique : le serveur transmet et stocke les
messages sans jamais accéder à leur contenu en clair.

Stack : Flask, PostgreSQL 17, Docker, ML-KEM-768 (liboqs), HKDF-SHA256,
AES-256-GCM, JWT, bcrypt.

Voir [docs/SECURITY.md](docs/SECURITY.md) pour le protocole, les garanties
et les limites connues.

## Prérequis

- Docker Desktop
- Python 3.13
- liboqs (installé automatiquement avec `liboqs-python`, voir ci-dessous)

## Installation

```bash
git clone <url-du-depot>
cd pqc-messenger

python -m venv .venv
source .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install -r requirements.txt
```

## Configuration

Crée un fichier `.env` à la racine (il n'est pas versionné) :

```env
DATABASE_URL=postgresql+psycopg://pqc_user:pqc_dev_password@localhost:5432/pqc_messenger
JWT_SECRET_KEY=change-me-to-a-random-32-bytes-secret
```

`JWT_SECRET_KEY` doit être une vraie valeur aléatoire hors développement :

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

## Base de données

Démarre PostgreSQL :

```bash
docker compose up -d
```

Crée la base de développement et la base de test (une seule fois) :

```bash
docker exec pqc-messenger-postgres psql -U pqc_user -d postgres -c "CREATE DATABASE pqc_messenger;"
docker exec pqc-messenger-postgres psql -U pqc_user -d postgres -c "CREATE DATABASE pqc_messenger_test;"
```

Applique les migrations Alembic :

```bash
flask --app run db upgrade
```

Le schéma est géré **uniquement** par Alembic. Ne crée pas de tables à la main
et ne modifie pas la base en SQL direct : passe par `flask db migrate` puis
`flask db upgrade`.

## Lancer l'API

```bash
python run.py
```

L'API écoute sur `http://127.0.0.1:5000/api`.

## Tests

```bash
pytest -v
```

La suite utilise la base `pqc_messenger_test` (le nom doit se terminer par
`_test`, sinon les tests refusent de tourner). Les tables sont vidées après
chaque test.

Les tests ne demandent pas de serveur lancé : ils utilisent le client de test
Flask.

## Structure

app/ API Flask (routes, modèles, services cryptographiques)
client/ Côté client : génération et stockage des clés
migrations/ Migrations Alembic (seule source de vérité du schéma)
tests/ Suite pytest
docs/ Documentation de sécurité

## Limites

Ce projet est un prototype académique. Il n'est pas prévu pour la production.
Les limites connues (PFS au niveau du message, authentification des clés,
stockage des clés privées, métadonnées) sont listées dans
[docs/SECURITY.md](docs/SECURITY.md#5-limites-connues).

## Fonctionnalités

Authentification des clés par signature ML-DSA-65 (PreKeys et handshakes), avec épinglage des identités (TOFU)
