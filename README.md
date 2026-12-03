# PQC Messenger

Messagerie chiffrée post-quantique : le serveur transmet et stocke les
messages sans jamais accéder à leur contenu en clair.

Stack : Flask, PostgreSQL 17, Docker ou Podman, ML-KEM-768 et ML-DSA-65
(liboqs), HKDF-SHA256, AES-256-GCM, scrypt, JWT, bcrypt.

Voir [docs/SECURITY.md](docs/SECURITY.md) pour le protocole, les garanties
et les limites connues.

## Fonctionnalités

- Échange de clés post-quantique ML-KEM-768 (PreKey à usage unique + clé éphémère).
- Authentification des clés par signature ML-DSA-65 (PreKeys et handshakes),
  avec épinglage des identités (TOFU) et alerte en cas de changement de clé.
- Ratchet symétrique : une clé AES-256-GCM différente par message.
- Keystore local chiffré (scrypt + AES-256-GCM).
- Client en ligne de commande.

## Prérequis

- Docker ou Podman (avec `docker compose` ou `podman compose`)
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
docker compose up -d             # ou : podman compose up -d
```

Crée la base de test (une seule fois ; la base de développement est créée par
le conteneur) :

```bash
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

## Utilisation du client

Le client garde un dossier par profil dans `~/.pqc-messenger/<profil>/`
(configuration et keystore chiffré). L'option `--profile` permet de faire
tourner plusieurs utilisateurs sur la même machine.

La phrase de passe du keystore est demandée à chaque commande. Pour une
démonstration, on peut la fournir par la variable `PQC_PASSPHRASE` (à éviter
en usage réel : elle reste dans l'environnement et l'historique).

### Premier lancement (chaque utilisateur)

```bash
python -m client.cli --profile alice register --username alice --email alice@example.com
python -m client.cli --profile alice login --email alice@example.com
python -m client.cli --profile alice init      # keystore, identité, 5 PreKeys signées
```

### Conversation

```bash
# Alice initie la conversation (vérifie l'identité et la PreKey de Bob)
python -m client.cli --profile alice connect bob

# Bob vérifie le handshake d'Alice et y répond
python -m client.cli --profile bob sync

# Alice finalise la session, puis écrit
python -m client.cli --profile alice sync
python -m client.cli --profile alice send bob "Bonjour Bob !"

# Bob lit et répond
python -m client.cli --profile bob sync
python -m client.cli --profile bob send alice "Salut Alice"
```

`sync` traite tout ce qui est en attente : réponses aux handshakes reçus,
finalisation des handshakes initiés, lecture des nouveaux messages.

### Autres commandes

| Commande | Rôle |
|---|---|
| `fingerprint` | affiche son empreinte d'identité |
| `fingerprint <user>` | affiche l'empreinte enregistrée d'un correspondant |
| `trust <user>` | accepte une nouvelle clé d'identité après comparaison des empreintes hors serveur |
| `prekeys --count N` | publie de nouvelles PreKeys |

Si la clé d'identité d'un correspondant change, le client affiche une alerte
avec les deux empreintes et annule l'opération (code de sortie `2`).

### Vérifier que le serveur ne stocke que du chiffré

```bash
docker exec -it pqc-messenger-postgres psql -U pqc_user -d pqc_messenger \
  -c "SELECT sender_id, recipient_id, counter, left(ciphertext, 40) FROM messages;"
```

## Tests

```bash
pytest -v
```

La suite utilise la base `pqc_messenger_test` (le nom doit se terminer par
`_test`, sinon les tests refusent de tourner). Les tables sont vidées après
chaque test.

Les tests ne demandent pas de serveur lancé : ils utilisent le client de test
Flask, y compris pour le client (`tests/test_protocol.py`).

## Structure

```
app/          API Flask (routes, modèles, services cryptographiques)
client/       Client : keystore chiffré, accès HTTP, protocole, ligne de commande
migrations/   Migrations Alembic (seule source de vérité du schéma)
tests/        Suite pytest
docs/         Documentation de sécurité
```

## Limites

Ce projet est un prototype académique. Il n'est pas prévu pour la production.
Les limites connues (premier contact, PFS au niveau du message, absence de
TLS, métadonnées…) sont listées dans
[docs/SECURITY.md](docs/SECURITY.md#6-limites-connues).
