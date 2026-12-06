# PQC Messenger

Messagerie chiffrée post-quantique : le serveur transmet et stocke les
messages sans jamais accéder à leur contenu en clair.

Stack : Flask, PostgreSQL 17, Docker ou Podman, ML-KEM-768 et ML-DSA-65
(liboqs), HKDF-SHA256, AES-256-GCM, scrypt, JWT, bcrypt.

Voir [docs/SECURITY.md](docs/SECURITY.md) pour le protocole, les garanties
et les limites connues.

## Le projet en bref

### Le problème

Dans une messagerie classique, le serveur peut lire les messages qu'il
transporte. Même chiffrés de bout en bout, la plupart reposent sur des
algorithmes (RSA, courbes elliptiques) qu'un ordinateur quantique suffisamment
puissant pourrait casser. Un attaquant peut déjà enregistrer des échanges
aujourd'hui pour les déchiffrer plus tard (harvest now, decrypt later).

PQC Messenger répond aux deux problèmes :

- le serveur ne voit jamais un message en clair : tout est chiffré et
  déchiffré sur les clients ;
- la cryptographie est post-quantique : ML-KEM et ML-DSA, standardisés par
  le NIST en 2024 (FIPS 203 et 204), résistent aux attaques connues par
  ordinateur quantique.

### Le principe

On ne fait pas confiance au serveur. Il stocke et relaie des clés publiques,
des signatures et des messages chiffrés, mais un serveur compromis ne doit
pouvoir ni lire les messages, ni se faire passer pour un utilisateur sans être
détecté.

```
   Alice (client)                 Serveur                  Bob (client)
   ──────────────                 ───────                  ────────────
                                              ◄── identité ML-DSA publique
                                              ◄── PreKeys ML-KEM signées

   récupère identité + PreKey ──►
   vérifie la signature
   encapsule, signe le handshake ──► stocke ──► vérifie la signature d'Alice
                                              ◄── répond (encapsulation)
   même clé de session          ◄── relaie        même clé de session

   chiffre un message ─────────► stocke ───────► déchiffre
                          (ne voit que du chiffré)
```

### Les étapes

1. Identité. Chaque utilisateur génère, sur son client, une clé d'identité
   ML-DSA-65. La clé secrète reste dans un keystore local chiffré ; seule la
   clé publique est envoyée au serveur.
2. PreKeys. Chaque utilisateur publie des clés ML-KEM-768 à usage unique,
   signées avec sa clé d'identité.
3. Handshake. Pour écrire à Bob, Alice récupère son identité et une de ses
   PreKeys, vérifie la signature, puis établit avec lui un secret partagé
   (deux encapsulations ML-KEM). Son handshake est lui aussi signé, pour que
   Bob sache qu'il vient bien d'elle.
4. Confiance (TOFU). Au premier contact, chaque client enregistre la clé
   d'identité de son correspondant, comme SSH avec `known_hosts`. Si le
   serveur la remplace plus tard, le client bloque et affiche une alerte avec
   les empreintes à comparer.
5. Messages. À partir du secret partagé, chaque côté dérive une clé de
   session, puis une clé AES-256-GCM différente pour chaque message
   (ratchet). Une clé de message volée ne permet pas de lire les autres.

### Ce que contient le dépôt

- une API REST (Flask + PostgreSQL) qui stocke et relaie, sans jamais
  détenir de secret ;
- un client en ligne de commande qui fait toute la cryptographie et toutes
  les vérifications ;
- une suite de tests qui couvre le fonctionnement normal et simule un
  serveur malveillant (clés substituées, handshakes falsifiés) ;
- des scripts de démonstration (`scripts/demo/`).

## Fonctionnalités

- Échange de clés post-quantique ML-KEM-768 (PreKey à usage unique + clé éphémère).
- Authentification des clés par signature ML-DSA-65 (PreKeys et handshakes),
  avec épinglage des identités (TOFU) et alerte en cas de changement de clé.
- Ratchet symétrique : une clé AES-256-GCM différente par message.
- Keystore local chiffré (scrypt + AES-256-GCM).
- Client en ligne de commande.

## Architecture

### Vue d'ensemble

```
┌──────────────────────────────┐        HTTP / JSON         ┌──────────────────────────┐
│ Client (par utilisateur)     │ ─────────────────────────► │ API Flask (gunicorn)     │
│                              │                            │                          │
│  cli.py       commandes      │                            │  routes/    REST + JWT   │
│  protocol.py  vérifications, │                            │  services/  crypto       │
│               handshake,     │                            │  models/    SQLAlchemy   │
│               ratchet        │                            └────────────┬─────────────┘
│  api.py       transport HTTP │                                         │
│  keystore.py  secrets locaux │                            ┌────────────▼─────────────┐
│               (chiffré)      │                            │ PostgreSQL 17            │
└──────────────────────────────┘                            │ schéma géré par Alembic  │
                                                            └──────────────────────────┘
```

La séparation des rôles est le point central de l'architecture :

- Le client détient tous les secrets (clé d'identité, PreKeys privées,
  clés de session, état du ratchet) dans un keystore chiffré, et fait toutes
  les vérifications qui protègent l'utilisateur. Dans le client, `api.py` ne
  fait que du transport ; toute la logique de sécurité est dans `protocol.py`.
- Le serveur ne détient aucun secret. Il authentifie les comptes (JWT),
  stocke et relaie des données publiques ou chiffrées, et applique des
  contrôles de cohérence (formats, tailles, signatures, usage unique des
  PreKeys, expiration, compteurs). Ces contrôles rejettent tôt les données
  invalides, mais la sécurité des utilisateurs n'en dépend pas : un serveur
  compromis est supposé capable de tout modifier.

Les fonctions cryptographiques sont partagées entre le client et le serveur
(`app/services/`), pour que signataire et vérificateur construisent exactement
les mêmes octets :

| Module | Rôle |
|---|---|
| `pqc_service.py` | ML-KEM-768, ML-DSA-65, messages signés (PreKey, handshake) |
| `pfs_service.py` | clés éphémères, encapsulations du handshake, clé de session et son contexte |
| `ratchet_service.py` | chaînes de ratchet symétrique, chiffrement des messages |
| `password_service.py` | hachage bcrypt des mots de passe |

### Modèle de données

| Table | Contenu principal | Secret ? |
|---|---|---|
| `users` | nom, e-mail, hash bcrypt, clé publique d'identité ML-DSA | non |
| `prekeys` | clé publique ML-KEM, signature, `used` / `used_at` | non |
| `handshakes` | initiateur, destinataire, PreKey, clé publique éphémère, `prekey_ciphertext`, signature, `ephemeral_ciphertext`, statut, expiration | non |
| `messages` | expéditeur, destinataire, handshake, chiffré, compteur (unique par handshake et expéditeur) | non |

Aucune colonne ne contient de clé privée, de secret partagé ni de message en
clair.

### Routes de l'API

Toutes les routes sauf `health`, `register` et `login` exigent un JWT
(`Authorization: Bearer <jeton>`). Les champs binaires sont en base64.

| Méthode | Route | Rôle |
|---|---|---|
| `GET` | `/api/health` | état du serveur |
| `POST` | `/api/auth/register` | création de compte (limité à 10 par heure et par IP) |
| `POST` | `/api/auth/login` | connexion, renvoie un JWT (limité à 5 par minute et par IP) |
| `GET` | `/api/me` | informations du compte connecté |
| `GET` | `/api/users/<username>` | retrouver l'`id` d'un contact (sans son e-mail) |
| `POST` | `/api/identity` | publier sa clé d'identité ML-DSA (`409` si une autre est déjà publiée) |
| `GET` | `/api/identity/<user_id>` | clé d'identité d'un utilisateur |
| `POST` | `/api/prekeys` | publier une PreKey signée (identité requise, signature vérifiée) |
| `GET` | `/api/prekeys/<user_id>` | une PreKey disponible d'un utilisateur, avec sa signature |
| `GET` | `/api/prekeys/<user_id>/<prekey_id>` | une PreKey précise, si elle n'est pas consommée |
| `POST` | `/api/handshakes` | initier un handshake signé (limité à 10 par minute ; PreKey réservée avec verrou) |
| `GET` | `/api/handshakes` | handshakes reçus en attente et non expirés |
| `POST` | `/api/handshakes/<id>/respond` | répondre à un handshake (consomme la PreKey, une seule réponse acceptée) |
| `GET` | `/api/handshakes/<id>` | état d'un handshake, pour ses deux participants |
| `POST` | `/api/messages` | envoyer un message chiffré (participants du handshake uniquement, compteur unique) |
| `GET` | `/api/messages` | messages envoyés et reçus par le compte connecté |

Routes héritées d'une version antérieure du protocole, qui ne participent pas
au protocole signé et devraient être supprimées : `POST /api/keys/me`,
`GET /api/keys/<user_id>`, `GET /api/prekeys` (sans utilisateur),
`POST /api/prekeys/<id>/consume`.

## Choix cryptographiques

### Vue d'ensemble

| Besoin | Choix | Alternatives écartées |
|---|---|---|
| Établir un secret partagé | ML-KEM-768 (FIPS 203) | ML-KEM-512 / 1024 ; échange hybride X25519 + ML-KEM |
| Authentifier les clés | ML-DSA-65 (FIPS 204) | Falcon, SLH-DSA |
| Dériver des clés | HKDF-SHA256 (RFC 5869) | utilisation directe du secret ML-KEM |
| Chiffrer les messages | AES-256-GCM | AES-128-GCM, ChaCha20-Poly1305 |
| Protéger le keystore | scrypt + AES-256-GCM | Argon2id, PBKDF2 |
| Stocker les mots de passe (serveur) | bcrypt | Argon2id |

### ML-KEM-768 pour l'échange de clés

ML-KEM (anciennement Kyber) est le mécanisme d'encapsulation de clés
standardisé par le NIST en 2024. Il remplace Diffie-Hellman, qu'un ordinateur
quantique casserait avec l'algorithme de Shor.

ML-KEM-768 est le compromis recommandé par défaut, et le niveau retenu par les
déploiements actuels (TLS hybride, messageries). La catégorie 1 laisse peu de
marge si la cryptanalyse progresse ; la catégorie 5 coûte plus en taille sans
besoin identifié pour une messagerie.

### ML-DSA-65 pour l'authentification

Sans authentification, un serveur malveillant peut remplacer la clé publique
d'un utilisateur par la sienne.
ML-DSA (anciennement Dilithium) est la signature post-quantique principale du
NIST.

Comme ML-KEM-768, ML-DSA est de catégorie 3 : le niveau de sécurité d'une chaîne est
  celui de son maillon le plus faible. ML-DSA-44 aurait affaibli
  l'ensemble ; ML-DSA-87 aurait coûté plus (signatures de 4627 o contre 3309 o)
  sans gain, ML-KEM-768 restant le maillon limitant.

### HKDF-SHA256 pour la dérivation

Le secret produit par ML-KEM n'est jamais utilisé directement comme clé.
HKDF le transforme en clés de la bonne taille et permet la séparation de
domaine : chaque usage (clé de session, chaînes du ratchet, avancement d'une
chaîne) a son propre libellé `info`, de sorte qu'une clé dérivée pour un usage
ne peut pas servir à un autre. La clé de session combine les deux secrets du
handshake (`S1 || S2`) et un contexte qui la lie au handshake précis
(identifiants, clé éphémère, chiffré).

### AES-256-GCM pour les messages

- Chiffrement authentifié (AEAD) : toute modification du chiffré est
  détectée au déchiffrement.
- Données authentifiées (AAD) : le handshake, l'expéditeur, le destinataire
  et le compteur sont authentifiés sans être chiffrés. Un message ne peut pas
  être déplacé vers une autre conversation ou rejoué à une autre position.
- 256 bits : l'algorithme de Grover divise par deux la sécurité effective
  d'une clé symétrique face à un ordinateur quantique. AES-256 conserve environ
  128 bits de sécurité post-quantique ; AES-128 n'en conserverait qu'environ 64.
- Nonce aléatoire de 96 bits : le risque classique de GCM est la
  réutilisation d'un nonce avec la même clé. Ici, chaque message a sa propre
  clé, ce risque disparaît.

### scrypt pour le keystore, bcrypt pour les mots de passe

- scrypt dérive la clé du keystore à partir de la phrase de passe. Il est
  coûteux en mémoire (≈ 32 Mo avec n = 2^15, r = 8, p = 1), ce qui rend une
  attaque par force brute sur GPU beaucoup plus chère. Argon2id est aujourd'hui
  recommandé, mais scrypt est disponible dans la bibliothèque `cryptography`
  déjà utilisée, sans dépendance supplémentaire.
- bcrypt protège les mots de passe côté serveur. Ces mots de passe ne
  servent qu'à l'authentification auprès de l'API : ils ne protègent aucun
  message, qui restent chiffrés même si la base est volée.

### La Perfect Forward Secrecy dans un contexte post-quantique

La Perfect Forward Secrecy garantit que le vol d'une clé aujourd'hui ne
permet pas de déchiffrer les messages passés. Dans les protocoles classiques,
elle repose sur Diffie-Hellman éphémère. ML-KEM n'étant pas un échange
Diffie-Hellman, il faut l'obtenir autrement : avec des clés KEM à usage
unique, détruites après usage.

| Mécanisme | Ce qu'il apporte |
|---|---|
| PreKeys à usage unique | la clé privée de la PreKey est supprimée du keystore dès que Bob répond (`accept_handshake`) |
| Clé éphémère d'Alice | générée pour un seul handshake, supprimée dès la session établie (`complete_handshake`) |
| Deux encapsulations (`S1`, `S2`) | la clé de session dépend des deux secrets : voler la clé d'identité ne permet de retrouver aucun des deux |
| Ratchet symétrique | chaque message avance la chaîne et utilise une clé jetée ensuite : voler l'état actuel ne révèle pas les messages passés |

Les clés d'identité ML-DSA ne servent qu'à signer, jamais à chiffrer : leur
vol permettrait d'usurper une identité pour de futurs handshakes, mais pas de
déchiffrer d'anciens messages.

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

Le schéma est géré uniquement par Alembic. Il ne faut pas créer de tables à la main
et ne pas modifier la base en SQL direct. Il faut utiliser `flask db migrate` puis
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

## Démonstration

Les scripts de `scripts/demo/` enchaînent un scénario complet : création des
comptes, conversation, vue de la base (uniquement du chiffré), puis deux
attaques d'un serveur compromis, détectées respectivement par la signature
des PreKeys et par le TOFU.

```bash
./scripts/demo/demo.sh                      # avec une pause entre chaque étape
NO_PAUSE=1 YES=1 ./scripts/demo/demo.sh     # d'une traite
```

Le serveur doit tourner (`flask --app run run` ou l'image `pqc-api`).
`00_reset.sh` efface la base de développement, après confirmation.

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
