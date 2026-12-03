# Sécurité — PQC Messenger

## 1. Objectif et modèle d'adversaire

Messagerie chiffrée post-quantique dans laquelle le serveur transmet et
stocke les messages sans jamais accéder à leur contenu en clair.

Adversaires considérés :

- **Réseau écouté** : l'API tourne en HTTP, un observateur voit tout le trafic.
- **Serveur passif** (honnête mais curieux) : il lit sa base de données.
- **Serveur actif** qui substitue des clés publiques ou modifie des handshakes :
  couvert par les signatures ML-DSA-65 et l'épinglage des identités (TOFU),
  **sauf au tout premier contact** entre deux utilisateurs (voir la section 6).

Le serveur ne fait pas partie de la base de confiance : tout ce qu'il renvoie
est vérifié par le client avant usage.

## 2. Primitives cryptographiques

| Rôle | Primitive |
|---|---|
| Échange de clés (PreKey, éphémère) | ML-KEM-768 (FIPS 203, via liboqs) |
| Signature (identité, PreKeys, handshakes) | ML-DSA-65 (FIPS 204, via liboqs) |
| Dérivation (session, chaînes, clés de message) | HKDF-SHA256 |
| Chiffrement des messages | AES-256-GCM, une clé par message |
| Keystore local | scrypt (n = 2^15, r = 8, p = 1) puis AES-256-GCM |
| Empreintes d'identité | SHA-256 tronqué à 128 bits |
| Mots de passe | bcrypt |
| Authentification API | JWT (Flask-JWT-Extended) |

ML-KEM-768 et ML-DSA-65 sont tous deux de catégorie de sécurité NIST 3 : aucun
des deux n'est le maillon faible de l'autre.

## 3. Protocole

### 3.1 Identité

Chaque utilisateur possède une **clé d'identité ML-DSA-65** à long terme.

- La paire est générée à la création du keystore. La clé secrète ne le quitte
  jamais : le keystore signe lui-même (`Keystore.sign`).
- La clé publique est publiée une seule fois (`POST /api/identity`). Le serveur
  **refuse de la remplacer** (`409 Conflict`) ; republier la même clé renvoie
  `200`.
- Une PreKey ne peut être publiée, et un handshake initié, qu'après publication
  de l'identité (`409` sinon).

### 3.2 Handshake

1. Bob publie une PreKey ML-KEM-768 (usage unique) **signée** avec sa clé
   d'identité.
2. Alice récupère la clé d'identité de Bob et l'applique au TOFU (3.4), puis
   récupère une PreKey et **vérifie sa signature**. Elle n'encapsule jamais
   vers une clé non vérifiée.
3. Alice calcule `S1 = Encaps(PreKey_pub)`, génère une clé éphémère ML-KEM-768
   et **signe le handshake**. Elle envoie `prekey_ciphertext`, la clé publique
   éphémère et la signature.
4. Bob applique le TOFU à la clé d'identité d'Alice et **vérifie la signature
   du handshake**. Il calcule ensuite `S1 = Decaps(PreKey_priv, prekey_ciphertext)`,
   puis `S2 = Encaps(ephemeral_pub)`, et renvoie `ephemeral_ciphertext`.
5. Alice calcule `S2 = Decaps(ephemeral_priv, ephemeral_ciphertext)`.
6. Les deux côtés calculent la clé de session :

   `session_key = HKDF-SHA256(S1 || S2, info = "pqc-messenger/session/v2" || contexte)`

   Le contexte (`session_context`, `app/services/pfs_service.py`) contient les
   identifiants du handshake, de l'initiateur, du destinataire et de la PreKey,
   ainsi qu'un hash de la clé publique éphémère et du `prekey_ciphertext`.

Le serveur vérifie aussi les signatures, mais seulement pour rejeter tôt les
données invalides. Il ne voit jamais la clé privée de la PreKey, `S1`, `S2` ni
la clé de session. Un handshake non terminé expire au bout de 10 minutes.

### 3.3 Messages signés (séparation de domaine)

On ne signe jamais une donnée seule, mais un message structuré dont chaque
champ a une taille fixe (aucune ambiguïté de concaténation). Les fonctions
`prekey_signature_message` et `handshake_signature_message`
(`app/services/pqc_service.py`) sont utilisées à la fois par le signataire et
par le vérificateur.

**PreKey** (signée par son propriétaire) :

| Champ | Taille |
|---|---|
| `pqc-messenger/prekey/ml-kem-768/v1` | 34 octets |
| `user_id` du propriétaire | 8 octets (big-endian) |
| clé publique ML-KEM-768 | 1184 octets |

**Handshake** (signé par l'initiateur) :

| Champ | Taille |
|---|---|
| `pqc-messenger/handshake/ml-kem-768/v1` | 37 octets |
| `initiator_id` | 8 octets |
| `recipient_id` | 8 octets |
| `prekey_id` | 8 octets |
| clé publique éphémère ML-KEM-768 | 1184 octets |
| `prekey_ciphertext` ML-KEM-768 | 1088 octets |

Ce que chaque élément empêche :

- **Libellé distinct** : une signature de PreKey ne peut pas être présentée
  comme une signature de handshake, et inversement.
- **Identifiants de compte** : une signature n'est valable que pour le compte
  et le destinataire prévus.
- **`prekey_ciphertext` et clé éphémère** : ce que l'initiateur fournit pour le
  calcul de la clé de session est signé ; le serveur ne peut pas en substituer
  une partie en conservant la signature.

### 3.4 Confiance dans les identités : TOFU

La signature ne suffit pas seule : si le serveur remplace **aussi** la clé
d'identité de Bob, il peut signer une fausse PreKey de façon cohérente.

Le client applique donc le principe *Trust On First Use* (comme
`~/.ssh/known_hosts`) :

- au premier contact, la clé d'identité du correspondant est épinglée dans le
  keystore chiffré (`pin_identity`) ;
- aux contacts suivants, la clé servie par le serveur est comparée à la clé
  épinglée ;
- **tout changement de clé est traité comme suspect** : le client affiche une
  alerte avec l'ancienne et la nouvelle empreinte, annule l'opération et sort
  avec le code `2`. La nouvelle clé n'est acceptée qu'après comparaison des
  empreintes hors serveur et confirmation explicite (commande `trust`, qui
  appelle `replace_identity`, distincte de `pin_identity` pour qu'aucun
  écrasement ne soit silencieux).

Empreinte : `SHA-256("pqc-messenger/fingerprint/v1" || clé publique)`, tronquée
à 32 caractères hexadécimaux affichés par groupes de 4 (commande `fingerprint`).

### 3.5 Messages (ratchet symétrique)

1. À partir de la clé de session et de l'identifiant du handshake, HKDF dérive
   deux chaînes : initiateur vers destinataire, et destinataire vers initiateur.
2. Chaque message avance la chaîne d'un cran : HKDF produit la clé de chaîne
   suivante et une clé de message utilisée une seule fois.
3. Format d'un message : `compteur (4 octets) || nonce (12 octets) || ciphertext + tag GCM`.
4. Les données authentifiées (AAD) lient le message à son contexte :
   identifiant du handshake, expéditeur, destinataire et compteur.
5. Le receveur n'accepte que le compteur attendu. L'état n'avance qu'après un
   déchiffrement réussi.
6. Le serveur stocke le compteur et refuse un doublon pour un même handshake et
   un même expéditeur (contrainte unique en base).
7. **L'état de la chaîne d'envoi est sauvegardé dans le keystore avant
   l'envoi** : une clé de message n'est jamais réutilisée, même si le client
   s'arrête entre le chiffrement et l'envoi.

### 3.6 Keystore local (format v3)

Fichier JSON chiffré : clé dérivée de la phrase de passe par scrypt, contenu
chiffré par AES-256-GCM. La version, les paramètres scrypt et le sel sont
authentifiés comme AAD. Écriture atomique (fichier temporaire puis
remplacement), permissions `600`.

Contenu chiffré :

- `identity` : algorithme, clé publique et clé secrète ML-DSA du propriétaire ;
- `prekeys` : clés privées ML-KEM des PreKeys publiées ;
- `known_identities` : clés d'identité épinglées, indexées par `user_id` ;
- `pending_handshakes` : pour chaque handshake initié, la clé privée éphémère
  et `S1`, en attendant la réponse ;
- `sessions` : pour chaque correspondant, l'identifiant du handshake et l'état
  des deux chaînes du ratchet.

Les transitions qui consomment un secret sont écrites **en une seule
sauvegarde** : handshake en attente → session (`complete_handshake`, côté
initiateur), PreKey → session (`accept_handshake`, côté destinataire). Un arrêt
du client ne peut pas effacer un secret sans créer la session correspondante.

Les keystores de formats antérieurs ne sont pas migrés (projet en
développement) : ils doivent être recréés.

### 3.7 Client en ligne de commande

Le client (`client/cli.py`) applique toutes les vérifications ci-dessus. La
logique de sécurité est dans `client/protocol.py` ; `client/api.py` ne fait que
du transport HTTP, sans aucune vérification cryptographique.

## 4. Garanties vérifiées par les tests

| Garantie | Test |
|----------|------|
| Alice et Bob obtiennent la même clé de session | `test_e2e.py::test_echange_complet_alice_bob` |
| Le serveur ne stocke jamais le clair | `test_e2e.py::test_le_serveur_ne_stocke_jamais_le_clair` |
| Une PreKey ne peut être utilisée qu'une fois | `test_e2e.py::test_prekey_a_usage_unique` |
| Une réponse de handshake ne peut pas être rejouée ni écrasée | `test_handshake_replay.py` |
| Une seule réservation de PreKey sous requêtes concurrentes (verrou `FOR UPDATE`) | `test_prekey_concurrency.py` |
| Un handshake expiré libère la PreKey, n'apparaît plus chez Bob et sa réponse est refusée (410) | `test_handshake_expiry.py` |
| Limitation de débit sur l'inscription, la connexion et la création de handshakes | `test_rate_limit.py` |
| Routes protégées par JWT | `test_security.py::test_routes_protegees_sans_token` |
| Pas de handshake avec soi-même | `test_security.py::test_handshake_avec_soi_meme_refuse` |
| Un utilisateur ne voit que ses propres messages | `test_security.py::test_tiers_ne_voit_pas_les_messages_des_autres` |
| La clé de session dépend du contexte du handshake | `test_crypto_context.py` |
| Une clé de message différente par message, chaînes distinctes par sens | `test_ratchet.py` |
| Rejeu, message hors ordre, altération et contexte erroné refusés par le receveur | `test_ratchet.py` |
| Un échec de déchiffrement ne fait pas avancer l'état | `test_ratchet.py::test_echec_de_dechiffrement_ne_fait_pas_avancer_l_etat` |
| Une chaîne restaurée reprend au bon compteur, sans réutiliser de clé | `test_ratchet.py::test_chaine_restauree_ne_reutilise_pas_de_compteur` |
| Le serveur refuse un compteur déjà enregistré (409), absent ou négatif (400) | `test_messages_ratchet.py` |
| Alice et Bob s'écrivent dans les deux sens, une chaîne par sens | `test_messages_bidirectional.py::test_conversation_alternee` |
| Un tiers ne peut pas écrire dans un handshake (403) | `test_messages_bidirectional.py::test_tiers_ne_peut_pas_ecrire_dans_un_handshake` |
| Un message d'un sens n'est pas déchiffrable avec la chaîne de l'autre | `test_messages_bidirectional.py::test_message_d_un_sens_inutilisable_dans_l_autre` |
| L'ancien chiffrement à clé unique n'existe plus dans le code | `test_security.py::test_ancien_chiffrement_a_cle_unique_supprime` |
| Primitives ML-DSA ; messages signés déterministes et liés au compte | `test_mldsa.py` |
| Clé d'identité non remplaçable côté serveur | `test_identity.py` |
| PreKey mal signée refusée ; PreKey substituée par le serveur détectée | `test_prekey_signature.py` |
| Identité **et** PreKey substituées : détecté par le TOFU | `test_prekey_signature.py::test_serveur_remplace_identite_et_prekey_detecte_par_tofu` |
| Handshake mal signé refusé ; handshake modifié ou fabriqué par le serveur détecté | `test_handshake_signature.py` |
| Keystore chiffré ; identité persistée ; épinglage sans écrasement silencieux ; transitions de session atomiques | `test_keystore.py` |
| Conversation complète par le client, y compris après redémarrage ; changement d'identité bloquant | `test_protocol.py` |
| Recherche d'utilisateur sans exposition de l'e-mail | `test_users.py` |

## 5. Hors périmètre actuel

- Stockage et partage de fichiers (Nextcloud) et leur chiffrement.
- Expiration et purge des messages.
- Révocation et refresh des JWT.

Ces points doivent être ajoutés ou explicitement justifiés dans le rapport final.

## 6. Limites connues

### Confiance et identités

| Limite | Conséquence | Piste |
|--------|-------------|-------|
| Premier contact non authentifié | Si le serveur substitue la clé d'identité *avant* le premier contact, la mauvaise clé est épinglée | Comparer les empreintes hors serveur (`fingerprint`) ; transparence des clés |
| Réponse du destinataire non signée | Le serveur peut remplacer `ephemeral_ciphertext`. Il ne peut pas calculer la clé de session (il lui manque `S1`), mais les deux côtés obtiennent des clés différentes : déni de service, pas de fuite | Signer la réponse, ou confirmation de clé |
| Perte du keystore | L'identité est perdue, et le serveur refuse d'en publier une nouvelle pour le même compte : le compte ne peut plus échanger de messages | Procédure de réinitialisation d'identité, avec alerte des correspondants |
| Pas de rotation de la clé d'identité | Une clé compromise ne peut pas être remplacée proprement | Rotation signée par l'ancienne clé, `key_version` |
| Identifiant de PreKey non signé | Attribué par le serveur après l'envoi ; le serveur peut resservir une PreKey consommée, ce qui fait échouer le handshake (déni de service) | Identifiant choisi et signé par le client |
| Nom d'utilisateur affiché fourni par le serveur | Le nom affiché pour un correspondant inconnu vient du serveur ; la confiance repose sur la clé épinglée par `user_id`, pas sur le nom | Afficher l'empreinte avec le nom |

### Confidentialité persistante et messages

| Limite | Conséquence | Piste |
|--------|-------------|-------|
| PFS partielle | Les clés de message sont jetées après usage, mais toutes les chaînes dérivent d'une même clé de session : si elle est volée, la conversation est lisible | Ratchet asymétrique ML-KEM |
| Pas de Post-Compromission (PCS) | Après une compromission d'état, les messages suivants restent lisibles tant qu'il n'y a pas de renouvellement asymétrique | Ratchet asymétrique ML-KEM (type PQ3) |
| Ordre strict, pas de messages sautés | Un message perdu bloque la réception des suivants | Conserver des clés de messages sautés |
| Envoi échoué | L'état étant sauvegardé avant l'envoi, un envoi échoué saute un compteur et bloque la suite de la conversation (choix délibéré : jamais de réutilisation de clé) | Messages sautés, ou renvoi du même chiffré |
| Suppression de messages par le serveur | Détectable seulement quand un message suivant arrive (trou de compteur) ; une fin de conversation tronquée n'est pas détectable | Accusés de réception signés |
| Handshakes expirés côté client | Les handshakes initiés jamais acceptés restent dans le keystore | Purge des entrées expirées |

### Serveur, transport et client

| Limite | Conséquence | Piste |
|--------|-------------|-------|
| Transport HTTP | Les signatures protègent l'intégrité des clés, mais les jetons JWT et les métadonnées circulent en clair | TLS |
| Métadonnées visibles du serveur | Le serveur voit qui parle à qui, quand, la taille des messages et leur compteur (en clair dans l'en-tête et en base) | Hors périmètre actuel |
| Énumération des comptes | `GET /api/users/<username>` permet à tout utilisateur connecté de tester l'existence d'un nom | Recherche par invitation ou par contact |
| Jeton JWT local | Stocké en clair dans `config.json` (permissions `600`) ; durée de validité allongée à 8 h pour l'usage en ligne de commande | Refresh tokens, stockage dans le trousseau du système |
| Blocage de PreKeys par un utilisateur authentifié | L'expiration à 10 minutes et la limitation de débit réduisent le blocage, mais un attaquant peut recréer des handshakes en boucle | Limite de handshakes en attente par initiateur |
| Routes héritées | `POST /api/keys/me` remplace la clé ML-KEM longue durée sans contrôle, `GET /api/prekeys` renvoie la PreKey de n'importe quel utilisateur, `POST /api/prekeys/<id>/consume` reste exposée. Elles ne participent pas au protocole signé | Les supprimer |
| Effacement des secrets | Python ne permet pas d'effacer les clés en mémoire ; un ancien keystore peut subsister physiquement sur disque (illisible sans la phrase de passe) | Hors périmètre |
| Phrase de passe en variable d'environnement | `PQC_PASSPHRASE` est pratique pour une démo, mais reste dans l'environnement et l'historique du shell | Ne l'utiliser que pour la démonstration |
