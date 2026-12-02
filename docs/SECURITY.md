# Sécurité — PQC Messenger

## 1. Objectif

Messagerie chiffrée post-quantique dans laquelle le serveur transmet et
stocke les messages sans jamais accéder à leur contenu en clair.

Modèle d'adversaire visé : un serveur **passif** (honnête mais curieux) et un
réseau écouté. Un serveur **actif** (qui modifie les clés publiques) n'est pas
couvert, voir la section 5.

## 2. Primitives cryptographiques

| Rôle                                | Primitive                         |
|-------------------------------------|-----------------------------------|
| Échange de clés (PreKey, éphémère)  | ML-KEM-768 (FIPS 203, via liboqs) |
| Dérivation (session, chaînes, clés de message) | HKDF-SHA256            |
| Chiffrement des messages            | AES-256-GCM, une clé par message  |
| Mots de passe                       | bcrypt                            |
| Authentification API                | JWT (Flask-JWT-Extended)          |

## 3. Protocole

### 3.1 Handshake

1. Bob publie une PreKey ML-KEM-768 publique (usage unique).
2. Alice récupère cette PreKey et calcule `S1 = Encaps(PreKey_pub)`.
   Elle envoie `prekey_ciphertext`.
3. Alice génère une clé éphémère ML-KEM-768 et envoie sa clé publique.
4. Bob calcule `S1 = Decaps(PreKey_priv, prekey_ciphertext)`, puis
   `S2 = Encaps(ephemeral_pub)` et renvoie `ephemeral_ciphertext`.
5. Alice calcule `S2 = Decaps(ephemeral_priv, ephemeral_ciphertext)`.
6. Les deux côtés calculent la clé de session :

   `session_key = HKDF-SHA256(S1 || S2, info = "pqc-messenger/session/v2" || contexte)`

   Le contexte contient les identifiants du handshake, de l'initiateur, du
   destinataire et de la PreKey, ainsi qu'un hash des clés publiques et des
   ciphertexts.

Le serveur ne voit jamais la clé privée de la PreKey, `S1`, `S2` ni la clé de
session. Un handshake non terminé expire au bout de 10 minutes.

### 3.2 Messages (ratchet symétrique)

1. À partir de la clé de session et de l'identifiant du handshake, HKDF dérive
   deux chaînes : Alice vers Bob, et Bob vers Alice.
2. Chaque message avance la chaîne d'un cran : HKDF produit la clé de chaîne
   suivante et une clé de message utilisée une seule fois.
3. Format d'un message : `compteur (4 octets) || nonce (12 octets) || ciphertext + tag GCM`.
4. Les données authentifiées (AAD) lient le message à son contexte :
   identifiant du handshake, expéditeur, destinataire et compteur.
5. Le receveur n'accepte que le compteur attendu. L'état n'avance qu'après un
   déchiffrement réussi.
6. Le serveur stocke le compteur et refuse un doublon pour un même handshake et
   un même expéditeur (contrainte unique en base).

## 4. Garanties vérifiées par les tests

| Garantie | Test |
|----------|------|
| Alice et Bob obtiennent la même clé de session | `test_e2e.py::test_echange_complet_alice_bob` |
| Le serveur ne stocke jamais le clair | `test_e2e.py::test_le_serveur_ne_stocke_jamais_le_clair` |
| Une PreKey ne peut être utilisée qu'une fois | `test_e2e.py::test_prekey_a_usage_unique` |
| Une réponse de handshake ne peut pas être rejouée ni écrasée | `test_handshake_replay.py` |
| Une seule réservation de PreKey sous requêtes concurrentes (verrou `FOR UPDATE`) | `test_prekey_concurrency.py` |
| Un handshake expiré libère la PreKey, n'apparaît plus chez Bob et sa réponse est refusée (410) | `test_handshake_expiry.py` |
| Routes protégées par JWT | `test_security.py::test_routes_protegees_sans_token` |
| Pas de handshake avec soi-même | `test_security.py::test_handshake_avec_soi_meme_refuse` |
| Un utilisateur ne voit que ses propres messages | `test_security.py::test_tiers_ne_voit_pas_les_messages_des_autres` |
| La clé de session dépend du contexte du handshake | `test_crypto_context.py` |
| Une clé de message différente par message, chaînes distinctes par sens | `test_ratchet.py` |
| Rejeu, message hors ordre, altération et contexte erroné refusés par le receveur | `test_ratchet.py` |
| Un échec de déchiffrement ne fait pas avancer l'état | `test_ratchet.py::test_echec_de_dechiffrement_ne_fait_pas_avancer_l_etat` |
| Le serveur refuse un compteur déjà enregistré (409), absent ou négatif (400) | `test_messages_ratchet.py` |
| Alice et Bob s'écrivent dans les deux sens, une chaîne par sens | `test_messages_bidirectional.py::test_conversation_alternee` |
| Un tiers ne peut pas écrire dans un handshake (403) | `test_messages_bidirectional.py::test_tiers_ne_peut_pas_ecrire_dans_un_handshake` |
| Un message d'un sens n'est pas déchiffrable avec la chaîne de l'autre | `test_messages_bidirectional.py::test_message_d_un_sens_inutilisable_dans_l_autre` |
| L'ancien chiffrement à clé unique n'existe plus dans le code | `test_security.py::test_ancien_chiffrement_a_cle_unique_supprime` |
## 5. Limites connues

| Limite | Conséquence | Piste |
|--------|-------------|-------|
| Pas d'authentification des clés publiques | Un serveur actif peut remplacer une PreKey par la sienne (attaque de l'homme du milieu) | Signature ML-DSA-65 de la PreKey et de la transcription, comparaison d'empreintes |
| PFS partielle | Les clés de message sont jetées après usage, mais toutes les chaînes dérivent d'une même clé de session : si elle est volée, la conversation est lisible. La suppression des clés privées de PreKey et éphémères après usage dépend du client. | Ratchet asymétrique ML-KEM |
| Pas de Post-Compromission (PCS) | Après une compromission d'état, les messages suivants restent lisibles tant qu'il n'y a pas de renouvellement asymétrique | Ratchet asymétrique ML-KEM (type PQ3) |
| Ordre strict, pas de messages sautés | Un message perdu bloque la réception des suivants | Conserver des clés de messages sautés |
| Suppression de messages par le serveur | Détectable seulement quand un message suivant arrive (trou de compteur) ; une fin de conversation tronquée n'est pas détectable | Accusés de réception signés |
| Blocage de PreKeys par un utilisateur authentifié | L'expiration à 10 minutes limite le blocage mais un attaquant peut recréer des handshakes en boucle | Limite de handshakes pending par initiateur, rate limiting |
| Métadonnées visibles du serveur | Le serveur voit qui parle à qui, quand, et la taille des messages | Hors périmètre actuel |
| Clés privées locales en fichiers | Les clés privées de PreKey et les clés ML-KEM sont stockées en clair dans `client/keys/` | Keystore chiffré (scrypt ou Argon2 avec AES-GCM) |
| Pas de rotation de la clé d'identité | Aucune clé d'identité longue durée n'est gérée | Clé d'identité ML-DSA avec `key_version` |

## 6. Hors périmètre actuel

- Stockage et partage de fichiers (Nextcloud) et leur chiffrement.
- Expiration et purge des messages.
- Rate limiting sur login, register et création de handshake.
- Révocation et refresh des JWT.

Ces points doivent être ajoutés ou explicitement justifiés dans le rapport final.

## Authentification des clés : ML-DSA-65

### Menace couverte

Le serveur stocke et distribue les clés publiques. Sans authentification, un
serveur malveillant ou compromis (ou un attaquant sur le réseau, l'API étant en
HTTP) peut remplacer la PreKey de Bob par la sienne : Alice encapsule alors vers
une clé contrôlée par l'attaquant (attaque de l'homme du milieu).

### Principe

Chaque utilisateur possède une **clé d'identité ML-DSA-65** à long terme.
ML-DSA-65 est de catégorie de sécurité NIST 3, comme ML-KEM-768.

- La clé secrète d'identité est générée à la création du keystore et ne le
  quitte jamais : le keystore signe lui-même (`Keystore.sign`).
- La clé publique est publiée une seule fois sur le serveur.
- Bob **signe chaque PreKey** ; Alice **signe chaque handshake**.

La vérification qui protège réellement les utilisateurs est faite **par le
client**. Le serveur vérifie aussi les signatures, mais uniquement pour rejeter
tôt les données invalides : il ne fait pas partie de la base de confiance.

### Messages signés (séparation de domaine)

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
- **`prekey_ciphertext` et clé éphémère** : tout ce qui sert au calcul de la
  clé de session est signé ; le serveur ne peut pas en substituer une partie
  en conservant la signature.

### Confiance dans la clé d'identité : TOFU

La signature ne suffit pas seule : si le serveur remplace **aussi** la clé
d'identité de Bob, il peut signer une fausse PreKey de façon cohérente.

Le client applique donc le principe *Trust On First Use* (comme
`~/.ssh/known_hosts`) :

- au premier contact, la clé d'identité du correspondant est épinglée dans le
  keystore chiffré (`pin_identity`) ;
- aux contacts suivants, la clé servie par le serveur est comparée à la clé
  épinglée (`known_identity`) ;
- **tout changement de clé est traité comme suspect** : la conversation est
  bloquée jusqu'à une vérification manuelle, après laquelle seulement la clé
  est remplacée (`replace_identity`, distincte de `pin_identity` pour qu'aucun
  écrasement ne soit silencieux).

Côté serveur, une clé d'identité publiée **ne peut pas être remplacée**
(`POST /api/identity` → `409 Conflict` ; republier la même clé → `200`).

### Keystore (format v2)

Le contenu chiffré du keystore contient désormais :

- `identity` : algorithme, clé publique et clé secrète ML-DSA du propriétaire ;
- `prekeys` : clés privées ML-KEM des PreKeys publiées ;
- `known_identities` : clés d'identité épinglées, indexées par `user_id`.

Les keystores au format v1 ne sont pas migrés (projet en développement) : ils
doivent être recréés.

### Tests

| Fichier | Ce qui est démontré |
|---|---|
| `tests/test_mldsa.py` | primitives ; messages signés déterministes et liés au compte |
| `tests/test_keystore.py` | identité persistée ; épinglage sans écrasement silencieux |
| `tests/test_identity.py` | identité non remplaçable côté serveur |
| `tests/test_prekey_signature.py` | PreKey substituée détectée ; identité substituée détectée par TOFU |
| `tests/test_handshake_signature.py` | handshake modifié ou fabriqué par le serveur détecté |

### Limites connues

- **Premier contact** : si le serveur substitue la clé d'identité *avant* le
  premier contact, Alice épingle la mauvaise clé. Seule une comparaison
  d'empreintes hors serveur (en personne, par téléphone) le détecte.
  L'affichage des empreintes n'est pas encore implémenté.
- **Client** : la logique de vérification et de TOFU est implémentée dans le
  keystore et exercée par les tests, mais il n'existe pas encore de client en
  ligne de commande qui l'applique en usage réel.
- **Perte du keystore** : elle entraîne la perte de l'identité ; les
  correspondants verront un changement de clé.
- **Identifiant de PreKey non signé** : il est attribué par le serveur après
  l'envoi. Le serveur peut resservir une PreKey déjà consommée, ce qui fait
  échouer le handshake (déni de service), sans fuite de messages.
- **Routes héritées** : `POST /api/keys` permet toujours de remplacer la clé
  ML-KEM longue durée, `GET /api/prekeys` renvoie la PreKey de n'importe quel
  utilisateur, et la route de consommation des PreKeys reste exposée. Elles ne
  participent pas au protocole signé et devraient être supprimées.
- **Transport** : l'API tourne en HTTP. Les signatures protègent l'intégrité
  des clés, mais pas les métadonnées ni les jetons JWT.
