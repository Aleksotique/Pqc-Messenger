# Sécurité — PQC Messenger

## 1. Objectif

Messagerie chiffrée post-quantique dans laquelle le serveur transmet et
stocke les messages sans jamais accéder à leur contenu en clair.

## 2. Primitives cryptographiques

| Rôle                              | Primitive                         |
|-----------------------------------|-----------------------------------|
| Échange de clés (PreKey, éphémère) | ML-KEM-768 (FIPS 203, via liboqs) |
| Dérivation de la clé de session   | HKDF-SHA256                       |
| Chiffrement des messages          | AES-256-GCM                       |
| Mots de passe                     | bcrypt                            |
| Authentification API              | JWT (Flask-JWT-Extended)          |

## 3. Protocole de handshake

1. Bob publie une PreKey ML-KEM-768 publique (usage unique).
2. Alice récupère cette PreKey et calcule `S1 = Encaps(PreKey_pub)`.
   Elle envoie `prekey_ciphertext`.
3. Alice génère une clé éphémère ML-KEM-768 et envoie sa clé publique.
4. Bob déchiffre `S1 = Decaps(PreKey_priv, prekey_ciphertext)`, puis calcule
   `S2 = Encaps(ephemeral_pub)` et renvoie `ephemeral_ciphertext`.
5. Alice calcule `S2 = Decaps(ephemeral_priv, ephemeral_ciphertext)`.
6. Les deux côtés calculent :

   `session_key = HKDF-SHA256(S1 || S2, info = "pqc-messenger/session/v2" || contexte)`

   où le contexte contient les identifiants du handshake, de l'initiateur,
   du destinataire et de la PreKey, ainsi qu'un hash des clés publiques
   et des ciphertexts.

Le serveur ne voit jamais la clé privée de la PreKey, `S1`, `S2` ni la clé de session.

## 4. Garanties vérifiées par les tests

| Garantie                                              | Test                                           |
|-------------------------------------------------------|------------------------------------------------|
| Alice et Bob obtiennent la même clé de session        | `test_e2e.py::test_echange_complet_alice_bob`  |
| Le serveur ne stocke jamais le clair                  | `test_e2e.py::test_le_serveur_ne_stocke_jamais_le_clair` |
| Une PreKey ne peut être utilisée qu'une fois          | `test_e2e.py::test_prekey_a_usage_unique`      |
| Une réponse de handshake ne peut être rejouée         | `test_handshake_replay.py`                     |
| Une seule réservation de PreKey sous requêtes concurrentes | `test_prekey_concurrency.py`              |
| Routes protégées par JWT                              | `test_security.py::test_routes_protegees_sans_token` |
| Pas de handshake avec soi-même                        | `test_security.py::test_handshake_avec_soi_meme_refuse` |
| Un utilisateur ne voit que ses propres messages       | `test_security.py::test_tiers_ne_voit_pas_les_messages_des_autres` |
| La clé de session dépend du contexte du handshake     | `test_crypto_context.py`                       |

## 5. Limites connues

| Limite                                   | Conséquence                                                                                   | Piste                                 |
|------------------------------------------|-----------------------------------------------------------------------------------------------|---------------------------------------|
| Pas de PFS au niveau du message          | Tous les messages d'un handshake partagent la même clé ; la compromission d'une clé de session expose toute la conversation | Ratchet symétrique avec compteur et AAD |
| Pas d'authentification des clés publiques | Un serveur actif peut remplacer une PreKey par la sienne (MITM)                              | Signature ML-DSA-65 de la PreKey et de la transcription |
| Pas de sens de réponse dans les messages | Seul l'initiateur peut envoyer des messages                                                  | Deux chaînes de clés, une par sens     |
| Handshakes `pending` sans expiration     | Une PreKey peut rester bloquée indéfiniment                                                  | Champ `expires_at` sur `handshakes`   |
| Pas de Post-Compromission (PCS)          | Après une compromission, les messages futurs restent lisibles tant qu'il n'y a pas de renouvellement asymétrique | Ratchet asymétrique ML-KEM (type PQ3) |
| Métadonnées visibles du serveur          | Le serveur voit qui parle à qui, quand, et la taille des messages                             | Hors périmètre actuel                 |
| Clés privées locales en fichiers         | Les clés privées de PreKey et les clés ML-KEM sont stockées en clair dans `client/keys/`     | Keystore chiffré (scrypt/Argon2 + AES-GCM) |
| Pas de rotation de la clé d'identité     | Aucune clé d'identité longue durée n'est gérée                                               | Clé d'identité ML-DSA avec `key_version` |

## 6. Hors périmètre actuel

- Stockage et partage de fichiers (Nextcloud) et leur chiffrement.
- Expiration et purge des messages.
- Rate limiting sur login et register.
- Révocation et refresh des JWT.

Ces points doivent être ajoutés ou explicitement justifiés dans le rapport final.