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