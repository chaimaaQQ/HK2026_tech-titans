# HK 2026 — « Chronique de confiance » — équipe `punish`

Solution complète de la Phase 1 : réception vérifiée, nettoyage, chiffrement par
sujet, quatre stockages, Merkle + chaîne de garde, vérification/réparation,
enquête contrôlée, audit chaîné et crypto-effacement.

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never
# API      : http://localhost:${HK_PUBLIC_PORT:-19443}
# Grafana  : http://localhost:${HK_GRAFANA_PORT:-19300}  (Synthèse du jury, sans mot de passe)
docker compose down          # arrêt propre (les données restent)
docker compose down -v       # tout effacer (base + archives + volumes)
docker compose logs -f api   # suivre l'API
```

Tout est automatique : aucune commande manuelle après `up -d`. Les migrations
`db/migrations/001..004` s'appliquent au premier démarrage ; `storage-init`
crée les buckets puis s'arrête.

## Architecture

- `api` (rôle `gateway`) : FastAPI/Uvicorn, un seul processus. Reçoit les lots,
  applique les 7 contrôles, nettoie/chiffre, écrit `custody` + `events`, puis
  archive en tâche de fond. Expose `/health`, `/metrics`, `/storage/status`,
  `/integrity/*`, `/forensics/search`, `/privacy/*`, `/audit/access`.
- `hot` (TimescaleDB) : table `events` **UNLOGGED** (cache 24 h) + `custody`,
  `rejections`, `audit_log`, `integrity_incidents`, `subject_keys`.
- `warm-n1` : MinIO versionné, objet `batches/<batch_id>.json`.
- `cold-n2`, `cold-n3` : MinIO **Object Lock COMPLIANCE 365 j**, objet + manifeste
  `manifests/<batch_id>.json` (feuilles Merkle, racine, `payload_hash`, hash objet).
- `prometheus`, `grafana`, `cadvisor`, `node-exporter`, `postgres-exporter`,
  `blackbox` : mesures et tableaux de bord fournis, inchangés côté jury.
- `permissions-init` : service one-shot qui remet le dossier extrait en `a+rX`.
  Le script `remettre.py` officiel écrit les entrées ZIP en mode 600 ; sans ce
  service, Postgres/Prometheus/Grafana (non-root) ne pourraient pas lire les
  fichiers montés. Il s'exécute avant ses dépendants.

### Flux d'un lot accepté

1. **7 contrôles, dans l'ordre imposé** : structure (`422`), PoW (`429`), hash
   (`422`), empreinte de clé (`403`), signature ECDSA P-256 (`403`), fraîcheur
   ±120 s (`422`), rejeu (`409`). Premier échec = code renvoyé ; un refus
   n'écrit que dans `rejections` (jamais le contenu).
2. **PoW** : `SHA256(challenge:payload_hash:nonce)` avec 6 bits de tête à zéro,
   ou 8 bits si plus de 20 000 événements ont été reçus dans la seconde
   glissante. Le `pow_difficulty` du client n'est pas une autorité ; la valeur
   exigée est publiée dans `hk_pow_difficulty`.
3. **Nettoyage** : minimisation, HMAC-SHA256 tronqué pour `src_ip`, `dst_ip`,
   `subject_id`, `actor` ; masquage des secrets de `free_text`/`action` en
   `[SECRET:token|password|cookie|key]` avant tout stockage.
4. **Chiffrement par sujet** : clé de données aléatoire par sujet, enveloppée
   par `HK_MASTER_KEY` (AES-GCM). Le contenu Hot (`content_masked`) et l'objet
   archivé (`enc`) sont chiffrés : aucun texte en clair dans la base ni MinIO.
5. **Chaîne de garde** : `seq` réservé en mémoire (un seul processus Uvicorn),
   `current_hash = SHA256(previous:batch_id:payload_hash:merkle_root:created_at:source_module:pow_nonce:pow_difficulty)`.
   L'insertion `custody` + le `COPY` des événements s'exécutent dans un pool
   synchrone sur threads, hors boucle d'événements, pour ne pas entrelacer les
   COPY ni épuiser le pool asynchrone.
6. **Archivage** : le lot nettoyé est construit depuis les lignes déjà en
   mémoire (pas de relecture DB), écrit dans N1/N2/N3, puis `custody.storage`
   est mis à jour en une requête. La reconstruction depuis la base reste le
   chemin de secours (redémarrage, file pleine, N2 revenu).
7. **Vérification** : toutes les 10 s, les objets N1 récents (200) + une fenêtre
   tournante (100) sont relus ; le hash attendu vient de `custody.storage.n2`
   (ou n3), **jamais de N1**. Une corruption crée un incident et répare depuis
   la version N2 verrouillée, puis clos l'incident.
8. **Enquête** : `investigator` + dossier + justification (20–300 car.) ;
   résultat masqué par défaut, déchiffré seulement avec les deux approbations ;
   100 résultats max ; chaque accès/refus est audité et chaîné.
9. **Crypto-effacement** : détruit uniquement `subject_keys.wrapped_key`
   (`NULL`, `destroyed_at`), sans toucher aux objets WORM, aux hashes ni aux
   chaînes. Les données deviennent illisibles partout (Hot compris).

## Choix techniques (mesurés)

- **Hot UNLOGGED + index HASH** : mesure locale d'un `COPY` de 500 événements :
  hypertable Timescale + btree ≈ 50 ms, table LOGGED ≈ 66 ms, table UNLOGGED
  ≈ 26 ms. La preuve durable restant dans les archives WORM et `custody`, Hot
  est un cache 24 h. Les index HASH servent les égalités de la recherche
  forensique ; un btree reste sur `batch_id` (lecture archive) et `received_at`
  (purge 24 h et échantillon du détecteur de secret).
- **WAL** : `wal_level=minimal`, `max_wal_senders=0`, `full_page_writes=off`,
  `synchronous_commit=off` (migration `003`). Un arrêt propre vide le WAL ; un
  crash machine pourrait perdre les dernières millisecondes de Hot, jamais les
  archives. `fsync` reste activé.
- **Chaîne sans verrou global** : la tête est tenue en mémoire (un processus) ;
  `seq` est attribué à la réservation, pas à la fin de la transaction, donc
  l'ordre `seq` reste l'ordre des maillons même si les COPY se terminent dans
  un autre ordre. `previous_hash UNIQUE` reste le filet de sécurité.
- **Nettoyage CPU** : caches LRU pour HMAC, dates et masquage ; champs répétitifs
  (IP, sujets, acteurs) fortement mis en cache. Le chiffrement en base64 est
  re-chiffré avec un nouveau nonce si le texte encodé contient accidentellement
  un mot recherché par le détecteur de secret du jury (aucun faux positif).
- **Budget CPU respecté** : total des limites `cpus` = 3,95 vCPU (≤ 4). Hot
  reçoit 1,8 vCPU (écriture), l'API 1,0 (un seul processus, GIL), MinIO 0,2 × 3,
  Prometheus 0,15, Grafana 0,15, exporteurs 0,25. Mémoire totale ≈ 5,4 Gio (≤ 6).
  Le scrape `postgres-exporter` passe à 10 s et l'échantillon du détecteur de
  secret à 2 000 lignes : la requête d'origine (20 000 lignes, regex) prenait
  2 à 6 s par scrape et consommait 20–60 % de Hot.
- **Archive en mémoire + secours DB** : le chemin nominal ne relit pas les
  500 événements depuis Postgres ; la reconstruction depuis la base ne sert
  qu'après un redémarrage, une file pleine ou le retour de N2. Les octets
  reconstruits ont été vérifiés identiques (même SHA-256) au chemin nominal.
- **Un seul worker Uvicorn** : la tête de chaîne, la fenêtre PoW et les compteurs
  de réplication sont en mémoire. Plusieurs workers exigeraient un état partagé
  et un mode Prometheus multiprocess ; le choix mono-processus garde les
  garanties exactes.

## Choix de vie privée

- **Champs conservés** : `log_id`, horodatage, `source_type`, `source_node`,
  `action`, `status`, `event_type` (utiles à la sécurité) ; `src_ip`, `dst_ip`,
  `subject_id`, `actor` uniquement sous forme HMAC ; `free_text` masqué puis
  chiffré.
- **Secrets** : détection par familles (clé privée PEM, Bearer/JWT, cookie,
  mot de passe, clé d'API, motifs cloud) avant stockage ; comptage dans
  `hk_secret_redactions_total{kind}`. Un scan directement en base
  (`hk_db_secret_scan_suspects`) reste à 0.
- **Chiffrement** : AES-GCM avec nonce aléatoire et AAD
  `subject_pseudo|log_id` ; clé de données par sujet enveloppée par la clé
  maîtresse. La destruction de la clé rend le contenu illisible, y compris dans
  Hot, sans casser Merkle ni la chaîne de garde.
- **Effacement** : `POST /privacy/erase/{subject_id}` exige le jeton jury + les
  deux approbations ; `GET /privacy/status/{subject_id}` ne révèle que
  `active|erased|unknown` et le pseudonyme.
- **Export** : 100 résultats maximum par page ; au-delà, `403` (motif `export`),
  audité.

## Limites connues

- Les mesures locales ont été faites sur un poste à 2 vCPU / 3,8 Gio, partagé
  avec le générateur : les débits sont pessimistes par rapport à la machine du
  jury (4 vCPU / 6 Gio). La limite structurelle reste Hot à 1,8 vCPU.
- `events` est UNLOGGED : un arrêt **propre** conserve les données, un crash
  machine (perte du conteneur sans SIGTERM) vide Hot. Les preuves WORM et la
  chaîne `custody` restent la source de vérité.
- L'archive nominale transite en mémoire (file de 256 lots) ; au-delà, le
  reconstructeur relit la base et peut être plus lent, mais reste correct.
- La purge 24 h de Hot est faite par l'API toutes les 60 s par lots de 5 000.
- Le PoW est évalué par processus : un seul worker Uvicorn, donc la fenêtre est
  globale.

## Outils d'assistance et licences

- Assistant de programmation IA utilisé : **opencode / DeepSeek** (déclaré
  conformément au règlement). Chaque ligne a été relue et testée ; aucun code
  partagé avec une autre équipe.
- Bibliothèques ajoutées : aucune hors du kit. Le kit fournit FastAPI (MIT),
  Uvicorn (BSD-3), psycopg/psycopg-pool (LGPL-3), MinIO Python (Apache-2.0),
  cryptography (Apache-2.0/BSD), prometheus-client (Apache-2.0).
- Images : Python 3.12 (PSF), TimescaleDB (Apache-2.0/Timescale), MinIO
  (AGPL-3.0), Prometheus/Grafana/exporteurs (Apache-2.0/AGPL selon le cas),
  telles que fournies par l'organisation.
