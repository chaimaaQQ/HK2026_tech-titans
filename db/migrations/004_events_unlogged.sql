-- HK 2026 — Hot en table UNLOGGED, sans hypertable.
--
-- Mesures (COPY de 500 evenements, base neuve, hot limite a 1 vCPU) :
--   hypertable Timescale + index btree : ~50 ms (moyenne)
--   table simple LOGGED + index btree  : ~66 ms
--   table UNLOGGED + index            : ~26 ms
-- Hot est un cache de 24 h ; la preuve durable est la chaine `custody` et les
-- archives WORM. On supprime donc le WAL de `events` et on garde :
--   * des index HASH pour les egalites (log_id, IP/sujet/acteur pseudonymises,
--     leaf_hash) : plus petits et moins couteux a maintenir qu'un btree ;
--   * un btree sur batch_id (lecture archive + tri leaf_index) ;
--   * un btree sur received_at (purge 24 h et echantillon du detecteur de secret).
-- La purge 24 h est faite par l'API (`_retention_watch`), pas par Timescale.
--
-- Un arret propre (docker stop/restart) conserve une table UNLOGGED ; seul un
-- crash machine la vide, et les archives WORM restent la source de verite.

SELECT remove_retention_policy('events', true);

DROP TABLE IF EXISTS events;

CREATE UNLOGGED TABLE events (
    received_at     timestamptz NOT NULL DEFAULT now(),
    log_id          uuid        NOT NULL,
    batch_id        uuid        NOT NULL,
    event_ts        timestamptz NOT NULL,
    source_type     text        NOT NULL,
    source_node     text,
    src_ip_pseudo   text,
    dst_ip_pseudo   text,
    subject_pseudo  text,
    actor_pseudo    text,
    action          text,
    status          integer,
    event_type      text,
    content_masked  text,
    leaf_index      integer     NOT NULL,
    leaf_hash       text        NOT NULL
);

CREATE INDEX events_log_id_hash   ON events USING hash (log_id);
CREATE INDEX events_batch_idx     ON events (batch_id);
CREATE INDEX events_src_ip_hash   ON events USING hash (src_ip_pseudo);
CREATE INDEX events_dst_ip_hash   ON events USING hash (dst_ip_pseudo);
CREATE INDEX events_subject_hash  ON events USING hash (subject_pseudo);
CREATE INDEX events_actor_hash    ON events USING hash (actor_pseudo);
CREATE INDEX events_leaf_hash_idx ON events USING hash (leaf_hash);
CREATE INDEX events_received_at   ON events (received_at);
