-- HK 2026 — index ajoutes par l'equipe punish.
-- S'applique sur une base neuve (docker compose down -v puis up).
--
-- Budget : 15 000 evenements/s sous 1 vCPU pour `hot`. On garde uniquement les
-- index utiles aux recherches imposees (log_id, batch_id, IP/sujet pseudonymises,
-- hash) et on retire ceux qui ne servent a aucune route du sujet.

-- Recherche forensique.
CREATE INDEX IF NOT EXISTS events_leaf_hash_idx ON events (leaf_hash);
CREATE INDEX IF NOT EXISTS custody_payload_hash_idx ON custody (payload_hash);
CREATE INDEX IF NOT EXISTS custody_merkle_root_idx ON custody (merkle_root);
CREATE INDEX IF NOT EXISTS integrity_incidents_batch_idx ON integrity_incidents (batch_id, node);

-- Index de 001 non utilises par les routes (recherche par action/type non demandee).
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
-- Doublons d'index deja crees par des contraintes ou par 001.
DROP INDEX IF EXISTS custody_current_hash_idx;
DROP INDEX IF EXISTS custody_received_at_idx;
DROP INDEX IF EXISTS events_log_id_idx2;
DROP INDEX IF EXISTS audit_log_at_idx;
