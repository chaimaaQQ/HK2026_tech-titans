-- HK 2026 — reglages d'ecriture pour tenir 15 000 evenements/s sous 1 vCPU.
--
-- Hot est un cache de 24 h : la preuve durable est dans les archives WORM
-- (N1/N2/N3) et dans la chaine `custody`. On peut donc :
--   * ecrire le WAL en mode minimal (aucun replicataire, pas d'archivage) ;
--   * ne pas forcer le fsync a chaque commit (`synchronous_commit=off`) :
--     un arret propre (docker stop/restart) vide le WAL, un crash machine
--     pourrait perdre les dernieres millisecondes, pas les archives ;
--   * desactiver full_page_writes (compense par les sauvegardes WORM).
-- Ces parametres sont postmaster : ils s'appliquent au demarrage du serveur
-- final, apres l'execution des scripts d'initialisation.

ALTER SYSTEM SET archive_mode = 'off';
ALTER SYSTEM SET wal_level = 'minimal';
ALTER SYSTEM SET max_wal_senders = 0;
ALTER SYSTEM SET full_page_writes = 'off';
ALTER SYSTEM SET synchronous_commit = 'off';
-- Moins de checkpoints inutiles pendant une rafale de 15 k/s.
ALTER SYSTEM SET checkpoint_timeout = '15min';
ALTER SYSTEM SET max_wal_size = '4GB';
SELECT pg_reload_conf();
