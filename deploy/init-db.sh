#!/bin/sh
# Called only by the PostgreSQL image on a fresh data directory.
# Use psql variables (quoted as SQL literals), not shell string interpolation.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv migrator_password SIF_MIGRATOR_PASSWORD
\getenv runtime_password SIF_RUNTIME_PASSWORD
CREATE ROLE sif_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'migrator_password';
CREATE ROLE sif_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'runtime_password';
ALTER DATABASE sif_db OWNER TO sif_migrator;
REVOKE ALL ON DATABASE sif_db FROM PUBLIC;
GRANT CONNECT ON DATABASE sif_db TO sif_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO sif_app;
SQL
