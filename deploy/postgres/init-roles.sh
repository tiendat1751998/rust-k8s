#!/usr/bin/env bash
set -euo pipefail

: "${MIGRATOR_PASSWORD:?MIGRATOR_PASSWORD must be set and non-empty}"
: "${APP_USER_PASSWORD:?APP_USER_PASSWORD must be set and non-empty}"

if [[ "$MIGRATOR_PASSWORD" == "$APP_USER_PASSWORD" ]]; then
  echo "ERROR: MIGRATOR_PASSWORD and APP_USER_PASSWORD must be distinct for role separation" >&2
  exit 1
fi

POSTGRES_USER="${POSTGRES_USER:-postgres}"
POSTGRES_DB="${POSTGRES_DB:-k8sagents}"

psql -v ON_ERROR_STOP=1 -q \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  -v migrator_pw="$MIGRATOR_PASSWORD" \
  -v app_pw="$APP_USER_PASSWORD" <<'SQL'
SELECT CASE
  WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'k8sagents_migrator') THEN
    format(
      'ALTER ROLE k8sagents_migrator WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
      :'migrator_pw'
    )
  ELSE
    format(
      'CREATE ROLE k8sagents_migrator WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
      :'migrator_pw'
    )
END
\gexec

SELECT CASE
  WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    format(
      'ALTER ROLE app_user WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
      :'app_pw'
    )
  ELSE
    format(
      'CREATE ROLE app_user WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
      :'app_pw'
    )
END
\gexec

SELECT format('ALTER DATABASE %I OWNER TO k8sagents_migrator', current_database())
\gexec

SELECT format('GRANT ALL PRIVILEGES ON DATABASE %I TO k8sagents_migrator', current_database())
\gexec

ALTER SCHEMA public OWNER TO k8sagents_migrator;
GRANT ALL ON SCHEMA public TO k8sagents_migrator;

SELECT format('GRANT CONNECT ON DATABASE %I TO app_user', current_database())
\gexec

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO app_user;
SQL
