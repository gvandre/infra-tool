#!/bin/sh
set -eu

echo "[infra-tools] Ejecutando 01_first_setup.sql (roles base)..."
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -f /opt/infra-db/provision/01_first_setup.sql

echo "[infra-tools] Ejecutando 02_service_accounts.sql (role_app y role_migration)..."
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_password="$APP_DB_PASSWORD" \
  -v migration_password="$MIGRATION_DB_PASSWORD" \
  -f /opt/infra-db/provision/02_service_accounts.sql

echo "[infra-tools] Ejecutando 001_init_audit_schema.sql como role_migration..."
PGPASSWORD="$MIGRATION_DB_PASSWORD" psql -v ON_ERROR_STOP=1 \
  --username "role_migration" --dbname "$POSTGRES_DB" \
  -f /opt/infra-db/migrations/001_init_audit_schema.sql

echo "[infra-tools] PostgreSQL 18 inicializado correctamente."
