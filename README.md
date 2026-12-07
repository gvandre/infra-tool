# `infra-tools` — CLI Agent-First para Credenciales e Infraestructura

Herramienta en Python (`uv` + `Typer` + `Pydantic`) diseñada para un equipo de **3 personas**, preparada para ser operada tanto por humanos como por **Agentes IA** sin exponer jamás contraseñas ni API keys en texto plano.

## Capacidades actuales
- **Resend Admin (`infra resend`)**: Crear API keys (`sending_access` / `full_access`), guardarlas cifradas en Vaultwarden, compartirlas y revocarlas; listar y verificar dominios.
- **SFTPGo (`infra sftp`)**: Crear usuarios SFTP con contraseñas criptográficas de 32 caracteres, asignar cuotas, rotar claves y deshabilitar cuentas.
- **Stalwart Mail Server (`infra stalwart`)**: Crear cuentas/buzones individuales vía JMAP Management API de Stalwart 0.16+ (`POST /jmap/` con Bearer Token o Basic Auth), listar cuentas, rotar contraseñas, habilitar/deshabilitar acceso y entregar credenciales mediante Vaultwarden + Bitwarden Send.
- **Vaultwarden + Bitwarden Send (`infra send`)**: Guarda credenciales maestras en Colecciones de la Organización (para los 3 miembros internos) y genera enlaces efímeros cifrados E2EE (**Bitwarden Send**, 1–2 vistas, TTL 24–72h y `--pin` opcional) para clientes externos.
- **Notificaciones por Outlook SMTP Relay**: Driver activo por defecto (`MAIL_DRIVER=outlook_smtp` con STARTTLS), con soporte listo para alternar a `MAIL_DRIVER=resend` o `MAIL_DRIVER=none` (modo laboratorio).
- **Historial y Auditoría en PostgreSQL 18 (Docker) / Neon**: Implementa separación estricta de roles (`role_owner`, `role_dev`, `role_app` solo DML y `role_migration` para DDL) lista para pasar de Docker local a Neon PostgreSQL cambiando únicamente `.env`.

---

## Inicio Rápido Local (con `Makefile`)

Puedes consultar todos los comandos disponibles ejecutando `make` o `make help`:

```bash
# Arranque completo (crea .env si falta, instala dependencias, levanta PostgreSQL 18 y verifica estado)
make setup
```

*(Para probar todo el flujo local sin servidor SMTP ni `bw serve` aún conectados, puedes poner `BW_MOCK_MODE=true` y `MAIL_DRIVER=none` en `.env`).*

### Comandos principales del `Makefile`
```bash
make help               # Lista todos los comandos documentados
make install            # Crea .venv e instala infra-tools + dependencias dev
make test               # Ejecuta la suite de pruebas (pytest)
make check              # Verifica compilación Python y ejecuta pytest

make db-up              # Levanta PostgreSQL 18 en Docker y espera healthcheck
make lab-up             # Levanta PostgreSQL 18 + Vaultwarden (:8080) + SFTPGo (:8090 / :2022)
make lab-down           # Detiene los contenedores del laboratorio
make db-shell           # Abre consola psql interactiva en el contenedor local
make db-migrate         # Aplica db/migrations/*.sql usando DIRECT_DATABASE_URL

make status             # Verifica conexión con PostgreSQL, Vaultwarden y SMTP
make status-json        # Estado en formato JSON estructurado para Agentes IA
make deliveries         # Historial de envíos (soporta LIMIT=20 PROVIDER=sftpgo JSON=1)
make audit              # Bitácora de auditoría (soporta LIMIT=25 PROVIDER=resend JSON=1)
```

*(También puedes invocar directamente `docker compose` o `.venv/bin/infra` / `uv run infra` si lo prefieres).*

---

## Ejemplos de Uso del CLI (`infra`)

```bash
# Simular creación de usuario SFTP para un externo (sin mutar estado)
.venv/bin/infra --json --dry-run sftp create-user \
  --username cliente_demo \
  --to cliente@empresa.com \
  --external \
  --quota-mb 1024 \
  --ttl 48h

# Consultar historial de envíos de credenciales
make deliveries

# Consultar bitácora de auditoría administrativa
make audit
```

## Migración de PostgreSQL 18 Local a Neon PostgreSQL
Los scripts en `db/provision/` y `db/migrations/` siguen el estándar de PostgreSQL 16/18 en Neon:
1. Ejecuta `db/provision/01_first_setup.sql` y `db/provision/02_service_accounts.sql` en el endpoint **Direct** como `neondb_owner` (puedes usar `ADMIN_DATABASE_URL=... make db-provision-neon`).
2. Ejecuta `db/migrations/001_init_audit_schema.sql` en el endpoint **Direct** como `role_migration` (`make db-migrate` con `DIRECT_DATABASE_URL` apuntando a Neon Direct).
3. Apunta `DATABASE_URL` en `.env` al endpoint **`-pooler`** de Neon usando `role_app` y `sslmode=require`.
