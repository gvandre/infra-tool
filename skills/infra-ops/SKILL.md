---
name: infra-ops
description: >-
  Operación segura del CLI `infra` para administrar API keys y dominios de Resend,
  usuarios de SFTPGo, envíos cifrados de credenciales mediante Vaultwarden (Bitwarden Send +
  Outlook SMTP Relay) y consulta/revocación del historial en PostgreSQL. Úsalo siempre que
  el usuario pida crear accesos SFTP, rotar contraseñas, crear/revocar API keys de Resend,
  enviar credenciales a internos o clientes externos, o consultar el historial de envíos.
---

# Guía Operativa para Agentes: `infra-tools`

## 1. Reglas Estrictas de Seguridad (Zero-Secret Context)

1. **Nunca pidas ni imprimas secretos en texto plano:** No solicites contraseñas ni API keys en el chat ni intentes leerlas desde Vaultwarden con comandos crudos (`bw get password`). Usa siempre `.venv/bin/infra ...` que genera, guarda y envía enlaces cifrados sin mostrar secretos en `stdout`.
2. **Usa siempre `--json` y `--agent`:**
   ```bash
   .venv/bin/infra --json --agent <grupo> <comando> [opciones]
   ```
3. **Simula con `--dry-run` antes de mutaciones críticas:** Antes de revocar API keys, deshabilitar usuarios SFTP o rotar contraseñas en producción, ejecuta primero con `--dry-run` y confirma con el operador si hay ambigüedad.

---

## 2. Flujos Principales

### Verificar estado de infraestructura local / remota
```bash
make status-json
# equivalente a: .venv/bin/infra --json --agent status
```
*(Si PostgreSQL local está apagado, puedes levantarlo con `make db-up` o ejecutar pruebas con `make check`).*

### Crear acceso SFTPGo y enviarlo a un cliente externo
```bash
.venv/bin/infra --json --agent sftp create-user \
  --username cliente_acme \
  --to contacto@acme.com \
  --external \
  --quota-mb 2048 \
  --ttl 48h \
  --max-views 2
```
*(Agrega `--pin` si el usuario pide protección adicional de doble canal; el PIN queda guardado en las notas del ítem en Vaultwarden).*

### Rotar contraseña de SFTPGo o deshabilitar acceso
```bash
.venv/bin/infra --json --agent sftp rotate-password --username cliente_acme --to contacto@acme.com --external
.venv/bin/infra --json --agent sftp disable-user --username cliente_acme
```

### Administrar cuentas en Stalwart Mail Server
```bash
# Listar cuentas registradas
.venv/bin/infra --json --agent stalwart list-users

# Crear cuenta/buzón con contraseña de 32 chars, guardarla en Vaultwarden y enviar Send
.venv/bin/infra --json --agent stalwart create-user \
  --username soporte \
  --email soporte@tudominio.com \
  --to usuario@tudominio.com \
  --internal \
  --quota-mb 2048

# Rotar contraseña, deshabilitar o habilitar acceso
.venv/bin/infra --json --agent stalwart rotate-password --username soporte --to usuario@tudominio.com --internal
.venv/bin/infra --json --agent stalwart disable-user --username soporte
.venv/bin/infra --json --agent stalwart enable-user --username soporte
```

### Administrar Resend (API Keys y Dominios)
```bash
# Listar API keys o dominios
.venv/bin/infra --json --agent resend keys list
.venv/bin/infra --json --agent resend domains list

# Crear API key de envío, guardarla en Vaultwarden y avisar al equipo interno
.venv/bin/infra --json --agent resend keys create \
  --name backend-facturacion-prod \
  --permission sending_access \
  --to dev@tudominio.com \
  --internal

# Revocar una API key comprometida o en desuso
.venv/bin/infra --json --agent resend keys revoke --id <key_id>
```

### Compartir una credencial ya guardada en Vaultwarden
```bash
.venv/bin/infra --json --agent send from-vault \
  --item-id <vault_item_id> \
  --to proveedor@externo.com \
  --external \
  --ttl 24h
```

### Consultar historial de envíos y revocar enlaces activos
```bash
# Ver últimos envíos o filtrar por destinatario / proveedor
.venv/bin/infra --json --agent deliveries list --limit 20
.venv/bin/infra --json --agent deliveries list --provider sftpgo --active-only

# Revocar de inmediato un Bitwarden Send antes de que expire
.venv/bin/infra --json --agent deliveries revoke <delivery_uuid> --reason "Correo destinatario corregido"

# Consultar auditoría general de operaciones
.venv/bin/infra --json --agent audit list --limit 25
```
