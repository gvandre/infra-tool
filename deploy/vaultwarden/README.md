# Vaultwarden Autogestionado en Fly.io (Equipo de 3 personas)

## 1. Despliegue inicial en Fly.io

```bash
cd deploy/vaultwarden
fly apps create infra-vaultwarden-team
fly volumes create vaultwarden_data --region iad --size 1

# Configurar secretos (DOMAIN, ADMIN_TOKEN y Outlook SMTP Relay)
fly secrets set \
  DOMAIN="https://vault.tudominio.com" \
  SMTP_FROM="infra@tudominio.com" \
  SMTP_USERNAME="infra@tudominio.com" \
  SMTP_PASSWORD="<password_smtp_outlook>" \
  ADMIN_TOKEN="$(docker run --rm vaultwarden/server /vaultwarden hash --preset owasp)"

fly deploy
```

## 2. Organización y Colecciones recomendadas
1. Entra a `/admin`, invita a los **3 miembros del equipo** y verifica que `SIGNUPS_ALLOWED=false` esté activo.
2. Crea una **Organización** (ej. `Infra Team`) con dos colecciones base:
   - `Clientes - SFTPGo` → copia su ID en `BW_COLLECTION_SFTPGO_ID`
   - `Infra - Resend` → copia su ID en `BW_COLLECTION_RESEND_ID`

## 3. Conectar el CLI local (`bw serve`)
Cada miembro del equipo (o cuenta operativa en máquina segura) inicia sesión una sola vez con el CLI oficial `@bitwarden/cli`:

```bash
bw config server https://vault.tudominio.com
export BW_SESSION="$(bw login --raw)"   # o `bw unlock --raw`
bw serve --hostname 127.0.0.1 --port 8087
```

Con `bw serve` escuchando en `127.0.0.1:8087`, el CLI `infra` cifra y crea ítems y enlaces **Bitwarden Send** sin exponer contraseñas en consola ni al agente IA.
