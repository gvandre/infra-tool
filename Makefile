SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help
MAKEFLAGS += --no-print-directory

# ==============================================================================
# Configuración de Herramientas y Variables
# ==============================================================================
PYTHON         ?= python3
VENV           ?= .venv
BIN            := $(VENV)/bin
PIP            := $(BIN)/pip
PYTEST         := $(BIN)/pytest
INFRA          := $(BIN)/infra
DOCKER_COMPOSE ?= docker compose

# Parámetros dinámicos opcionales (ej. make audit LIMIT=50 JSON=1)
JSON           ?= 0
DRY_RUN        ?= 0
AGENT          ?= 0
LIMIT          ?= 25
PROVIDER       ?=
SERVICE        ?=
GCP_PROJECT    ?=
DB_ROLE        ?= role_app
BW_HOST        ?= 127.0.0.1
BW_PORT        ?= 8087

CLI_FLAGS      := $(if $(filter 1 true yes,$(JSON)),--json,) \
                  $(if $(filter 1 true yes,$(DRY_RUN)),--dry-run,) \
                  $(if $(filter 1 true yes,$(AGENT)),--agent,)

.PHONY: help env venv install setup test check clean \
        db-up db-down lab-up lab-down lab-reset ps logs \
        db-shell db-migrate db-provision-neon \
        status status-json deliveries audit bw-serve deploy-vaultwarden \
        wasabi-users gcp-sas gcp-roles

##@ Entorno y Desarrollo

help: ## Muestra esta ayuda con todos los comandos disponibles
	@awk 'BEGIN {FS = ":.*## "; printf "\n\033[1minfra-tools — Makefile Operativo\033[0m\n\n\033[1mUso:\033[0m\n  make \033[36m<target>\033[0m [VARIABLE=valor]\n"} \
		/^[a-zA-Z0-9_-]+:.*## / { printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2 } \
		/^##@ / { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)
	@printf "\n"

env: ## Crea .env a partir de .env.example si aún no existe (sin sobrescribir)
	@if [ ! -f .env ]; then \
		cp .env.example .env; \
		echo "Archivo .env creado desde .env.example."; \
	else \
		echo "Archivo .env ya existe (no se modificó)."; \
	fi

venv: ## Crea el entorno virtual en .venv si no existe
	@if [ ! -x "$(BIN)/python" ]; then \
		echo "Creando entorno virtual en $(VENV)..."; \
		$(PYTHON) -m venv $(VENV); \
	fi

install: venv ## Instala infra-tools en modo editable junto con dependencias dev
	@if command -v uv >/dev/null 2>&1 && [ "${USE_UV:-0}" = "1" ]; then \
		uv pip install --python "$(BIN)/python" -e ".[dev]"; \
	else \
		$(PIP) install -e ".[dev]"; \
	fi

setup: env install db-up status ## Flujo completo de arranque local (env + install + db-up + status)

test: ## Ejecuta la suite de pruebas automatizadas con pytest
	$(PYTEST) -v

check: ## Verifica compilación Python (src/ y tests/) y ejecuta pytest
	$(BIN)/python -m compileall -q src tests
	$(PYTEST) -v

clean: ## Elimina cachés y artefactos temporales de Python y pytest
	rm -rf build dist .pytest_cache src/*.egg-info
	find src tests -type d -name "__pycache__" -exec rm -rf {} +

##@ Docker y Laboratorio Local

db-up: ## Levanta PostgreSQL 18 en Docker y espera a que esté saludable
	$(DOCKER_COMPOSE) up -d postgres
	@printf "Esperando a que PostgreSQL 18 esté saludable..."
	@for i in $$(seq 1 30); do \
		if [ "$$(docker inspect -f '{{.State.Health.Status}}' infra-tools-pg18 2>/dev/null || true)" = "healthy" ]; then \
			printf " listo.\n"; \
			exit 0; \
		fi; \
		printf "."; \
		sleep 1; \
	done; \
	printf "\nError: PostgreSQL 18 no alcanzó estado healthy a tiempo.\n"; \
	$(DOCKER_COMPOSE) logs --tail=30 postgres; \
	exit 1

db-down: ## Detiene el contenedor PostgreSQL 18 conservando sus datos
	$(DOCKER_COMPOSE) stop postgres

lab-up: db-up ## Levanta el laboratorio completo (PostgreSQL 18 + Vaultwarden + SFTPGo)
	$(DOCKER_COMPOSE) --profile lab up -d

lab-down: ## Detiene los contenedores de todos los perfiles sin borrar volúmenes
	$(DOCKER_COMPOSE) --profile lab down

lab-reset: ## Destruye contenedores y volúmenes locales para re-inicializar desde cero
	$(DOCKER_COMPOSE) --profile lab down -v

ps: ## Muestra el estado de los contenedores Docker del proyecto
	$(DOCKER_COMPOSE) --profile lab ps

logs: ## Sigue los logs en vivo (opcional: make logs SERVICE=postgres)
	$(DOCKER_COMPOSE) --profile lab logs -f --tail=100 $(SERVICE)

##@ Base de Datos y Migraciones (PostgreSQL 18 / Neon)

db-shell: ## Abre sesión interactiva psql local (opcional: DB_ROLE=infra_admin)
	@set -a; [ -f .env ] && . ./.env; set +a; \
	$(DOCKER_COMPOSE) exec postgres psql -U "$(DB_ROLE)" -d "$${DB_NAME:-infra_tools}"

db-migrate: ## Aplica db/migrations/*.sql usando DIRECT_DATABASE_URL (role_migration)
	@set -a; [ -f .env ] && . ./.env; set +a; \
	if [ -z "$${DIRECT_DATABASE_URL:-}" ]; then \
		echo "Error: Define DIRECT_DATABASE_URL en .env o en el entorno."; \
		exit 1; \
	fi; \
	for sql_file in db/migrations/*.sql; do \
		echo "==> Aplicando $$sql_file ..."; \
		if command -v psql >/dev/null 2>&1; then \
			psql "$$DIRECT_DATABASE_URL" -v ON_ERROR_STOP=1 -f "$$sql_file"; \
		else \
			docker run --rm -i --network host -e DIRECT_DATABASE_URL postgres:18-alpine \
				sh -c 'psql "$$DIRECT_DATABASE_URL" -v ON_ERROR_STOP=1' < "$$sql_file"; \
		fi; \
	done

db-provision-neon: ## Aprovisiona roles en Neon Direct (requiere ADMIN_DATABASE_URL, DB_PASSWORD y DB_MIGRATION_PASSWORD)
	@set -a; [ -f .env ] && . ./.env; set +a; \
	if [ -z "$${ADMIN_DATABASE_URL:-}" ] || [ -z "$${DB_PASSWORD:-}" ] || [ -z "$${DB_MIGRATION_PASSWORD:-}" ]; then \
		echo "Error: Define ADMIN_DATABASE_URL (endpoint Direct como neondb_owner), DB_PASSWORD y DB_MIGRATION_PASSWORD."; \
		exit 1; \
	fi; \
	echo "==> Ejecutando db/provision/01_first_setup.sql ..."; \
	if command -v psql >/dev/null 2>&1; then \
		psql "$$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/provision/01_first_setup.sql; \
		echo "==> Ejecutando db/provision/02_service_accounts.sql ..."; \
		psql "$$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 \
			-v app_password="$$DB_PASSWORD" \
			-v migration_password="$$DB_MIGRATION_PASSWORD" \
			-f db/provision/02_service_accounts.sql; \
	else \
		docker run --rm -i --network host -e ADMIN_DATABASE_URL postgres:18-alpine \
			sh -c 'psql "$$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1' < db/provision/01_first_setup.sql; \
		echo "==> Ejecutando db/provision/02_service_accounts.sql ..."; \
		docker run --rm -i --network host -e ADMIN_DATABASE_URL -e DB_PASSWORD -e DB_MIGRATION_PASSWORD postgres:18-alpine \
			sh -c 'psql "$$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -v app_password="$$DB_PASSWORD" -v migration_password="$$DB_MIGRATION_PASSWORD"' \
			< db/provision/02_service_accounts.sql; \
	fi

##@ Operación CLI (Zero-Secret Context)

status: ## Verifica conexión a PostgreSQL, Vaultwarden (bw serve) y driver SMTP
	@$(INFRA) $(CLI_FLAGS) status

status-json: ## Verifica el estado del sistema en formato JSON para agentes IA
	@$(INFRA) --json --agent status

deliveries: ## Consulta historial de envíos (opcional: LIMIT=20 PROVIDER=sftpgo JSON=1)
	@$(INFRA) $(CLI_FLAGS) deliveries list --limit $(LIMIT) $(if $(PROVIDER),--provider $(PROVIDER),)

audit: ## Consulta bitácora de auditoría (opcional: LIMIT=25 PROVIDER=resend JSON=1)
	@$(INFRA) $(CLI_FLAGS) audit list --limit $(LIMIT) $(if $(PROVIDER),--provider $(PROVIDER),)

wasabi-users: ## Lista usuarios IAM en Wasabi (soporta JSON=1)
	@$(INFRA) $(CLI_FLAGS) wasabi list-users

gcp-sas: ## Lista Service Accounts en GCP (opcional: GCP_PROJECT=mi-proyecto JSON=1)
	@$(INFRA) $(CLI_FLAGS) gcp list-sas $(if $(GCP_PROJECT),--project $(GCP_PROJECT),)

gcp-roles: ## Lista roles IAM del proyecto GCP (opcional: GCP_PROJECT=mi-proyecto JSON=1)
	@$(INFRA) $(CLI_FLAGS) gcp list-roles $(if $(GCP_PROJECT),--project $(GCP_PROJECT),)

bw-serve: ## Inicia `bw serve` en localhost (requiere sesión activa en BW_SESSION)
	@if ! command -v bw >/dev/null 2>&1; then \
		echo "Error: Bitwarden CLI ('bw') no está instalado en PATH."; \
		exit 1; \
	fi
	@if [ -z "$${BW_SESSION:-}" ]; then \
		echo "Error: BW_SESSION no está definida. Ejecuta antes: export BW_SESSION=\"$$(bw unlock --raw)\""; \
		exit 1; \
	fi
	bw serve --hostname $(BW_HOST) --port $(BW_PORT)

deploy-vaultwarden: ## Despliega Vaultwarden en Fly.io usando deploy/vaultwarden/fly.toml
	fly deploy --config deploy/vaultwarden/fly.toml
