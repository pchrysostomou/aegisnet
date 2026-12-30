.DEFAULT_GOAL := help
SHELL := /bin/sh

# A target is added by the commit that introduces the thing it operates on, so this file never
# advertises a command that cannot work yet.

COMPOSE ?= docker compose
UV ?= uv
BACKEND := backend

.PHONY: correlate incidents incident test-correlation \
        lab-preflight lab-up lab-traffic lab-capture lab-export lab-sanitize lab-down lab-clean eval-lab test-security \
        test-detectors gen-fixtures eval gen-scenario demo-scenario run-detectors alerts recompute-baselines baselines brief export retention create-user users create-service-token renew-service-token revoke-service-token service-tokens \
        help bootstrap bootstrap-force verify-ignore require-env readable compose-config \
        build up down compose-ps compose-logs compose-down compose-test pin-digests clean \
        backend-install lint format format-check typecheck test test-cov check \
        migrate migrate-status test-db db-roles load-test gen-synthetic demo-ingest batch seed

help: ## Show available targets
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-21s\033[0m %s\n", $$1, $$2}'

## ---------------------------------------------------------------- environment

bootstrap: ## Create .env with random development-only secrets (idempotent, never overwrites)
	python3 infra/scripts/bootstrap_env.py

bootstrap-force: ## Regenerate .env, overwriting the existing file
	python3 infra/scripts/bootstrap_env.py --force

## ---------------------------------------------------------------- backend quality

# These run natively via uv and need no containers, so they work before the stack builds.

backend-install: ## Install the backend's locked dependency set
	@# Deliberately without `--no-build`, which the image builds and CI carry: `uv.lock` has no
	@# argon2-cffi-bindings wheel for an x86_64 macOS Python (Rosetta), so it would refuse there.
	@# The flag guards what ships, and that is built on Linux, where every dependency has a wheel.
	cd $(BACKEND) && $(UV) sync --frozen

# ruff covers the backend and the scripts in tools/ and infra/lab; lint-imports
# enforces the layering contracts in pyproject.toml (ARCHITECTURE §1: domain/ is pure).
# infra/scripts is deliberately not in the list: bootstrap_env.py is standard-library only and
# runs before the backend venv exists, which is the whole point of it.
lint: ## Lint the backend, tools/ and infra/lab, and check the import contracts
	cd $(BACKEND) && $(UV) run ruff check --config pyproject.toml src tests ../tools ../infra/lab
	cd $(BACKEND) && $(UV) run lint-imports

format: ## Reformat the backend, tools/ and infra/lab in place
	cd $(BACKEND) && $(UV) run ruff format --config pyproject.toml src tests ../tools ../infra/lab

format-check: ## Fail if the backend, tools/ or infra/lab is not formatted
	cd $(BACKEND) && $(UV) run ruff format --check --config pyproject.toml src tests ../tools ../infra/lab

typecheck: ## Typecheck the backend
	cd $(BACKEND) && $(UV) run mypy

# The suite is hermetic: it fakes the PostgreSQL and Redis probes and reads the committed
# manifests as data, so it needs no container. ENV=test is what lets the settings object
# accept the placeholder secrets from .env.example.
test: ## Run the backend test suite (unit, detectors, integration, security)
	cd $(BACKEND) && ENV=test $(UV) run pytest

test-cov: ## Run the suite with a coverage report
	cd $(BACKEND) && ENV=test $(UV) run pytest --cov=aegisnet --cov-report=term-missing

check: verify-ignore lint format-check typecheck test ## Every check of the backend that needs no container

## ---------------------------------------------------------------- safety checks

verify-ignore: ## Prove that secrets, captures, and local artefacts cannot be committed
	@fail=0; \
	for path in .env .env.local secret.pem capture.pcap capture.pcapng eve.json \
	            spool/pending.ndjson backend/spool/pending.ndjson \
	            infra/lab/out/eve.json infra/lab/out/suricata.log infra/lab/out/stats.log \
	            app.log logs/suricata.log pgdata/base coverage.xml .coverage \
	            node_modules/x .next/build backend/.pytest_cache/x samples/external/set.zip \
	            samples/assets/home.yml case.md docker-compose.override.yml; do \
		if git check-ignore -q "$$path"; then \
			printf '  ignored      %s\n' "$$path"; \
		else \
			printf '  NOT IGNORED  %s\n' "$$path"; fail=1; \
		fi; \
	done; \
	for path in .env.example README.md Makefile docker-compose.yml \
	            samples/assets/lab-assets.yml docker-compose.override.yml.example; do \
		if git check-ignore -q "$$path"; then \
			printf '  WRONGLY IGNORED  %s\n' "$$path"; fail=1; \
		else \
			printf '  tracked      %s\n' "$$path"; \
		fi; \
	done; \
	if [ "$$fail" -ne 0 ]; then echo "verify-ignore FAILED"; exit 1; fi; \
	echo "verify-ignore OK"

## ---------------------------------------------------------------- compose

# The containers read these under users of their own. Where the umask is strict (027 or 077), git
# keeps them for whoever cloned, and then the database never comes up. The folder above them stays
# closed, so nobody else on the computer gets to them.
readable: ## Let the containers read what they mount from the checkout, whatever the umask was
	@chmod -R a+rX infra/postgres/init samples infra/lab/preflight.py infra/lab/target \
		infra/lab/generators infra/lab/suricata 2>/dev/null || true

require-env: readable ## Fail unless .env exists (Compose interpolation needs it)
	@test -f .env || { \
		echo "error: .env is missing. Run 'make bootstrap' first." >&2; exit 1; }

compose-config: require-env ## Validate every Compose manifest without starting anything
	$(COMPOSE) config --quiet
	$(COMPOSE) -f docker-compose.test.yml config --quiet
	$(COMPOSE) -f $(LAB_COMPOSE) --profile lab config --quiet
	@echo "compose-config OK"

# `make up` takes the base images that are there, so that it also works without a connection.
# This is what fetches their newest patches, and those of PostgreSQL and Redis.
build: require-env ## Fetch the newest patches of every image, and build on them
	$(COMPOSE) pull --ignore-buildable
	$(COMPOSE) build --pull

# The fresh-clone gate from ADR-011: `make bootstrap && make up`. Every service has a
# healthcheck, so --wait returns only once all six report healthy (or fails after the
# timeout, printing which dependency did not come up).
up: require-env ## Build if needed, start the stack and wait until every service is healthy
	@# The database volume is named after the compose project, so it outlives a checkout. Its
	@# roles were created by infra/postgres/init/01_roles.sh on first initialisation and that
	@# script never runs again — so a volume from an earlier .env keeps the *old* passwords, and
	@# the only symptom is `make migrate` failing with "password authentication failed".
	@if docker volume inspect aegisnet_db_data >/dev/null 2>&1; then \
		echo "note: reusing the existing aegisnet_db_data volume."; \
		echo "      Its database roles come from the .env that was in force when it was created."; \
		echo "      If 'make migrate' fails with 'password authentication failed for user"; \
		echo "      \"aegisnet_migrator\"', that is why: run 'make down' to discard the volume,"; \
		echo "      then 'make up' again. 'make down' deletes the ingested data with it."; \
	fi
	@$(COMPOSE) up --build --detach --wait --wait-timeout 240 || { \
		echo "error: not every service came up. 'make compose-ps' says which one did not, and" >&2; \
		echo "       '$(COMPOSE) logs --tail 20 <its name>' why. A mistake in .env is named there." >&2; \
		exit 1; }
	@echo "api:  http://127.0.0.1:8000/healthz  /readyz  /docs"
	@echo "web:  http://127.0.0.1:3000/"
	@$(COMPOSE) exec -T api alembic current 2>/dev/null | grep -q '(head)' || \
		echo "next: make migrate, because the database does not have this version's tables yet"

down: ## Stop the stack and remove the database volume
	$(COMPOSE) down --volumes --remove-orphans

compose-ps: ## Show stack status
	$(COMPOSE) ps

compose-logs: ## Tail stack logs
	$(COMPOSE) logs --tail=200 -f

compose-down: ## Stop the stack, keeping the database volume
	$(COMPOSE) down --remove-orphans

compose-test: ## Run the backend suite inside the hermetic test-runner container
	$(COMPOSE) -f docker-compose.test.yml run --rm --build tests

## ---------------------------------------------------------------- database

# Migrations run inside the api image as the migrator role (env.py reads the migrator
# credentials from .env); the runtime role never holds DDL rights (THREAT_MODEL T-5.3).
migrate: require-env ## Apply every pending migration (alembic upgrade head)
	$(COMPOSE) run --rm api alembic upgrade head

migrate-status: require-env ## Show the revision the database holds and the head this build expects
	$(COMPOSE) run --rm api alembic current
	$(COMPOSE) run --rm api alembic heads

# One file with everything AegisNet has stored: Redis only holds what is on its way, and the images
# come from the checkout. Keep .env beside it. The phones of everybody who signs in with a second
# step are tied to its SECRET_KEY (ADR-040), and a new .env makes a new one. Only you can read the
# file: it holds every account's password hash.
FILE ?= aegisnet.dump
.PHONY: backup restore
backup: require-env ## Write the whole database to one file, while everything runs (FILE=aegisnet.dump)
	@umask 077; $(COMPOSE) exec -T db sh -c 'pg_dump -U "$$POSTGRES_USER" -Fc "$$POSTGRES_DB"' > "$(FILE).part" \
	    && mv "$(FILE).part" "$(FILE)" && echo "wrote $(FILE)" || { rm -f "$(FILE).part"; exit 1; }

# The file is read to its end before anything is dropped, so that a copy that was cut short is
# refused while the database is still there.
restore: require-env ## Replace the database with a file from `make backup` (FILE=aegisnet.dump)
	@test -s "$(FILE)" || { echo "there is no $(FILE): FILE=<a file from make backup> is required"; exit 2; }
	$(COMPOSE) up --detach --wait db
	@$(COMPOSE) exec -T db pg_restore -f /dev/null < "$(FILE)"
	$(COMPOSE) stop web api worker scheduler
	@$(COMPOSE) exec -T db sh -c 'pg_restore -U "$$POSTGRES_USER" -d postgres --clean --if-exists --create --exit-on-error' < "$(FILE)"
	@$(MAKE) --no-print-directory up

# The database suite: migrations, grants and schema/ORM agreement against an ephemeral
# PostgreSQL 16 (docker-compose.test.yml, profile db). Tears down the database and its
# anonymous volume whether the suite passes or fails, and preserves the exit status.
test-db: require-env ## Run the database suite against an ephemeral PostgreSQL 16
	$(COMPOSE) -f docker-compose.test.yml --profile db run --rm --build tests-db; \
	status=$$?; \
	$(COMPOSE) -f docker-compose.test.yml --profile db down --volumes --remove-orphans; \
	exit $$status

## ---------------------------------------------------------------- datasets

# Imports the registered synthetic corpus through the api image (ADR-014). Runs synchronously
# and prints the finished batch; a second run stores zero new events and reports every line as
# a duplicate. MODE=async enqueues it for the worker instead and prints the batch id to poll
# with `make batch ID=<uuid>`.
DATASET ?= synthetic-benign-baseline-01
LABEL ?= demo-run
MODE ?= sync
demo-ingest: require-env ## Ingest the registered synthetic corpus (DATASET=, LABEL=, MODE=sync|async)
	$(COMPOSE) run --rm api python -m aegisnet.cli import-dataset $(DATASET) \
		--source-label $(LABEL) --mode $(MODE)

batch: require-env ## Show an ingest batch by id (ID=<uuid>)
	$(COMPOSE) run --rm api python -m aegisnet.cli batch $(ID)

# Upserts the lab inventory by hostname from samples/assets/$(SEED).yml (ADR-015).
SEED ?= lab-assets
seed: require-env ## Seed the asset inventory (SEED=lab-assets)
	$(COMPOSE) run --rm api python -m aegisnet.cli seed-assets $(SEED)

## ---------------------------------------------------------------- the isolated lab (ADR-021)

# Opt-in and separate from the application stack. Nothing here runs unless a target below
# is invoked, and every service carries the `lab` profile so even `docker compose -f
# infra/lab/docker-compose.lab.yml up` starts nothing without it. The pre-flight checklist
# these targets automate is docs/evaluation.md §7 (L-0 .. L-5).
LAB_COMPOSE := infra/lab/docker-compose.lab.yml
LAB := $(COMPOSE) -f $(LAB_COMPOSE) --profile lab
LAB_CAPTURE := infra/lab/out/eve.json
LAB_EXCERPT := samples/lab/lab-capture-01.ndjson
LAB_LIMIT ?= 500
SCENARIOS ?= benign,auth,sweep,beacon,bulk,dns
HOURS ?= 24

# L-0 is proved from inside a running container, not read off the manifest: `internal: true`
# removes the default route, but the host side of the bridge can still answer. The lab
# disables that (`inhibit_ipv4`, ADR-021); this target confirms it by trying to connect.
lab-preflight: readable ## L-0/L-1: prove the lab network is internal, unreachable from a container, and holds only lab containers
	@$(LAB) up -d --build target >/dev/null
	@echo "L-0 network:"
	@docker network inspect aegisnet_lab --format '  Internal={{.Internal}} Subnet={{range .IPAM.Config}}{{.Subnet}}{{end}} Gateway={{range .IPAM.Config}}{{.Gateway}}{{end}}'
	@echo "L-0 routes and reachability, asked of a running lab container:"
	@$(LAB) exec -T target python /lab/preflight.py
	@echo "L-1 containers attached to aegisnet_lab:"
	@docker network inspect aegisnet_lab --format '{{range .Containers}}  {{.Name}} {{.IPv4Address}}{{"\n"}}{{end}}'

lab-up: readable ## Start the lab target and the Suricata sensor (no traffic yet)
	$(LAB) up -d --build --force-recreate target suricata

lab-traffic: readable ## Generate the shaped lab traffic (SCENARIOS=benign,auth,sweep,beacon,bulk,dns)
	$(LAB) run --rm generator python /lab/generate.py --scenarios $(SCENARIOS)

lab-soak: require-env ## Collect a day of lab traffic so D-005 can be exercised (HOURS=24)
	@# D-005 abstains until an asset has `min_samples` (24) *sampled hours* behind it, so the
	@# constraint is wall-clock, not volume. It really does take a day: run it under `nohup`,
	@# then `make lab-sanitize && make eval-lab`, and read `docs/evaluation.md` §9 before
	@# believing anything it produces — one lab is not a network.
	@# Deliberately no `$$(MAKE)` recursion: GNU make runs such a line even under `-n`, so a
	@# recursive version could not be dry-run without starting the lab.
	@echo "soaking the lab for $(HOURS) hours; D-005 needs 24 sampled hours before it will judge"
	$(LAB) up -d --build --force-recreate target suricata
	@hour=0; \
	  while [ $$hour -lt $(HOURS) ]; do \
	    hour=$$((hour + 1)); \
	    echo "hour $$hour/$(HOURS): $$(date -u +%H:%M:%SZ)"; \
	    $(LAB) run --rm generator python /lab/generate.py --scenarios $(SCENARIOS) \
	      || echo "  traffic run failed; continuing so a day is not lost to one bad hour"; \
	    if [ $$hour -lt $(HOURS) ]; then sleep 3600; fi; \
	  done
	@echo "soak done; exporting"
	$(LAB) stop suricata
	@# Same body as `lab-export`, inline rather than recursive for the reason given above.
	@# Without it `make lab-sanitize` would read a stale `infra/lab/out/eve.json`, or nothing.
	@mkdir -p infra/lab/out
	$(LAB) cp suricata:/capture/eve.json $(LAB_CAPTURE)
	@$(LAB) cp suricata:/capture/suricata.log infra/lab/out/suricata.log 2>/dev/null || true
	@wc -l < $(LAB_CAPTURE) | xargs -I{} echo "captured {} EVE records in $(LAB_CAPTURE)"
	@echo "next: make lab-sanitize, then recompute-baselines and a sweep — see docs/evaluation.md §9"

lab-capture: ## One full run: clean, pre-flight, sensor up, traffic, flush, export — writes infra/lab/out/eve.json
	$(MAKE) lab-clean
	$(MAKE) lab-preflight
	$(MAKE) lab-up
	$(MAKE) lab-traffic
	@sleep 3
	$(LAB) stop suricata
	$(MAKE) lab-export

lab-export: ## Copy this run's EVE output out of the sensor's volume onto the operator's disk
	@mkdir -p infra/lab/out
	$(LAB) cp suricata:/capture/eve.json $(LAB_CAPTURE)
	@$(LAB) cp suricata:/capture/suricata.log infra/lab/out/suricata.log 2>/dev/null || true
	@wc -l < $(LAB_CAPTURE) | xargs -I{} echo "captured {} EVE records in $(LAB_CAPTURE)"

lab-sanitize: ## L-5: sanitise the capture into samples/lab/ and register it (LAB_LIMIT=500, enough for one default run)
	python3 tools/sanitize_eve.py --limit $(LAB_LIMIT)
	python3 tools/sanitize_eve.py --check

lab-down: ## Stop the lab and remove its network (the capture volume survives)
	$(LAB) down --remove-orphans

lab-clean: ## Remove the lab, its capture volume and any exported capture; samples/lab/ is kept
	$(LAB) down --volumes --remove-orphans
	rm -f infra/lab/out/eve.json infra/lab/out/suricata.log infra/lab/out/stats.log

eval-lab: require-env ## T3 qualitative run: ingest the sanitised lab capture and sweep it (needs `make up`)
	$(COMPOSE) run --rm api python -m aegisnet.cli seed-assets lab-capture
	$(COMPOSE) run --rm api python -m aegisnet.cli import-dataset lab-capture-01 --source-label lab-suricata
	@# The window comes from the capture's own manifest, so the sweep covers exactly the
	@# hour the lab ran. Kept in a shell variable rather than a file: nothing here needs to
	@# write to a fixed path outside the repository.
	@window=$$(python3 -c "import json; w=json.load(open('samples/lab/lab-capture-01.manifest.json'))['sweep_window']; print(w['from'], w['to'])"); \
	  set -- $$window && \
	  echo "sweeping $$1 .. $$2" && \
	  $(COMPOSE) run --rm api python -m aegisnet.cli run-detectors --from $$1 --to $$2
	$(COMPOSE) run --rm api python -m aegisnet.cli alerts --limit 20

test-security: ## Run the security-marked tests (compose policy, payload limits, RBAC, the lab)
	cd $(BACKEND) && ENV=test $(UV) run pytest -m security

## ---------------------------------------------------------------- users and tokens

# Users and ingest service tokens are created through the api image (ADR-016).
# The password never appears in argv: it is prompted without echo on a terminal, or read
# from a pipe (`printf '%s\n' "$PW" | make create-user EMAIL=... ROLE=admin`). A service
# token is printed exactly once and stored only as a sha256 hash.
ROLE ?= analyst
TTL_DAYS ?= 90
# What cases call somebody. Taken from the command line alone: WSL sets a NAME of its own.
CALLED = $(if $(filter command,$(firstword $(origin NAME))),--display-name "$(NAME)")
# The question goes to the standard error. In the pipe it would be the password. Compose starts
# after the answer, because what it prints covers the question.
NEW_USER = $(COMPOSE) run --rm -T api python -m aegisnet.cli create-user $(EMAIL) \
	--role $(ROLE) $(CALLED) --password-stdin
create-user: require-env ## Create a user (EMAIL=, ROLE=admin|analyst|viewer, NAME=); password from stdin
	@test -n "$(EMAIL)" || { echo "EMAIL=<address> is required"; exit 2; }
	@if [ -t 0 ]; then \
	    printf 'Password for $(EMAIL) (not echoed): ' >&2; \
	    stty -echo; read -r pw; stty echo; printf '\n' >&2; \
	    printf '%s\n' "$$pw" | $(NEW_USER); \
	else $(NEW_USER); fi

# ROLE has a default above, for a new account. Here it counts only when somebody gave one.
.PHONY: change-user unlock-user
change-user: require-env ## Another role or name, or close or reopen an account (EMAIL=, ROLE=, NAME=, ACTIVE=yes|no)
	@test -n "$(EMAIL)" || { echo "EMAIL=<address> is required"; exit 2; }
	$(COMPOSE) run --rm -T api python -m aegisnet.cli change-user "$(EMAIL)" \
	    $(if $(filter-out file,$(origin ROLE)),--role $(ROLE)) $(CALLED) \
	    $(if $(ACTIVE),--active $(ACTIVE))

unlock-user: require-env ## Clear an account lock and record the operator action (EMAIL=)
	@test -n "$(EMAIL)" || { echo "EMAIL=<address> is required"; exit 2; }
	$(COMPOSE) run --rm -T api python -m aegisnet.cli unlock-user "$(EMAIL)"

# The code is printed once, for you to hand over by a channel you trust. The person types it at
# /reset and chooses the password, so you never learn it (ADR-040).
TTL_MINUTES ?= 60
.PHONY: reset-password reset-mfa
reset-password: require-env ## One-time code for a new password (EMAIL=, TTL_MINUTES=60); printed once
	@test -n "$(EMAIL)" || { echo "EMAIL=<address> is required"; exit 2; }
	$(COMPOSE) run --rm -T api python -m aegisnet.cli reset-password "$(EMAIL)" --ttl-minutes $(TTL_MINUTES)

reset-mfa: require-env ## Turn two-step sign-in off for somebody who lost their phone (EMAIL=)
	@test -n "$(EMAIL)" || { echo "EMAIL=<address> is required"; exit 2; }
	$(COMPOSE) run --rm -T api python -m aegisnet.cli reset-mfa "$(EMAIL)"

users: require-env ## List users (never hashes)
	$(COMPOSE) run --rm -T api python -m aegisnet.cli users

create-service-token: require-env ## Mint an ingest service token (NAME=, TTL_DAYS=90); printed once
	@test -n "$(NAME)" || { echo "NAME=<label> is required"; exit 2; }
	$(COMPOSE) run --rm -T api python -m aegisnet.cli create-service-token $(NAME) --ttl-days $(TTL_DAYS)

renew-service-token: require-env ## A new secret for a token, the old one ends (NAME=, TTL_DAYS=90)
	@test -n "$(NAME)" || { echo "NAME=<label> is required"; exit 2; }
	$(COMPOSE) run --rm -T api python -m aegisnet.cli renew-service-token $(NAME) --ttl-days $(TTL_DAYS)

revoke-service-token: require-env ## Revoke a service token (ID=<uuid>)
	$(COMPOSE) run --rm -T api python -m aegisnet.cli revoke-service-token $(ID)

service-tokens: require-env ## List service tokens (never hashes)
	$(COMPOSE) run --rm -T api python -m aegisnet.cli service-tokens

## ---------------------------------------------------------------- detection

# The detector suite alone: bounds, severity, every rule and every labelled fixture
# (docs/detection-rules.md, ADR-017). Part of the hermetic suite too.
test-detectors: ## Run the detector suite (rules, severity, labelled fixtures)
	cd $(BACKEND) && ENV=test $(UV) run pytest tests/detectors

# A detection sweep over an interval of at most 24 hours (ADR-018). MODE=async hands it
# to the worker and prints the message id; sync runs it in the api image and prints one
# run per rule, exiting 1 if any rule raised.
FROM ?= 2026-09-01T00:00:00Z
TO ?= 2026-09-01T02:00:00Z
run-detectors: require-env ## Run every detection rule over [FROM, TO) (MODE=sync|async)
	$(COMPOSE) run --rm api python -m aegisnet.cli run-detectors --from $(FROM) --to $(TO) --mode $(MODE)

# The baseline job behind D-005 (ADR-019): one asset_baselines row per asset with outbound
# history in the last WINDOW_DAYS. The scheduler also runs it nightly (ADR-020).
WINDOW_DAYS ?= 7
recompute-baselines: require-env ## Summarise each asset's outbound history into asset_baselines (WINDOW_DAYS=7, MODE=sync|async)
	$(COMPOSE) run --rm api python -m aegisnet.cli recompute-baselines --window-days $(WINDOW_DAYS) --mode $(MODE)

gen-scenario: ## Regenerate samples/scenarios/multi-stage-01 from its fixed seed
	python3 tools/gen_demo_scenario.py
	@echo "update the sha256 in samples/registry.yml, then run: make eval"

demo-scenario: require-env ## The multi-stage scenario end to end: one host, four rules, one escalated case
	@# In the order an operator would do it: the assets exist, a week of history teaches D-005
	@# what normal is, the attack hour is swept, and correlation turns the findings into cases.
	$(COMPOSE) run --rm api python -m aegisnet.cli seed-assets demo-scenario
	$(COMPOSE) run --rm api python -m aegisnet.cli import-dataset demo-scenario-multi-stage-01 \
	  --source-label demo-scenario
	$(COMPOSE) run --rm api python -m aegisnet.cli import-dataset demo-scenario-zeek-conn --source-label demo-zeek
	@window=$$(python3 -c "import json; m=json.load(open('samples/scenarios/multi-stage-01.manifest.json')); w=m['sweep_window']; print(m['baseline_until'], w['from'], w['to'])"); \
	  set -- $$window && \
	  echo "baselines as of $$1; sweeping $$2 .. $$3" && \
	  $(COMPOSE) run --rm api python -m aegisnet.cli recompute-baselines --until $$1 && \
	  $(COMPOSE) run --rm api python -m aegisnet.cli run-detectors --from $$2 --to $$3 && \
	  $(COMPOSE) run --rm api python -m aegisnet.cli correlate --from $$2 --to $$3
	$(COMPOSE) run --rm api python -m aegisnet.cli incidents

correlate: require-env ## Group uncorrelated alerts into incidents (FROM=... TO=...)
	$(COMPOSE) run --rm api python -m aegisnet.cli correlate --from $(FROM) --to $(TO)

incidents: require-env ## List incidents, newest first (OPEN=1 hides closed cases)
	$(COMPOSE) run --rm api python -m aegisnet.cli incidents $(if $(OPEN),--open,)

brief: require-env ## Ask for an investigation brief on one case (REF=AEG-YYYY-0001)
	@# Off unless BRIEF_ENABLED and a key are set. Without them a case of the demonstration gets
	@# the committed sample, clearly labelled, and a case of your own network gets nothing.
	$(COMPOSE) run --rm api python -m aegisnet.cli brief $(REF)

incident: require-env ## Show one incident by case number or id (REF=AEG-YYYY-0001)
	$(COMPOSE) run --rm api python -m aegisnet.cli incident $(REF)

load-test: require-env ## Drive the running stack's rate limits under concurrency
	@# Opt-in and never part of `make test`: it spends real budgets against the real Redis the
	@# stack is using, and cleans them up afterwards. Needs `make up` first (it joins that
	@# stack's network) and the two e2e credentials the browser suite uses. Without the optional
	@# AEGISNET_LOAD_INGEST_TOKEN the two ingest-limit tests skip and the other five still run:
	@# `make create-service-token NAME=load-probe` mints one.
	@test -n "$$AEGISNET_E2E_ANALYST" || { echo "set AEGISNET_E2E_ANALYST and AEGISNET_E2E_ANALYST_PASSWORD"; exit 1; }
	@test -n "$$AEGISNET_LOAD_INGEST_TOKEN" || echo "note: AEGISNET_LOAD_INGEST_TOKEN unset; the two ingest limit tests will skip"
	$(COMPOSE) -f docker-compose.test.yml --profile load run --rm loadtests

db-roles: require-env ## Create any role a running database predates (restarts db; keeps data)
	@# `infra/postgres/init/01_roles.sh` runs only when PostgreSQL initialises an empty data
	@# directory, so a deployment that predates a new role never gets one. The script is
	@# idempotent, so re-running it is the documented upgrade step (ADR-033). `up -d db` first,
	@# so the container has the new variable; it is recreated against the same volume, so no
	@# data moves.
	$(COMPOSE) up -d db
	$(COMPOSE) exec db /docker-entrypoint-initdb.d/01_roles.sh

retention: require-env ## Show what the retention policy would remove (APPLY=1 removes it)
	@# A dry run unless APPLY=1, and even then only when RETENTION_ENABLED=true in .env:
	@# this is the one command here that destroys something (ADR-033).
	$(COMPOSE) run --rm api python -m aegisnet.cli retention $(if $(APPLY),--apply,)

export: require-env ## Write one case out as Markdown (REF=AEG-YYYY-0001, > case.md)
	@# Deterministic: the same records give the same bytes, so two exports can be diffed.
	@# `@`-prefixed because the docs teach `make export REF=… > case.md`, and make echoes an
	@# unprefixed recipe line to *stdout*, which would put the docker command in the Markdown.
	@$(COMPOSE) run --rm --no-TTY api python -m aegisnet.cli export $(REF)

test-correlation: ## The correlation and incident suites: the grouping policy, the workflow, the API
	cd $(BACKEND) && ENV=test $(UV) run pytest tests/unit/test_correlation_domain.py \
	  tests/unit/test_correlation_service.py tests/unit/test_incident_service.py \
	  tests/integration/test_incident_routes.py

baselines: require-env ## List the stored baselines
	$(COMPOSE) run --rm api python -m aegisnet.cli baselines

LIMIT ?= 20
alerts: require-env ## List alerts, newest first (LIMIT=20)
	$(COMPOSE) run --rm api python -m aegisnet.cli alerts --limit $(LIMIT)

# Regenerates the labelled T1 fixtures from tools/gen_labelled_fixtures.py. A test fails
# until the regenerated files are committed, so a case change is always reviewable.
gen-fixtures: ## Regenerate backend/tests/fixtures/labelled from the case definitions
	python3 tools/gen_labelled_fixtures.py

# T1 = the labelled cases, T2 = the benign synthetic corpus; rewrites the marked block in
# docs/evaluation.md §8. A test pins that block, so run this after touching a rule. The
# command takes no paths: it finds the checkout above its working directory.
eval: ## Score the rules (T1/T2) and correlation on the scenario; refresh docs/evaluation.md §8
	cd $(BACKEND) && $(UV) run python -m aegisnet.cli eval-detectors
	cd $(BACKEND) && $(UV) run python -m aegisnet.cli eval-correlation

# Regenerates the committed synthetic corpus byte-for-byte (seeded). After changing the
# generator, run this, then update sha256 in samples/registry.yml; the integration suite
# fails until the checksum matches. Commit the new corpus before `make eval`: §8 publishes the
# commit its numbers were measured at, and the harness refuses bytes that are not at one.
gen-synthetic: ## Regenerate samples/synthetic/benign-baseline-01 from its fixed seed
	python3 tools/gen_synthetic_eve.py --seed 20260905 --events 2000

# Images are pinned by tag, not digest (THREAT_MODEL.md R-10). This prints the digests
# for anyone who decides otherwise; it does not edit any file.
pin-digests: ## Print manifest-list digests for the pinned base images
	@for image in postgres:16-alpine redis:7-alpine python:3.12-slim-bookworm node:22-alpine \
	              ghcr.io/astral-sh/uv:python3.12-bookworm-slim; do \
		digest=$$(docker buildx imagetools inspect "$$image" --format '{{.Manifest.Digest}}' 2>/dev/null); \
		printf '%-52s %s\n' "$$image" "$${digest:-(unavailable)}"; \
	done

clean: ## Remove the tools' caches, coverage reports and the dashboard's local build
	@for dir in . $(BACKEND); do \
		(cd "$$dir" && rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage coverage.xml htmlcov); \
	done
	rm -rf frontend/.next frontend/tsconfig.tsbuildinfo frontend/test-results frontend/playwright-report
	find . \( -name .git -o -name .venv -o -name node_modules \) -prune -o \
		-name __pycache__ -type d -prune -exec rm -rf {} +
