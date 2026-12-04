# RVAS Project 2 — SOC Monitoring, Neo4j Knowledge Graph and GraphRAG

This Phase 2 extension adds a SOC service to the existing Residence Visitor Access System (RVAS) microservices application.

## Architecture

- **API Gateway (8080):** forwards completed request outcomes to the SOC event collector and exposes the protected `/api/soc/*` endpoints to `SECURITY` and `ADMIN` users.
- **User, Visitor and Access services (4001–4003):** their proxied request outcomes become events with the originating service name.
- **SOC Service (4004, internal):** stores events and alerts as JSON Lines files, evaluates eleven detection rules, exposes the SOC dashboard API, runs service health checks and retrieves graph evidence.
- **Neo4j (7474/7687):** stores event/alert/security entities and relationships.
- **Web application (3000):** the SOC Console is available at `/soc` for users with `SECURITY` or `ADMIN` roles.
- **Prometheus (9090):** the existing metrics monitoring component remains in the Compose stack.

## Important configuration step

The provided archive contained credential-like values in `.env`. The Phase 2 working copy replaces them with placeholders so that secrets are not redistributed in the project ZIP. Before running the application, copy `.env.example` to `.env` and enter your own valid Supabase/PostgreSQL connection string, JWT secret, internal service token, email app password and a strong Neo4j password. Do not commit `.env` to source control. Rotate any real credentials that were present in the uploaded archive.

## Local LLM setup (Ollama)

1. Start Ollama on the Windows host.
2. Run `ollama list` in PowerShell and note the exact installed model name.
3. Set `OLLAMA_MODEL` in `.env` to that name. The default is `llama3.2:3b`; use a Phi model only if `ollama list` confirms its exact name.
4. Keep `OLLAMA_BASE_URL=http://host.docker.internal:11434` when using Docker Desktop on Windows.
5. The SOC service retrieves graph evidence from Neo4j first, then passes only those retrieved rows to Ollama. If Ollama is unavailable, a graph-grounded template fallback is explicitly reported.

## Run with Docker Compose

1. Install Docker Desktop and start Docker.
2. Fill in `.env` with valid Phase 1 credentials and a strong `NEO4J_PASSWORD`.
3. From the `RVAS` project root, run:

   ```bash
   docker compose up --build -d
   docker compose ps
   ```

4. Open the RVAS web application at `http://localhost:3000` and sign in with a user assigned the `SECURITY` or `ADMIN` role.
5. Open **SOC Console** in the navigation.
6. Use the ordinary login form to make five failed login attempts from the same source IP within five minutes; confirm the real events and resulting alert.
7. Ensure Ollama is running on Windows and that `OLLAMA_MODEL` matches the model shown by `ollama list`. The default is `llama3.2:3b`.
8. Ask: **“Why was this alert created, and what should be done?”** The response shows the selected Cypher query and retrieved graph evidence.
9. Run each of the five graph queries to collect demonstration evidence.

Useful endpoints:

- `GET http://localhost:8080/health` — gateway/service health
- `GET http://localhost:8080/api/soc/events` — collected events (requires SECURITY/ADMIN token)
- `GET http://localhost:8080/api/soc/alerts` — alerts (requires SECURITY/ADMIN token)
- `GET http://localhost:4004/health` is internal to the Compose network; use `docker compose logs soc-service` to inspect SOC startup.
- `http://localhost:7474` — Neo4j Browser
- `http://localhost:9090` — Prometheus

## Detection rules

1. **Multiple Failed Logins:** five `FAILED_LOGIN` events for the same user or source IP within five minutes create a HIGH alert.
2. **Repeated Unauthorised Access:** three or more HTTP 401/403 events for the same user or source IP within five minutes create a MEDIUM alert.
3. **Repeated Service Failures:** three or more `SERVICE_FAILURE` events for one service within five minutes create a HIGH alert.
4. **Repeated Privilege Changes:** two or more role or privilege changes for one actor within five minutes create a HIGH alert.
5. **Password Reset Abuse:** three or more reset requests for one actor within five minutes create a MEDIUM alert.
6. **Repeated Admin Endpoint Denials:** two or more denied administrative endpoint requests create a MEDIUM alert.
7. **Endpoint Scanning Pattern:** five or more distinct denied endpoints from one source create a MEDIUM alert.
8. **Bulk Visitor Approvals:** five or more visitor approvals by the same approving user within five minutes create a MEDIUM alert.
9. **Repeated Password Change Failures:** three or more failed current-password/password-change attempts create a MEDIUM alert.
10. **Repeated Access-Code Validation Failures:** three or more denied access-code validations create a MEDIUM alert.
11. **Abnormal Request Rate:** twenty requests to one service from one source IP within one minute create a HIGH possible-DoS alert.

## Real Supabase records

The SOC can synchronise the real operational records already stored in Supabase/Postgres. This includes authentication events, security-control events, access entry/exit/validation decisions, visitor approvals and visitor status changes. The synchronisation uses the original database UUIDs and skips records already present in SOC:

```bash
docker compose exec soc-service npm run sync:supabase
```

## Demo data population

The SOC service includes a deterministic, repeatable population script that uses real users from `authsvc.users`, creates normal operational traffic across the services, and adds coverage bursts for the active detection rules. Existing seeded event IDs are skipped when the script is rerun:

```bash
docker compose exec soc-service npm run populate:demo
```

## Graph model

Node labels used include `User`, `Service`, `Endpoint`, `Asset`, `Event`, `Alert`, `Incident`, `Threat`, `Control`, `Vulnerability`, `Role` and `Document`.

Important relationships include `TRIGGERED`, `GENERATED_BY`, `TARGETED`, `CREATED_ALERT`, `INDICATES`, `AFFECTS`, `CONTAINS`, `CORRELATED_WITH`, `DEPENDS_ON`, `EXPOSES`, `HAS_ROLE`, `MITIGATES`, `EXPLOITS`, `DESCRIBES`, `SUPPORTS_RESPONSE_TO` and `RUNS_ON`.

Alerts that share a threat and matching service, user or affected entity within fifteen minutes are grouped under a shared incident and connected with `CORRELATED_WITH`; the original alerts remain individually available.

Security knowledge includes a local incident response procedure and a reference to MITRE ATT&CK Password Guessing (T1110.001): https://attack.mitre.org/techniques/T1110/001/ .

## RAG approach and evidence

This implementation uses **Cypher-based GraphRAG with a local Ollama LLM**. The question is classified to a predefined Cypher query; Neo4j returns evidence rows and connected graph evidence; the local model generates an answer grounded in those rows. The API returns the question, selected query, Cypher, retrieved rows, nodes, relationships, a structured graph-evidence summary, source documents where linked, retrieval method and explanation. Dependency results expose `dependencyPath` together with `retrievedRelationships: ["DEPENDS_ON"]`; alert and event results expose their IDs, rule/threat context and relationship types. If Ollama is unavailable, the system clearly reports that it used the graph-grounded template fallback instead. It never substitutes generated example records for Neo4j evidence.

Suggested demonstration questions:

1. “Why was this alert created, and what should be done?”
2. “Which controls can mitigate this threat?”
3. “What is the likely impact if this service fails?”

## Notes and limitations

- The JSONL logs provide local durable event/alert storage; Neo4j is the graph retrieval store.
- Gateway request forwarding is best-effort and should not block user requests if SOC collection is unavailable.
- Use actual login, visitor and access requests to demonstrate collection. Do not present synthetic records as proof of live event collection.
- Replace the example secrets in `.env` before running. Never submit real secrets in the source archive.

## Technical report and automated rule tests

- Full architecture, design choices, limitations, traceability and assessment-criteria mapping: `docs/phase2-technical-report.md`.
- Detection-rule implementation: `soc-service/src/detection.js`.
- Automated detection, local-LLM integration and GraphRAG tests (30 test cases, no Neo4j or live Ollama required):

  ```bash
  cd soc-service
  npm test
  ```

- The RAG response includes explicit `retrievedNodes`, `retrievedRelationships`, `sourceDocuments`, raw retrieved rows and the Cypher query used. Open the evidence details in the SOC Console and capture them during the end-to-end demonstration.
