# Phase 2 Demonstration and Test Checklist

## Before testing

- [ ] `.env` contains valid Phase 1 and Neo4j credentials; Ollama is running on the host and `OLLAMA_MODEL` matches `ollama list`.
- [ ] `docker compose up --build -d` completes.
- [ ] `docker compose ps` shows the services running/healthy.
- [ ] The gateway health endpoint reports its dependent services.
- [ ] Sign in as a `SECURITY` or `ADMIN` user.

## End-to-end workflow

- [ ] Open the SOC Console at `/soc`.
- [ ] Submit at least five failed login attempts through the normal login form from the same source IP within five minutes.
- [ ] Confirm the corresponding `FAILED_LOGIN` events are shown; do not use fabricated events as proof of real collection.
- [ ] Confirm a HIGH `Multiple Failed Logins` alert is shown.
- [ ] Open Neo4j Browser and inspect `MATCH (n) RETURN n LIMIT 100`.
- [ ] Confirm the alert is connected to events, service, user, threat, controls and an incident.
- [ ] Ask “Why was this alert created, and what should be done?”
- [ ] Confirm the answer displays the query, retrieved rows/nodes/relationships, source documents where linked, retrieval method and whether the local LLM or template fallback generated the answer.
- [ ] For the dependency query, confirm the returned evidence includes `dependencyPath` and `retrievedRelationships: ["DEPENDS_ON"]` in the structured graph-evidence summary.
- [ ] For an alert or event investigation, confirm the structured graph-evidence summary includes the requested ID, linked rule/threat context and the returned relationship types.
- [ ] Confirm `docker compose exec soc-service node -e "fetch('http://host.docker.internal:11434/api/tags').then(r=>r.json()).then(x=>console.log(x.models.map(m=>m.name))).catch(e=>{console.error(e.message);process.exit(1)})"` can reach Ollama from the SOC container.
- [ ] Run all five graph queries and capture results.

## Additional scenarios

- [ ] Perform several failed login requests through the normal login form and confirm event collection.
- [ ] Trigger repeated 401/403 outcomes and check the unauthorised-access rule.
- [ ] Check health events in the recent event list.
- [ ] Verify visitor and access operations appear with their service names.

## Local LLM configuration

- Start Ollama on the Windows host before asking a RAG question. The SOC container connects to the host through `host.docker.internal`. If the connection is refused, configure Ollama to listen on a host interface (`OLLAMA_HOST=0.0.0.0:11434`), restart Ollama, and restrict Windows Firewall access to trusted/private networks.
- Run `ollama list` on Windows and set `OLLAMA_MODEL` in `.env` to the exact model name shown.
- Default model: `llama3.2:3b`; if you have Phi installed instead, use its exact `ollama list` name (for example `phi3:mini` only if that exact name is listed).
- The RAG endpoint always retrieves evidence from Neo4j first. If Ollama is unreachable or fails, it returns a clearly labelled graph-grounded template fallback rather than inventing evidence.

## Troubleshooting

- `docker compose logs soc-service` — SOC startup, Neo4j connection and graph write messages.
- `docker compose logs neo4j` — Neo4j startup/authentication issues.
- `docker compose logs gateway` — event-forwarding failures.
- If the app services cannot connect to the database, check `SUPABASE_DB_URL` in `.env`.
- If graph endpoints return 503, check Neo4j credentials and service health.
