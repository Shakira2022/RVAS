# RVAS Project 2 — Phase 2 Technical Report

## 1. Purpose and scope

Phase 2 extends the existing Residence Visitor Access System (RVAS) microservices application with a Security Operations Centre (SOC) monitoring workflow. It demonstrates how operational and security events are collected, analysed by detection rules, converted into alerts, represented in a Neo4j knowledge graph and retrieved to produce explainable answers through graph-grounded Retrieval-Augmented Generation (GraphRAG).

The implementation reuses the Phase 1 API Gateway and the User, Visitor and Access services. It adds a SOC service, Neo4j, a SOC Console page and technical documentation. The standard application pages and service code are retained in the project archive.

## 2. Architecture

```text
Browser / RVAS Web UI
        |
        v
API Gateway (8080) ----------------------------+
   |              |              |               |
   v              v              v               v
User Service  Visitor Service  Access Service  SOC API routes
   |              |              |               |
   +--------------+--------------+---------------+
                         request outcomes / events
                                      |
                                      v
                              SOC Service (4004)
                              |              |
                         JSONL logs      Detection rules
                              |              |
                              +-------+------+
                                      |
                                  Alert records
                                      |
                                      v
                                Neo4j graph
                            nodes + relationships
                                      |
                            Cypher-based retrieval
                                      |
                                      v
                              Local Ollama GraphRAG (with template fallback)
                                      |
                                      v
                       Answer + graph evidence + Cypher
```

### Main component responsibilities

- **API Gateway:** continues to route requests to the Phase 1 services; forwards completed request outcomes to the SOC collector on a best-effort basis; protects `/api/soc/*` routes so only `SECURITY` and `ADMIN` roles can access them.
- **User, Visitor and Access services:** provide the existing authentication and domain functionality. Their outcomes are attributed to the upstream service by the gateway.
- **SOC Service:** validates and normalises event fields, writes events and alerts as JSON Lines, evaluates detection rules, runs health checks, writes the graph, serves graph queries and answers RAG questions.
- **Neo4j:** stores the relationships between application entities, events, alerts, incidents, threats, controls, vulnerabilities and procedure documents.
- **SOC Console (`/soc`):** displays current stored events and alerts, exposes five graph-query actions and presents GraphRAG answers and database evidence in scrollable sheets. It does not generate synthetic demo events.
- **Prometheus:** remains available for the Phase 1 monitoring arrangement.

## 3. Event collection and storage

The gateway emits a gateway-level event for completed requests and a second event attributed to the proxied application service. This supports gateway, authentication/user, visitor and access-service visibility without requiring a separate logging implementation in each domain service. The SOC service also polls configured health endpoints and records successful health checks or failures.

An event has the following fields where available: `eventId`, `timestamp`, `serviceName`, `eventType`, `severity`, `userId`, `userRole`, `sourceIp`, `endpoint`, `httpMethod`, `statusCode`, `message`, `correlationId`, `affectedEntity` and `source`. Missing user details are represented as absent/null values; they are not fabricated.

Gateway and upstream outcome records share a correlation ID. Detection rules collapse those paired records into one request attempt when applying thresholds, avoiding false positives caused by counting two logs for a single request. Event records are appended to `soc-events.jsonl`, and alerts to `soc-alerts.jsonl`, under the SOC data directory. Docker Compose mounts that directory as a named volume so records survive container recreation. Events are also submitted to Neo4j as graph records when Neo4j is configured and reachable.

## 4. Detection rules and alert handling

| Rule | Detection condition | Severity | Response guidance |
|---|---|---|---|
| Multiple Failed Logins | Five or more failed-login events for the same user or source IP within five minutes | HIGH | Rate-limit/block the source where appropriate; verify account ownership; review MFA and password reset needs. |
| Repeated Unauthorised Access | Three or more HTTP 401/403 responses for the same user or source IP within five minutes | MEDIUM | Review access policy, user role and logs; investigate repeated denials. |
| Repeated Service Failures | Three or more service-failure events for the same service within five minutes | HIGH | Inspect health, service logs, dependencies and recent deployments; restore availability and investigate root cause. |
| Repeated Privilege Changes | Two or more role or privilege changes for the same actor within five minutes | HIGH | Verify approval, review resulting permissions and revert unauthorised changes. |
| Password Reset Abuse | Three or more password reset requests for the same actor within five minutes | MEDIUM | Verify account ownership, require MFA and rate-limit requests. |
| Repeated Admin Endpoint Denials | Two or more denied requests to administrative paths within five minutes | MEDIUM | Review access policy and block unauthorised probing where appropriate. |
| Endpoint Scanning Pattern | Five or more distinct denied endpoints from one source within five minutes | MEDIUM | Review source activity, rate-limit or block it and verify exposed endpoints. |
| Bulk Visitor Approvals | Five or more visitor approvals by the same approving user within five minutes | MEDIUM | Verify the approving officer, visitor identities and visit purpose; review the approval trail and revoke suspicious approvals if necessary. |
| Repeated Password Change Failures | Three or more failed current-password/password-change attempts for the same actor within five minutes | MEDIUM | Verify the session, rate-limit attempts and require account recovery or MFA verification if suspicious. |
| Repeated Access-Code Validation Failures | Three or more denied `/api/access/validation` attempts for the same actor within five minutes | MEDIUM | Review the access code and visitor record, then rate-limit or block repeated invalid attempts. |
| Abnormal Request Rate | Twenty requests to one service from the same source IP within one minute | HIGH | Apply rate limiting or temporary blocking, inspect request paths and service health, and verify legitimate automation. |

Alerts are also correlated into a wider incident when they share a threat and matching service, user or affected entity within fifteen minutes. Individual alerts remain separately stored and are linked with `CORRELATED_WITH` under a shared `Incident` node.

Each alert stores its ID, timestamp, rule name, severity, status, description, related event IDs, affected service/user/entity, recommended action, threat name and associated controls. Related event IDs preserve the trace from the alert to the original event records. Detection matching is implemented in `soc-service/src/detection.js` and covered by dependency-free Node.js unit tests in `soc-service/test/detection.test.js`.

## 5. Knowledge graph model

### Node labels

- `User`: `userId`
- `Service`: `name`
- `Endpoint`: `path`
- `Asset`: `name`
- `Event`: `eventId`, timestamp, event type, severity, status code, source IP and correlation ID
- `Alert`: `alertId`, rule name, severity, status, description and recommended action
- `Incident`: `incidentId`, status, title and creation timestamp
- `Threat`: `name`
- `Control`: `name`
- `Vulnerability`: `name`
- `Role`: `name`
- `Document`: `name` and `source`

### Relationship types

`TRIGGERED`, `GENERATED_BY`, `TARGETED`, `CREATED_ALERT`, `INDICATES`, `AFFECTS`, `ASSOCIATED_WITH`, `CONTAINS`, `DEPENDS_ON`, `EXPOSES`, `RUNS_ON`, `HAS_ROLE`, `MITIGATES`, `EXPLOITS`, `DESCRIBES` and `SUPPORTS_RESPONSE_TO`.

The schema and an example trace are documented in `docs/Phase2_graph-model.md`. Base graph information is seeded from the Phase 1 application structure and dependency assumptions; additional nodes and edges are created from events and alerts; security knowledge includes the RVAS response procedure and a MITRE ATT&CK Password Guessing (T1110.001) reference.

## 6. Required graph queries

Five graph queries are exposed through the SOC API and SOC Console:

1. Alerts affecting each service, including threats, controls, event IDs and procedure documents.
2. Users associated with HIGH-severity alerts.
3. Threats linked to services.
4. Controls that mitigate the threats linked to alerts.
5. Service dependency paths from the API Gateway.

The Cypher statements are defined in `soc-service/src/server.js` and also supplied in `docs/phase2-graph-queries.cypher` for review and direct execution in Neo4j Browser.

## 7. GraphRAG design and evidence

This implementation uses **Cypher-based GraphRAG with a locally hosted Ollama LLM** and a graph-grounded template fallback. The API classifies a natural-language question into a supported query category, executes a predefined Cypher query, and passes only the returned graph rows to the local model for answer generation. If Ollama is unavailable, it constructs a fallback answer from the same returned rows and labels that method explicitly. The answer endpoint returns the question, generated answer, answer source/model, retrieval method, selected query, Cypher statement, raw retrieved rows, retrieved nodes, retrieved relationships, a structured graph-evidence summary, source documents where available, a row count and a retrieval explanation.

The structured graph-evidence summary makes the evidence shape visible rather than leaving it implicit in the relationship cards. A dependency result includes a representative form such as `{ "dependencyPath": ["api-gateway", "support-request-service"], "retrievedRelationships": ["DEPENDS_ON"] }`. An alert result has the corresponding shape:

```json
{
  "alertId": "alert-<runtime-id>",
  "rule": "Multiple Failed Logins",
  "description": "5 failed login attempts from the same source or user occurred within five minutes.",
  "severity": "HIGH",
  "service": "authentication-service",
  "threat": "Credential Attack",
  "events": ["<event-id-1>", "<event-id-2>"],
  "endpoints": ["/api/auth/login"],
  "controls": ["Account Lockout", "Multi-Factor Authentication", "Password Reset Procedure"],
  "procedures": ["Credential attack response procedure"],
  "retrievedRelationships": [
    "AFFECTS", "INDICATES", "MITIGATES", "CREATED_ALERT",
    "TARGETED", "SUPPORTS_RESPONSE_TO"
  ]
}
```

These values are derived from the Neo4j rows and are not seeded answer text. The UI displays the summary as JSON below Retrieval details, while the full node and relationship cards remain available for inspection.

The supported question categories include why an alert was created/what to do, controls and mitigations, user/failed-login links, affected threats/services and dependency impact. If no graph rows are returned, the service states that it found no evidence rather than inventing a graph-supported claim.

### Example trace

1. Failed-login attempts made through the ordinary application login form are collected from actual request outcomes and persisted by the SOC collector.
2. Rule `Multiple Failed Logins` creates a HIGH alert that records the five related event IDs.
3. The graph links each event to its service and endpoint; the events link to the alert.
4. The alert links to the affected service and `Credential Attack` threat.
5. `Account Lockout`, `Multi-Factor Authentication` and `Password Reset Procedure` link to that threat via `MITIGATES`; the response procedure is connected to the threat.
6. The question “Why was this alert created, and what should be done?” retrieves alert, event, service, threat, control and document evidence. The UI shows the generated answer, selected Cypher query and returned evidence.

## 8. Local LLM configuration

Ollama is installed/run locally on the Windows host, and the SOC container connects to `http://host.docker.internal:11434`. Configure `OLLAMA_MODEL` in `.env` to the exact model name returned by `ollama list`; the default is `llama3.2:3b`. The model is not downloaded by Docker Compose. Graph retrieval remains Neo4j/Cypher-based, and the model receives only retrieved rows. If the model endpoint fails or is unavailable, the service reports a template-based fallback grounded in the retrieved rows.

## 9. Verification and evidence collection

Run the unit tests from the `soc-service` folder:

```bash
npm test
```

The included dependency-free unit tests exercise the detection rules, threshold boundaries, five-minute window behaviour, correlation-ID deduplication, natural-language query classification, evidence construction, local Ollama request/response handling and explicit template fallback behaviour. They use Node's built-in test runner and do not require Neo4j.

For full integration evidence, follow `docs/phase2-test-checklist.md`: configure `.env`, run `docker compose up --build -d`, verify service health, sign in with a `SECURITY` or `ADMIN` user, exercise the application to produce actual request/health events, inspect any resulting alerts and graph relationships, ask the RAG question, and run all five graph queries. Capture screenshots of the event list, alert, Neo4j graph/query results and RAG evidence panel for the final submission. A successful unit test run does not by itself prove Docker, database connectivity or full end-to-end runtime behaviour; those must be checked in the target environment.

## 10. Design choices and limitations

- **Simple rules:** fixed threshold rules are easy to explain and reproduce for an academic SOC scenario. They are transparent academic thresholds, not a replacement for production detection engineering.
- **Local Ollama GraphRAG (with template fallback):** uses Neo4j/Cypher as the evidence source and a locally hosted model for answer wording; the fallback keeps the service usable when Ollama is unavailable, while the model may still phrase retrieved evidence imperfectly, so the displayed evidence should be checked.
- **JSON Lines logging:** simple and inspectable for the project. At very high volumes, a central log platform or message broker would be more appropriate.
- **Best-effort event forwarding:** the gateway does not wait for SOC ingestion to finish the end-user request; this avoids making the application request depend on SOC availability, but event delivery is not a guaranteed message-queue delivery.
- **Health polling:** captures availability snapshots on a schedule, but is not continuous telemetry.
- **Graph dependency map:** the seeded service dependency edges describe the RVAS design used in this demonstration and should be updated if actual dependencies change.
- **Secrets and environment:** credentials are not shipped in the archive. Before running, enter valid values in `.env`; copy the required values from the secured Phase 1 configuration and use a strong Neo4j password. Do not include credentials in screenshots or the final report.
- **Runtime testing:** the unit test is locally runnable without containers. Full integration must be verified on a machine with Docker available and valid database credentials; do not present unexecuted runtime checks as completed evidence.

## 11. Assessment criteria mapping

| Assessment criterion | Weight | Implementation location / evidence |
|---|---:|---|
| SOC event collection | 15% | Gateway event forwarding; SOC ingestion route; JSONL event storage; health polling; SOC Console recent-events table. |
| Detection rules | 15% | `soc-service/src/detection.js`; `soc-service/test/detection.test.js`; `docs/phase2-detection-rules.md`. |
| Alert handling | 10% | SOC alert generation and JSONL persistence; graph alert write; SOC Console recent-alerts table. |
| Knowledge graph model | 15% | Neo4j seed graph and graph writes; `docs/Phase2_graph-model.md`. |
| Graph integration | 10% | Event and alert writes to Neo4j, linked users/services/endpoints/threats/controls; five Cypher queries. |
| RAG capability | 25% | `/api/soc/rag/ask`; predefined Cypher retrieval; local Ollama answers with a graph-grounded template fallback; retrieved node/relationship/document evidence; SOC Console. |
| Technical explanation | 15% | This report, the README, detection rule documentation, graph model, Cypher query file and test checklist. |

## 12. Reference

MITRE ATT&CK Password Guessing (T1110.001): <https://attack.mitre.org/techniques/T1110/001/>.
