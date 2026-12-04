# Phase 2 Knowledge Graph Model

## Node labels and useful properties

| Label | Key properties | Purpose |
|---|---|---|
| `User` | `userId` | User associated with an event or alert |
| `Service` | `name` | API Gateway, User, Visitor, Access or SOC service |
| `Endpoint` | `path` | HTTP endpoint targeted by an event |
| `Asset` | `name` | RVAS application environment / asset context |
| `Event` | `eventId`, `timestamp`, `eventType`, `severity`, `statusCode`, `sourceIp`, `correlationId` | Original operational/security evidence |
| `Alert` | `alertId`, `ruleName`, `severity`, `status`, `description`, `recommendedAction` | Detection rule result |
| `Incident` | `incidentId`, `status`, `title`, `createdAt` | Incident grouping for an alert |
| `Threat` | `name` | Credential attack, unauthorised access or service availability threat |
| `Control` | `name` | Mitigation such as account lockout, MFA or health monitoring |
| `Vulnerability` | `name` | Weakness or attack opportunity associated with a threat |
| `Role` | `name` | STUDENT, SECURITY, ADMIN or SECURITY_ANALYST |
| `Document` | `name`, `source` | Incident response procedure and MITRE ATT&CK reference |

## Relationship types

- `(User)-[:TRIGGERED]->(Event)`
- `(Event)-[:GENERATED_BY]->(Service)`
- `(Event)-[:TARGETED]->(Endpoint)`
- `(Event)-[:CREATED_ALERT]->(Alert)`
- `(Alert)-[:INDICATES]->(Threat)`
- `(Alert)-[:AFFECTS]->(Service)`
- `(Threat)-[:TARGETS]->(Service)`
- `(User)-[:ASSOCIATED_WITH]->(Alert)`
- `(Incident)-[:CONTAINS]->(Alert)`
- `(Alert)-[:CORRELATED_WITH]->(Alert)`
- `(Service)-[:DEPENDS_ON]->(Service)`
- `(Service)-[:EXPOSES]->(Endpoint)`
- `(Service)-[:RUNS_ON]->(Asset)`
- `(User)-[:HAS_ROLE]->(Role)`
- `(Control)-[:MITIGATES]->(Threat)`
- `(Threat)-[:EXPLOITS]->(Vulnerability)`
- `(Document)-[:DESCRIBES]->(Threat)`
- `(Document)-[:DESCRIBES]->(Control)`
- `(Document)-[:SUPPORTS_RESPONSE_TO]->(Threat)`

## Traceability example

`User → Event → Alert → Threat ← Control`

The original event stores the source IP, endpoint, status code, timestamp and correlation ID. The alert retains the event IDs that caused the detection. The alert links to the affected service and threat. The threat links to mitigation controls and the response procedure. GraphRAG retrieves these relationships before generating an answer with the local Ollama model. If Ollama is unavailable, a graph-grounded template fallback is clearly labelled.

Alerts with the same threat and matching service, user or affected entity within a fifteen-minute window share an `Incident` node and are linked with `CORRELATED_WITH`. This provides wider-incident context without deleting or replacing the individual alert records.

## Data sources

1. Existing RVAS application structure: gateway and user/visitor/access services, routes, and service dependencies.
2. Phase 2 operational/security events and detection alerts emitted from actual application requests and service-health checks.
3. Security knowledge: the local RVAS Incident Response Procedure and the MITRE ATT&CK Password Guessing technique reference (T1110.001).
