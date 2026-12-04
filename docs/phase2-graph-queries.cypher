// RVAS Phase 2 — Required graph query demonstrations
// Run these statements in Neo4j Browser after the SOC service has seeded the graph.

// 1. Show alerts affecting a service, their events, threats, controls and procedures.
MATCH (a:Alert)-[:AFFECTS]->(s:Service)
OPTIONAL MATCH (a)-[:INDICATES]->(t:Threat)
OPTIONAL MATCH (e:Event)-[:CREATED_ALERT]->(a)
OPTIONAL MATCH (c:Control)-[:MITIGATES]->(t)
OPTIONAL MATCH (d:Document)-[:SUPPORTS_RESPONSE_TO]->(t)
RETURN a.alertId AS alertId, a.ruleName AS ruleName, a.severity AS severity,
       s.name AS affectedService, t.name AS threat,
       collect(DISTINCT e.eventId) AS relatedEvents,
       collect(DISTINCT c.name) AS controls,
       collect(DISTINCT d.name) AS procedures
ORDER BY a.timestamp DESC LIMIT 50;

// 2. Show users linked to HIGH-severity alerts.
MATCH (u:User)-[:ASSOCIATED_WITH]->(a:Alert)
WHERE a.severity = 'HIGH'
OPTIONAL MATCH (a)-[:AFFECTS]->(s:Service)
OPTIONAL MATCH (a)-[:INDICATES]->(t:Threat)
RETURN u.userId AS userId, a.alertId AS alertId, a.ruleName AS ruleName,
       a.severity AS severity, s.name AS affectedService, t.name AS threat
ORDER BY a.timestamp DESC LIMIT 50;

// 3. Find threats linked to services through alert and target relationships.
MATCH (t:Threat)-[:TARGETS]->(s:Service)
OPTIONAL MATCH (a:Alert)-[:INDICATES]->(t)
RETURN t.name AS threat, s.name AS service,
       collect(DISTINCT a.alertId) AS relatedAlerts
ORDER BY threat, service;

// 4. Find controls and response documents for threats connected to alerts.
MATCH (c:Control)-[:MITIGATES]->(t:Threat)
OPTIONAL MATCH (a:Alert)-[:INDICATES]->(t)
OPTIONAL MATCH (d:Document)-[:SUPPORTS_RESPONSE_TO]->(t)
RETURN t.name AS threat, collect(DISTINCT a.alertId) AS alertIds,
       collect(DISTINCT c.name) AS controls,
       collect(DISTINCT d.name) AS responseDocuments
ORDER BY threat;

// 5. Find dependency impact paths from the API Gateway.
MATCH p=(gateway:Service {name:'api-gateway'})-[:DEPENDS_ON*1..3]->(dependent:Service)
RETURN [service IN nodes(p) | service.name] AS dependencyPath
ORDER BY size(dependencyPath), dependencyPath;
