'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const neo4j = require('neo4j-driver');
const {
  runDetectionRules,
  DEFAULT_WINDOW_MS,
  DETECTION_RULE_CATALOG,
} = require('./detection');
const { selectGraphQuery, buildGraphEvidence, answerFromGraph } = require('./rag');
const { localLlmConfig, generateAnswerWithLocalLlm } = require('./local-llm');
const dotenv = require('dotenv');
dotenv.config({ path: path.resolve(process.cwd(), '.env') });
dotenv.config({ path: path.resolve(process.cwd(), '../.env') });

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '256kb' }));

const PORT = Number(process.env.SOC_SERVICE_PORT || 4004);
const LOG_DIR = process.env.SOC_LOG_DIR || path.join(process.cwd(), 'data');
const EVENT_LOG = path.join(LOG_DIR, 'soc-events.jsonl');
const ALERT_LOG = path.join(LOG_DIR, 'soc-alerts.jsonl');
const WINDOW_MS = DEFAULT_WINDOW_MS;
const INCIDENT_CORRELATION_WINDOW_MS = 15 * 60 * 1000;
const LOCAL_LLM_CONFIG = localLlmConfig();
const events = [];
const alerts = [];
const firedKeys = new Set();
const graphTasks = new Set();
function trackGraph(task, label) {
  const tracked = task.catch(err => console.error(`[SOC] ${label} failed:`, err.message)).finally(() => graphTasks.delete(tracked));
  graphTasks.add(tracked);
  return tracked;
}

let driver = null;
let graphReady = false;
if (process.env.NEO4J_URI && process.env.NEO4J_USERNAME && process.env.NEO4J_PASSWORD) {
  driver = neo4j.driver(
    process.env.NEO4J_URI,
    neo4j.auth.basic(process.env.NEO4J_USERNAME, process.env.NEO4J_PASSWORD),
    { maxConnectionPoolSize: 10, connectionAcquisitionTimeout: 5000 }
  );
}

function ensureLogFiles() {
  fs.mkdirSync(LOG_DIR, { recursive: true });
  for (const file of [EVENT_LOG, ALERT_LOG]) {
    if (!fs.existsSync(file)) fs.writeFileSync(file, '', 'utf8');
  }
  for (const line of fs.readFileSync(EVENT_LOG, 'utf8').split('\n').filter(Boolean)) {
    try { events.push(JSON.parse(line)); } catch { /* skip damaged trailing record */ }
  }
  for (const line of fs.readFileSync(ALERT_LOG, 'utf8').split('\n').filter(Boolean)) {
    try { alerts.push(JSON.parse(line)); } catch { /* skip damaged trailing record */ }
  }
}
ensureLogFiles();

function writeJsonLine(file, value) {
  fs.appendFileSync(file, `${JSON.stringify(value)}\n`, 'utf8');
}
function rewriteJsonLines(file, values) {
  fs.writeFileSync(file, values.map(value => JSON.stringify(value)).join('\n') + (values.length ? '\n' : ''), 'utf8');
}
function id(prefix) { return `${prefix}-${crypto.randomUUID()}`; }
function normaliseEvent(input = {}) {
  const statusCode = Number(input.statusCode || 0);
  let eventType = String(input.eventType || 'HTTP_REQUEST').toUpperCase();
  const endpoint = String(input.endpoint || input.path || '/');
  // Keep the gateway's request-summary event separate from the upstream
  // outcome event. Both share a correlationId, so one HTTP attempt is not
  // mistakenly counted twice by detection rules.
  if (eventType === 'HTTP_REQUEST' && input.source !== 'api-gateway' && /\/api\/auth\/login/.test(endpoint) && statusCode === 401) eventType = 'FAILED_LOGIN';
  else if (eventType === 'HTTP_REQUEST' && input.source !== 'api-gateway' && [401, 403].includes(statusCode)) eventType = 'UNAUTHORISED_ACCESS';
  else if (eventType === 'HTTP_REQUEST' && input.source !== 'api-gateway' && statusCode >= 500) eventType = 'SERVICE_FAILURE';
  const severity = input.severity || (['FAILED_LOGIN', 'UNAUTHORISED_ACCESS'].includes(eventType) ? 'MEDIUM' : eventType === 'SERVICE_FAILURE' ? 'HIGH' : 'LOW');
  return {
    eventId: String(input.eventId || id('evt')),
    timestamp: input.timestamp || new Date().toISOString(),
    serviceName: String(input.serviceName || 'api-gateway'),
    eventType,
    severity: String(severity).toUpperCase(),
    userId: input.userId ? String(input.userId) : null,
    // Store only the attempted/account email; never store passwords or request bodies.
    userEmail: (input.userEmail || input.email) ? String(input.userEmail || input.email).trim().toLowerCase() : null,
    userRole: input.userRole ? String(input.userRole) : null,
    sourceIp: input.sourceIp ? String(input.sourceIp) : null,
    endpoint,
    httpMethod: String(input.httpMethod || input.method || 'GET').toUpperCase(),
    statusCode,
    message: String(input.message || `${eventType} on ${endpoint}`),
    correlationId: String(input.correlationId || id('corr')),
    affectedEntity: String(input.affectedEntity || endpoint),
    source: String(input.source || 'gateway')
  };
}

async function graphWriteEvent(event) {
  if (!driver) return;
  const session = driver.session();
  try {
    await session.run(`
      MERGE (e:Event {eventId: $eventId})
      SET e.timestamp = $timestamp, e.eventType = $eventType, e.severity = $severity,
          e.serviceName = $serviceName, e.userId = $userId, e.userEmail = $userEmail, e.sourceIp = $sourceIp,
          e.endpoint = $endpoint, e.httpMethod = $httpMethod, e.statusCode = $statusCode,
          e.message = $message, e.correlationId = $correlationId, e.affectedEntity = $affectedEntity,
          e.userRole = $userRole, e.source = $source
      MERGE (s:Service {name: $serviceName})
      MERGE (ep:Endpoint {path: $endpoint})
      MERGE (e)-[:GENERATED_BY]->(s)
      MERGE (e)-[:TARGETED]->(ep)
      FOREACH (_ IN CASE WHEN $userId IS NULL THEN [] ELSE [1] END |
        MERGE (u:User {userId: $userId}) MERGE (u)-[:TRIGGERED]->(e))
      FOREACH (_ IN CASE WHEN $userId IS NULL OR $userRole IS NULL THEN [] ELSE [1] END |
        MERGE (u:User {userId: $userId}) MERGE (r:Role {name: $userRole}) MERGE (u)-[:HAS_ROLE]->(r))
    `, event);
  } finally { await session.close(); }
}

async function graphWriteAlert(alert, relatedEvents) {
  if (!driver) return;
  const session = driver.session();
  try {
    await session.run(`
      MERGE (a:Alert {alertId: $alertId})
      SET a.timestamp = $timestamp, a.ruleName = $ruleName, a.severity = $severity,
          a.status = $status, a.description = $description, a.affectedService = $affectedService,
          a.affectedUser = $affectedUser, a.affectedEntity = $affectedEntity,
          a.recommendedAction = $recommendedAction, a.incidentId = $incidentId,
          a.correlatedAlertIds = $correlatedAlertIds
      MERGE (s:Service {name: $affectedService})
      MERGE (t:Threat {name: $threatName})
      MERGE (a)-[:AFFECTS]->(s)
      MERGE (a)-[:INDICATES]->(t)
      MERGE (t)-[:TARGETS]->(s)
      MERGE (i:Incident {incidentId: $incidentId})
      ON CREATE SET i.status = 'OPEN', i.createdAt = $timestamp, i.title = $ruleName
      MERGE (i)-[:CONTAINS]->(a)
      WITH a, t, i
      UNWIND CASE WHEN size($correlatedAlertIds) = 0 THEN [null] ELSE $correlatedAlertIds END AS correlatedAlertId
      OPTIONAL MATCH (other:Alert {alertId: correlatedAlertId})
      FOREACH (_ IN CASE WHEN other IS NULL THEN [] ELSE [1] END |
        SET other.incidentId = $incidentId,
            other.correlatedAlertIds = [id IN coalesce(other.correlatedAlertIds, []) WHERE id <> $alertId] + [$alertId]
        MERGE (i)-[:CONTAINS]->(other)
        MERGE (a)-[:CORRELATED_WITH]->(other))
      WITH a, t
      UNWIND $eventIds AS eventId
      MATCH (e:Event {eventId: eventId})
      MERGE (e)-[:CREATED_ALERT]->(a)
      WITH a, t
      UNWIND $controlNames AS controlName
      MERGE (c:Control {name: controlName})
      MERGE (c)-[:MITIGATES]->(t)
    `, { ...alert, incidentId: alert.incidentId || `incident-${alert.alertId}`, correlatedAlertIds: alert.correlatedAlertIds || [], threatName: alert.threatName, eventIds: relatedEvents.map(e => e.eventId), controlNames: alert.controlNames || [] });
    if (alert.affectedUser) {
      await session.run(`MATCH (u:User {userId: $userId}), (a:Alert {alertId: $alertId}) MERGE (u)-[:ASSOCIATED_WITH]->(a)`, { userId: alert.affectedUser, alertId: alert.alertId });
    }
    await session.run(`
      MERGE (v:Vulnerability {name: 'Repeated authentication attempts'})
      MERGE (t:Threat {name: $threatName})
      MERGE (t)-[:EXPLOITS]->(v)
      MERGE (r:Role {name: 'SECURITY_ANALYST'})
      MERGE (d:Document {name: 'RVAS Incident Response Procedure', source: 'Project 2 procedure'})
      MERGE (d)-[:SUPPORTS_RESPONSE_TO]->(t)
    `, { threatName: alert.threatName });
  } finally { await session.close(); }
}

function createAlert(ruleName, severity, description, related, serviceName, affectedUser, affectedEntity, recommendedAction, threatName, controlNames) {
  const key = `${ruleName}:${related.map(e => e.eventId).sort().join(',')}`;
  if (firedKeys.has(key)) return null;
  firedKeys.add(key);
  const timestamp = new Date().toISOString();
  const timestampMs = Date.parse(timestamp);
  const correlated = alerts.filter((candidate) => {
    const candidateTime = Date.parse(candidate.timestamp || '');
    if (!Number.isFinite(candidateTime) || Math.abs(timestampMs - candidateTime) > INCIDENT_CORRELATION_WINDOW_MS) return false;
    if (candidate.threatName !== threatName) return false;
    return candidate.affectedService === (serviceName || 'unknown-service')
      || (affectedUser && candidate.affectedUser === affectedUser)
      || (affectedEntity && candidate.affectedEntity === affectedEntity);
  });
  const incidentId = correlated.find((candidate) => candidate.incidentId)?.incidentId || id('incident');
  const correlatedAlertIds = correlated.map((candidate) => candidate.alertId);
  const alert = {
    alertId: id('alert'), timestamp, ruleName, severity, status: 'OPEN', incidentId, correlatedAlertIds,
    description, relatedEvents: related.map(e => e.eventId), affectedService: serviceName || 'unknown-service',
    affectedUser: affectedUser || null, affectedEntity: affectedEntity || null,
    recommendedAction, threatName, controlNames
  };
  for (const candidate of correlated) {
    candidate.incidentId = incidentId;
    candidate.correlatedAlertIds = [...new Set([...(candidate.correlatedAlertIds || []), alert.alertId, ...correlated.filter(item => item.alertId !== candidate.alertId).map(item => item.alertId)])];
  }
  alerts.unshift(alert);
  rewriteJsonLines(ALERT_LOG, alerts);
  trackGraph(graphWriteAlert(alert, related), 'Graph alert write');
  return alert;
}

function detect(event) {
  runDetectionRules(event, events, createAlert, WINDOW_MS);
}

async function ingest(raw, source = 'api') {
  const event = normaliseEvent({ ...raw, source: raw.source || source });
  events.push(event);
  if (events.length > 10000) events.splice(0, events.length - 10000);
  writeJsonLine(EVENT_LOG, event);
  await trackGraph(graphWriteEvent(event), 'Graph event write');
  const before = alerts.length;
  detect(event);
  return { event, alertsCreated: alerts.length - before };
}

async function seedGraph() {
  if (!driver) return false;
  const session = driver.session();
  try {
    await session.run(`
      MERGE (:Asset {name: 'RVAS application environment'})
      MERGE (:Role {name: 'STUDENT'})
      MERGE (:Role {name: 'SECURITY'})
      MERGE (:Role {name: 'ADMIN'})
      MERGE (:Threat {name: 'Credential Attack'})
      MERGE (:Threat {name: 'Unauthorised Access'})
      MERGE (:Threat {name: 'Service Availability Threat'})
      MERGE (:Threat {name: 'Privilege Escalation'})
      MERGE (:Threat {name: 'Data Exfiltration'})
      MERGE (:Threat {name: 'Account Takeover'})
      MERGE (:Threat {name: 'Reconnaissance'})
      MERGE (:Control {name: 'Account Lockout'})
      MERGE (:Control {name: 'Multi-Factor Authentication'})
      MERGE (:Control {name: 'Password Reset Procedure'})
      MERGE (:Control {name: 'Role-Based Access Control'})
      MERGE (:Control {name: 'Least Privilege'})
      MERGE (:Control {name: 'Access Log Review'})
      MERGE (:Control {name: 'Health Monitoring'})
      MERGE (:Control {name: 'Incident Response'})
      MERGE (:Control {name: 'Dependency Resilience'})
      MERGE (:Control {name: 'Data Loss Prevention'})
      MERGE (:Control {name: 'Rate Limiting'})
      MERGE (:Vulnerability {name: 'Repeated authentication attempts'})
      MERGE (:Document {name: 'RVAS Incident Response Procedure', source: 'Project 2 procedure'})
      MERGE (:Document {name: 'MITRE ATT&CK Password Guessing (T1110.001)', source: 'https://attack.mitre.org/techniques/T1110/001/'})
      MERGE (:Incident {incidentId: 'incident-seed', status: 'REFERENCE'})
      MERGE (:Service {name: 'api-gateway'})
      MERGE (:Service {name: 'user-service'})
      MERGE (:Service {name: 'visitor-service'})
      MERGE (:Service {name: 'access-service'})
      WITH 1 AS ignored
      MATCH (c:Control), (t:Threat)
      WHERE (t.name = 'Credential Attack' AND c.name IN ['Account Lockout','Multi-Factor Authentication','Password Reset Procedure'])
         OR (t.name = 'Unauthorised Access' AND c.name IN ['Role-Based Access Control','Least Privilege','Access Log Review'])
         OR (t.name = 'Service Availability Threat' AND c.name IN ['Health Monitoring','Incident Response','Dependency Resilience'])
         OR (t.name = 'Privilege Escalation' AND c.name IN ['Role-Based Access Control','Least Privilege','Access Log Review'])
         OR (t.name = 'Data Exfiltration' AND c.name IN ['Least Privilege','Access Log Review','Data Loss Prevention'])
         OR (t.name = 'Account Takeover' AND c.name IN ['Multi-Factor Authentication','Password Reset Procedure','Account Lockout'])
         OR (t.name = 'Reconnaissance' AND c.name IN ['Access Log Review','Rate Limiting','Least Privilege'])
      MERGE (c)-[:MITIGATES]->(t)
      WITH DISTINCT t
      MATCH (d:Document {name: 'RVAS Incident Response Procedure'})
      MERGE (d)-[:SUPPORTS_RESPONSE_TO]->(t)
      WITH t
      MATCH (mitre:Document {name: 'MITRE ATT&CK Password Guessing (T1110.001)'})
      WHERE t.name = 'Credential Attack'
      MERGE (mitre)-[:DESCRIBES]->(t)
      MERGE (mitre)-[:SUPPORTS_RESPONSE_TO]->(t)
    `);
    await session.run(`
      MATCH (g:Service {name:'api-gateway'}), (u:Service {name:'user-service'}), (v:Service {name:'visitor-service'}), (a:Service {name:'access-service'})
      MERGE (g)-[:DEPENDS_ON]->(u)
      MERGE (g)-[:DEPENDS_ON]->(v)
      MERGE (g)-[:DEPENDS_ON]->(a)
      MERGE (a)-[:DEPENDS_ON]->(v)
      MERGE (g)-[:EXPOSES]->(:Endpoint {path:'/api/auth/login'})
      MERGE (g)-[:EXPOSES]->(:Endpoint {path:'/api/visitors'})
      MERGE (g)-[:EXPOSES]->(:Endpoint {path:'/api/access'})
      WITH g, u, v, a
      MATCH (asset:Asset {name:'RVAS application environment'})
      MERGE (g)-[:RUNS_ON]->(asset)
      MERGE (u)-[:RUNS_ON]->(asset)
      MERGE (v)-[:RUNS_ON]->(asset)
      MERGE (a)-[:RUNS_ON]->(asset)
      WITH g, u, v, a
      MATCH (t:Threat), (s:Service)
      WHERE (t.name = 'Credential Attack' AND s.name = 'user-service')
         OR (t.name = 'Unauthorised Access' AND s.name IN ['api-gateway','access-service'])
         OR (t.name = 'Service Availability Threat' AND s.name IN ['api-gateway','user-service','visitor-service','access-service'])
      MERGE (t)-[:TARGETS]->(s)
    `);
    await session.run(`
      MATCH (d:Document {name:'RVAS Incident Response Procedure'}), (c:Control)
      WHERE c.name IN ['Account Lockout','Multi-Factor Authentication','Password Reset Procedure','Role-Based Access Control','Least Privilege','Access Log Review','Health Monitoring','Incident Response','Dependency Resilience','Data Loss Prevention','Rate Limiting']
      MERGE (d)-[:DESCRIBES]->(c)
    `);
    return true;
  } finally { await session.close(); }
}

app.get('/health', async (_req, res) => {
  let neo4jStatus = 'not-configured';
  if (driver) {
    try { await driver.verifyConnectivity(); neo4jStatus = graphReady ? 'connected' : 'reachable'; }
    catch { neo4jStatus = 'unavailable'; }
  }
  res.status(200).json({ service: 'soc-service', status: 'healthy', neo4j: neo4jStatus, localLlm: { provider: 'Ollama', enabled: LOCAL_LLM_CONFIG.enabled, model: LOCAL_LLM_CONFIG.model, baseUrlConfigured: Boolean(LOCAL_LLM_CONFIG.baseUrl) }, events: events.length, alerts: alerts.length, timestamp: new Date().toISOString() });
});

app.post('/api/soc/events', async (req, res) => {
  if (!req.body || typeof req.body !== 'object') return res.status(400).json({ error: 'A JSON event object is required.' });
  try { const result = await ingest(req.body, 'api'); res.status(201).json({ ok: true, ...result }); }
  catch (err) { res.status(500).json({ error: 'Event ingestion failed', message: err.message }); }
});
function plainNeoValue(value) {
  if (neo4j.isInt(value)) return value.toNumber();
  if (Array.isArray(value)) return value.map(plainNeoValue);
  if (value && typeof value === 'object') {
    if (value instanceof Date) return value.toISOString();
    return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, plainNeoValue(child)]));
  }
  return value;
}

function recordToPlainObject(record) {
  return Object.fromEntries(Object.entries(record.toObject()).map(([key, value]) => [key, plainNeoValue(value)]));
}

function toCount(value) {
  return neo4j.isInt(value) ? value.toNumber() : Number(value || 0);
}

// The SOC event table is for meaningful security/operational activity, not
// routine observability traffic. Do not delete these events from storage or
// stop health monitoring; filter them only from the table/API response.
const SOC_EVENT_VISIBILITY_FILTER = `
  toUpper(coalesce(e.eventType, '')) <> 'SERVICE_HEALTH'
  AND toLower(coalesce(e.source, '')) <> 'health-monitor'
  AND (toLower(coalesce(e.source, '')) = 'supabase-security'
    OR NOT toLower(split(coalesce(e.endpoint, ''), '?')[0]) =~ '^/(health|metrics)/?$')
`;

function isDisplayableSocEvent(event = {}) {
  const eventType = String(event.eventType || '').toUpperCase();
  const source = String(event.source || '').toLowerCase();
  const endpoint = String(event.endpoint || event.path || '/')
    .split(/[?#]/, 1)[0]
    .toLowerCase()
    .replace(/\/+$/, '') || '/';

  // Hide all monitoring events and all /health or /metrics traffic from the
  // SOC event list, regardless of whether the request succeeded or failed.
  if (eventType === 'SERVICE_HEALTH' || source === 'health-monitor') return false;
  // Supabase security records use /health as their source-system context, but
  // they are meaningful incidents rather than routine health probes.
  if (source === 'supabase-security') return true;
  if (endpoint === '/health' || endpoint === '/metrics') return false;
  // Keep genuine failures raised by application endpoints visible.
  return true;
}

async function getGraphCount(session, label) {
  const result = await session.run(`MATCH (n:${label}) RETURN count(n) AS total`);
  return result.records.length ? toCount(result.records[0].get('total')) : 0;
}

// The Neo4j graph is the primary source for SOC views. JSONL is retained as a
// recoverable fallback, so existing records remain available if the graph is
// temporarily unreachable; no stored records are deleted by these endpoints.
app.get('/api/soc/events', async (req, res) => {
  const allRecords = String(req.query.limit || '').toLowerCase() === 'all';
  const limit = allRecords ? null : Math.trunc(Math.min(Math.max(Number(req.query.limit || 100) || 100, 1), 10000));
  // Neo4j requires an Integer for a parameter used by LIMIT. The JS driver
  // can serialise a plain number as a Float (for example, 50.0), which Neo4j
  // rejects even though the value is mathematically whole.
  const neo4jLimit = limit === null ? null : neo4j.int(limit);
  const eventLimitClause = allRecords ? '' : 'LIMIT $limit';
  if (driver && graphReady) {
    const session = driver.session();
    try {
      const result = await session.run(`
        MATCH (e:Event)
        WHERE ${SOC_EVENT_VISIBILITY_FILTER}
        OPTIONAL MATCH (e)-[:GENERATED_BY]->(s:Service)
        OPTIONAL MATCH (e)-[:TARGETED]->(ep:Endpoint)
        OPTIONAL MATCH (u:User {userId: e.userId})
        RETURN e.eventId AS eventId, e.timestamp AS timestamp,
          coalesce(s.name, e.serviceName, 'unknown-service') AS serviceName,
          e.eventType AS eventType, e.severity AS severity, e.userId AS userId,
          coalesce(e.userEmail, u.email, u.username) AS userEmail,
          e.userRole AS userRole, e.sourceIp AS sourceIp,
          coalesce(ep.path, e.endpoint, '/') AS endpoint,
          e.httpMethod AS httpMethod, e.statusCode AS statusCode,
          e.message AS message, e.correlationId AS correlationId,
          e.affectedEntity AS affectedEntity, e.source AS source
        ORDER BY e.timestamp DESC ${eventLimitClause}
      `, allRecords ? {} : { limit: neo4jLimit });
      const countResult = await session.run(`
        MATCH (e:Event)
        WHERE ${SOC_EVENT_VISIBILITY_FILTER}
        RETURN count(e) AS count
      `);
      const count = countResult.records.length ? toCount(countResult.records[0].get('count')) : 0;
      const graphEvents = [...new Map(
        result.records
          .map(recordToPlainObject)
          .filter(isDisplayableSocEvent)
          .map(event => [event.eventId, event])
      ).values()];
      if (graphEvents.length || count === 0 && events.length === 0) {
        return res.json({ source: 'neo4j', count, events: graphEvents });
      }
      // Preserve historical JSONL records if the graph has not yet been
      // populated, while still clearly identifying the fallback source.
      if (count === 0) {
        const visibleFallbackEvents = events.filter(isDisplayableSocEvent);
        return res.json({ source: 'jsonl-fallback', count: visibleFallbackEvents.length, events: (allRecords ? visibleFallbackEvents : visibleFallbackEvents.slice(-limit)).reverse() });
      }
      return res.json({ source: 'neo4j', count, events: graphEvents });
    } catch (err) {
      console.error('[SOC] Neo4j event retrieval failed; using persisted JSONL fallback:', err.message);
    } finally { await session.close(); }
  }
  const visibleFallbackEvents = events.filter(isDisplayableSocEvent);
  res.json({ source: 'jsonl-fallback', count: visibleFallbackEvents.length, events: (allRecords ? visibleFallbackEvents : visibleFallbackEvents.slice(-limit)).reverse() });
});

app.get('/api/soc/alerts', async (req, res) => {
  const allRecords = String(req.query.limit || '').toLowerCase() === 'all';
  const limit = allRecords ? null : Math.trunc(Math.min(Math.max(Number(req.query.limit || 100) || 100, 1), 10000));
  const neo4jLimit = limit === null ? null : neo4j.int(limit);
  const alertLimitClause = allRecords ? '' : 'LIMIT $limit';
  if (driver && graphReady) {
    const session = driver.session();
    try {
      const result = await session.run(`
        MATCH (a:Alert)
        OPTIONAL MATCH (a)-[:AFFECTS]->(s:Service)
        WITH a, head(collect(DISTINCT s.name)) AS service
        OPTIONAL MATCH (u:User)-[:ASSOCIATED_WITH]->(a)
        WITH a, service, head(collect(DISTINCT u.userId)) AS linkedUserId
        OPTIONAL MATCH (e:Event)-[:CREATED_ALERT]->(a)
        WITH a, service, linkedUserId, collect(DISTINCT e.eventId) AS relatedEvents
        RETURN a.alertId AS alertId, a.timestamp AS timestamp,
          a.ruleName AS ruleName, a.severity AS severity, a.status AS status,
          a.description AS description, coalesce(service, a.affectedService, 'unknown-service') AS affectedService,
          coalesce(linkedUserId, a.affectedUser) AS affectedUser,
          a.affectedEntity AS affectedEntity, a.recommendedAction AS recommendedAction,
          a.incidentId AS incidentId, coalesce(a.correlatedAlertIds, []) AS correlatedAlertIds,
          a.resolvedAt AS resolvedAt,
          relatedEvents
        ORDER BY a.timestamp DESC ${alertLimitClause}
      `, allRecords ? {} : { limit: neo4jLimit });
      const count = await getGraphCount(session, 'Alert');
      const graphAlerts = result.records.map(recordToPlainObject);
      if (graphAlerts.length || count === 0 && alerts.length === 0) {
        return res.json({ source: 'neo4j', count, alerts: graphAlerts });
      }
      if (count === 0) return res.json({ source: 'jsonl-fallback', count: alerts.length, alerts: allRecords ? alerts : alerts.slice(0, limit) });
      return res.json({ source: 'neo4j', count, alerts: graphAlerts });
    } catch (err) {
      console.error('[SOC] Neo4j alert retrieval failed; using persisted JSONL fallback:', err.message);
    } finally { await session.close(); }
  }
  res.json({ source: 'jsonl-fallback', count: alerts.length, alerts: allRecords ? alerts : alerts.slice(0, limit) });
});

app.post('/api/soc/alerts/:alertId/resolve', async (req, res) => {
  const alertId = String(req.params.alertId || '').trim();
  const alert = alerts.find(item => item.alertId === alertId);
  if (!alert) return res.status(404).json({ error: 'Alert not found.' });

  const resolvedAt = alert.resolvedAt || new Date().toISOString();
  alert.status = 'RESOLVED';
  alert.resolvedAt = resolvedAt;
  rewriteJsonLines(ALERT_LOG, alerts);

  if (driver && graphReady) {
    const session = driver.session();
    try {
      await session.run(`
        MATCH (a:Alert {alertId: $alertId})
        SET a.status = 'RESOLVED', a.resolvedAt = $resolvedAt
      `, { alertId, resolvedAt });
    } catch (err) {
      console.error('[SOC] Neo4j alert resolution update failed:', err.message);
      return res.status(502).json({ error: 'Alert was updated locally, but Neo4j could not be updated.', alert });
    } finally { await session.close(); }
  }

  return res.json({ ok: true, alert });
});

const QUERY_CATALOG = [
  { id: 'alerts-by-service', label: 'Alerts affecting services', description: 'Review the latest alerts, affected services, threats, related events, controls and response procedures.', cypher: `
    MATCH (a:Alert)-[:AFFECTS]->(s:Service)
    OPTIONAL MATCH (a)-[:INDICATES]->(t:Threat)
    OPTIONAL MATCH (e:Event)-[:CREATED_ALERT]->(a)
    OPTIONAL MATCH (c:Control)-[:MITIGATES]->(t)
    OPTIONAL MATCH (d:Document)-[:SUPPORTS_RESPONSE_TO]->(t)
    RETURN a.timestamp AS timestamp, a.alertId AS alertId, a.ruleName AS ruleName,
      a.severity AS severity, a.status AS status, a.description AS description,
      a.recommendedAction AS recommendedAction, s.name AS service, t.name AS threat,
      collect(DISTINCT c.name) AS controls, collect(DISTINCT e.eventId) AS eventIds,
      collect(DISTINCT d.name) AS documents
    ORDER BY a.timestamp DESC LIMIT 50`
  },
  { id: 'high-alert-users', label: 'Users linked to high-severity alerts', description: 'Find users associated with high-severity alerts and show their related services and threats.', cypher: `
    MATCH (u:User)-[:ASSOCIATED_WITH]->(a:Alert)
    WHERE a.severity = 'HIGH'
    OPTIONAL MATCH (a)-[:INDICATES]->(t:Threat)
    OPTIONAL MATCH (a)-[:AFFECTS]->(s:Service)
    OPTIONAL MATCH (e:Event)-[:CREATED_ALERT]->(a)
    OPTIONAL MATCH (c:Control)-[:MITIGATES]->(t)
    OPTIONAL MATCH (d:Document)-[:SUPPORTS_RESPONSE_TO]->(t)
    RETURN u.userId AS userId, a.alertId AS alertId, a.timestamp AS timestamp,
      a.ruleName AS ruleName, a.severity AS severity, s.name AS service,
      t.name AS threat, collect(DISTINCT e.eventId) AS eventIds,
      collect(DISTINCT c.name) AS controls, collect(DISTINCT d.name) AS documents
    ORDER BY a.timestamp DESC LIMIT 50`
  },
  { id: 'threats-by-service', label: 'Threats linked to services', description: 'Identify threats connected to affected services through alerts.', cypher: `
    MATCH (a:Alert)-[:AFFECTS]->(s:Service), (a)-[:INDICATES]->(t:Threat)
    OPTIONAL MATCH (e:Event)-[:CREATED_ALERT]->(a)
    OPTIONAL MATCH (c:Control)-[:MITIGATES]->(t)
    OPTIONAL MATCH (d:Document)-[:SUPPORTS_RESPONSE_TO]->(t)
    RETURN a.alertId AS alertId, a.timestamp AS timestamp, a.ruleName AS ruleName,
      a.severity AS severity, s.name AS service, t.name AS threat,
      collect(DISTINCT e.eventId) AS eventIds, collect(DISTINCT c.name) AS controls,
      collect(DISTINCT d.name) AS documents
    ORDER BY a.timestamp DESC LIMIT 50`
  },
  { id: 'controls-for-alerts', label: 'Controls for alerts and threats', description: 'Retrieve controls and response procedures for threats linked to alerts, while also showing reference threat controls when no alert exists.', cypher: `
    MATCH (c:Control)-[:MITIGATES]->(t:Threat)
    OPTIONAL MATCH (a:Alert)-[:INDICATES]->(t)
    OPTIONAL MATCH (d:Document)-[:SUPPORTS_RESPONSE_TO]->(t)
    RETURN t.name AS threat, collect(DISTINCT a.alertId) AS alertIds,
      collect(DISTINCT c.name) AS controls,
      collect(DISTINCT d.name) AS documents
    ORDER BY threat`
  },
  { id: 'dependency-impact', label: 'Service dependency impact', description: 'Trace the service dependency paths modelled in the graph.', cypher: `
    MATCH p=(s:Service {name:'api-gateway'})-[:DEPENDS_ON*1..3]->(dependent:Service)
    RETURN [n IN nodes(p) | n.name] AS dependencyPath LIMIT 50`
  }
];

// A focused, one-alert retrieval is used for general incident investigation so
// the RAG answer is not built from dozens of repeated alert rows.
const RAG_QUERY_CATALOG = [
  { id: 'alert-investigation', label: 'Latest alert investigation', description: 'Retrieve the latest alert and its connected evidence, or a specific alert when its ID is in the question.', cypher: `
    MATCH (a:Alert)
    WHERE $alertId IS NULL OR a.alertId = $alertId
    WITH a ORDER BY a.timestamp DESC LIMIT 1
    OPTIONAL MATCH (a)-[:AFFECTS]->(s:Service)
    OPTIONAL MATCH (a)-[:INDICATES]->(t:Threat)
    OPTIONAL MATCH (e:Event)-[:CREATED_ALERT]->(a)
    OPTIONAL MATCH (c:Control)-[:MITIGATES]->(t)
    OPTIONAL MATCH (d:Document)-[:SUPPORTS_RESPONSE_TO]->(t)
    RETURN a.timestamp AS timestamp, a.alertId AS alertId, a.ruleName AS ruleName,
      a.severity AS severity, a.status AS status, a.description AS description,
      a.recommendedAction AS recommendedAction, a.affectedUser AS userId,
      coalesce(s.name, a.affectedService) AS service, t.name AS threat,
      collect(DISTINCT c.name) AS controls, collect(DISTINCT e.eventId) AS eventIds,
      collect(DISTINCT CASE WHEN e IS NULL THEN null ELSE {
        eventId: e.eventId, timestamp: e.timestamp, eventType: e.eventType,
        serviceName: e.serviceName, severity: e.severity, userId: e.userId,
        sourceIp: e.sourceIp, endpoint: e.endpoint, statusCode: e.statusCode,
        message: e.message
      } END) AS relatedEventRecords,
      collect(DISTINCT d.name) AS documents`
  },
  { id: 'event-investigation', label: 'Event investigation', description: 'Retrieve a specific security or operational event and its connected alert, threat and controls.', cypher: `
    MATCH (e:Event)
    WHERE $eventId IS NULL OR e.eventId = $eventId
    WITH e ORDER BY e.timestamp DESC LIMIT 1
    OPTIONAL MATCH (e)-[:GENERATED_BY]->(s:Service)
    OPTIONAL MATCH (e)-[:TARGETED]->(ep:Endpoint)
    OPTIONAL MATCH (e)-[:CREATED_ALERT]->(a:Alert)
    OPTIONAL MATCH (a)-[:INDICATES]->(t:Threat)
    OPTIONAL MATCH (c:Control)-[:MITIGATES]->(t)
    RETURN e.eventId AS eventId, e.timestamp AS timestamp, e.eventType AS eventType,
      e.severity AS severity, coalesce(s.name, e.serviceName) AS service,
      coalesce(ep.path, e.endpoint) AS endpoint, e.statusCode AS statusCode,
      e.userId AS userId, e.sourceIp AS sourceIp, e.message AS message,
      a.alertId AS alertId, a.ruleName AS ruleName, a.status AS alertStatus,
      t.name AS threat, collect(DISTINCT c.name) AS controls`
  }
];

function browserGraphQuery(selectedId, alertId, eventId) {
  if (selectedId === 'dependency-impact') {
    return [
      "MATCH p=(s:Service {name:'api-gateway'})-[:DEPENDS_ON*1..3]->(dependent:Service)",
      "RETURN p",
    ].join("\n");
  }

  if (selectedId === 'controls-for-alerts') {
    return [
      "MATCH p=(c:Control)-[:MITIGATES]->(t:Threat)",
      "RETURN p",
    ].join("\n");
  }

  if (selectedId === 'high-alert-users') {
    return [
      "MATCH p=(u:User)-[:ASSOCIATED_WITH]->(a:Alert)-[:INDICATES|AFFECTS]-(x)",
      "WHERE a.severity = 'HIGH'",
      "RETURN p",
    ].join("\n");
  }

  if (selectedId === 'threats-by-service') {
    return [
      "MATCH p=(a:Alert)-[:INDICATES]->(t:Threat)-[:TARGETS]->(s:Service)",
      "RETURN p",
    ].join("\n");
  }

  const escapedEventId = eventId
    ? String(eventId).replace(/\\/g, '\\\\').replace(/'/g, "\\'")
    : null;
  if (selectedId === 'event-investigation') {
    return escapedEventId
      ? [
          "MATCH p=(e:Event {eventId: '" + escapedEventId + "'})-[*1..2]-(connected)",
          "RETURN p",
        ].join("\n")
      : [
          "MATCH (e:Event)",
          "WITH e ORDER BY e.timestamp DESC LIMIT 1",
          "MATCH p=(e)-[*1..2]-(connected)",
          "RETURN p",
        ].join("\n");
  }

  const escapedAlertId = alertId
    ? String(alertId).replace(/\\\\/g, '\\\\\\\\').replace(/'/g, "\\\\'")
    : null;

  return escapedAlertId
    ? [
        "MATCH p=(a:Alert {alertId: '" + escapedAlertId + "'})-[*1..2]-(connected)",
        "RETURN p",
      ].join("\n")
    : [
        "MATCH (a:Alert)",
        "WITH a ORDER BY a.timestamp DESC LIMIT 1",
        "MATCH p=(a)-[*1..2]-(connected)",
        "RETURN p",
      ].join("\n");
}

// Neo4j execution remains parameterised, but provide a copyable version with
// the actual investigation identifier visible to the presenter.
function renderCypherWithParameters(cypher, parameters = {}) {
  let rendered = String(cypher);
  // Make the two focused investigation queries especially clear when copied
  // into Neo4j Browser: show the concrete equality filter rather than the
  // parameter-null fallback used during execution.
  if (parameters.alertId) {
    rendered = rendered.replace(
      /WHERE\s+\$alertId\s+IS\s+NULL\s+OR\s+a\.alertId\s*=\s*\$alertId/i,
      `WHERE a.alertId = '${String(parameters.alertId).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`,
    );
  }
  if (parameters.eventId) {
    rendered = rendered.replace(
      /WHERE\s+\$eventId\s+IS\s+NULL\s+OR\s+e\.eventId\s*=\s*\$eventId/i,
      `WHERE e.eventId = '${String(parameters.eventId).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`,
    );
  }
  return rendered.replace(/\$([A-Za-z_][A-Za-z0-9_]*)/g, (match, name) => {
    if (!Object.prototype.hasOwnProperty.call(parameters, name)) return match;
    const value = parameters[name];
    if (value === null || value === undefined) return 'NULL';
    return `'${String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
  });
}

app.get('/api/soc/graph/queries', (_req, res) => res.json(QUERY_CATALOG.map(({ id, label, description }) => ({ id, label, description }))));
app.get('/api/soc/detection-rules', (_req, res) => res.json(DETECTION_RULE_CATALOG));
app.post('/api/soc/graph/queries/:id/run', async (req, res) => {
  const query = QUERY_CATALOG.find(q => q.id === req.params.id);
  if (!query) return res.status(404).json({ error: 'Unknown graph query.' });
  if (!driver) return res.status(503).json({ error: 'Neo4j is not configured. Set NEO4J_URI, NEO4J_USERNAME and NEO4J_PASSWORD.' });
  const session = driver.session();
  try {
    const result = await session.run(query.cypher);
    const rows = result.records.map(recordToPlainObject);
    const retrievedRelationships = query.id === 'dependency-impact' ? ['DEPENDS_ON'] : [];
    res.json({ query: query.label, cypher: query.cypher, rowCount: rows.length, rows, retrievedRelationships });
  }
  catch (err) { res.status(500).json({ error: 'Graph query failed', message: err.message }); }
  finally { await session.close(); }
});

app.post('/api/soc/rag/ask', async (req, res) => {
  const question = String(req.body?.question || '').trim();
  if (!question) return res.status(400).json({ error: 'question is required' });
  if (!driver) return res.status(503).json({ error: 'Neo4j is not configured. The RAG answer requires graph evidence.' });
  const ragCatalog = [...RAG_QUERY_CATALOG, ...QUERY_CATALOG];
  const requestedQueryId = String(req.body?.queryId || '').trim();
  const selected = requestedQueryId
    ? ragCatalog.find(query => query.id === requestedQueryId)
    : selectGraphQuery(question, ragCatalog);
  if (!selected) return res.status(500).json({ error: 'No GraphRAG query is configured.' });
  const explicitAlertId = question.match(/alert-[a-z0-9-]+/i)?.[0] || null;
  // Event identifiers are not all UUIDs. Coverage/demo events can use names
  // such as demo-rule-coverage-endpoint-scan-4, so capture the identifier
  // immediately following the word "event" as well as the normal evt-* form.
  const explicitEventId = question.match(/\bevent\s+([a-z0-9][a-z0-9-]*)/i)?.[1]
    || question.match(/evt-[a-z0-9-]+/i)?.[0]
    || null;
  const browserCypher = browserGraphQuery(selected.id, explicitAlertId, explicitEventId);
  const session = driver.session();
  try {
    const params = selected.id === 'alert-investigation'
      ? { alertId: explicitAlertId }
      : selected.id === 'event-investigation'
        ? { eventId: explicitEventId }
        : {};
    const result = await session.run(selected.cypher, params);
    const rows = result.records.map(recordToPlainObject);
    const evidence = buildGraphEvidence(selected, rows);
    const templateAnswer = answerFromGraph(question, rows);
    const generated = await generateAnswerWithLocalLlm({
      question,
      rows,
      fallbackAnswer: templateAnswer,
      config: LOCAL_LLM_CONFIG,
    });
    const retrievalMethod = generated.answerSource === 'local-llm'
      ? `Cypher-based GraphRAG: Neo4j retrieved the evidence and the local Ollama model ${generated.model} generated the answer from those rows.`
      : `Cypher-based GraphRAG with template fallback: Neo4j retrieved the evidence; ${generated.note}`;
    evidence.confidence = rows.length
      ? `Evidence rows were returned by Neo4j. ${generated.answerSource === 'local-llm' ? 'The local LLM was grounded in those rows; verify the displayed evidence for the supporting records.' : 'The answer was constructed from graph records without an LLM completion.'}`
      : 'No matching graph records were retrieved, so no graph-supported answer can be generated.';
    evidence.retrievalExplanation = `${evidence.retrievalExplanation} Answer generation: ${generated.answerSource}; model: ${generated.model}. ${generated.note}`;
    // Keep the investigation target visible alongside the parameterised Cypher.
    // This proves that an explicit alert/event question was bound to the
    // requested identifier instead of silently analysing the latest record.
    const investigationTarget = selected.id === 'alert-investigation'
      ? { alertId: explicitAlertId }
      : selected.id === 'event-investigation'
        ? { eventId: explicitEventId }
        : {};
    if (Object.keys(investigationTarget).length) {
      evidence.structuredEvidence = {
        ...evidence.structuredEvidence,
        requestedTarget: investigationTarget,
      };
    }
    const renderedCypher = renderCypherWithParameters(selected.cypher, params);
    res.json({
      question,
      answer: generated.answer,
      answerSource: generated.answerSource,
      llmModel: generated.model,
      retrievalMethod,
      queryUsed: selected.label,
      // cypher is the copyable, concrete query shown in the UI.
      cypher: renderedCypher,
      parameterizedCypher: selected.cypher,
      queryParameters: params,
      investigationTarget,
      browserCypher,
      evidence: { ...evidence, retrievedRows: rows },
    });
  } catch (err) { res.status(500).json({ error: 'RAG retrieval failed', message: err.message }); }
  finally { await session.close(); }
});

async function pollServiceHealth() {
  const configured = (process.env.SERVICE_HEALTH_URLS || 'user-service=http://user-service:4001/health,visitor-service=http://visitor-service:4002/health,access-service=http://access-service:4003/health,api-gateway=http://gateway:8080/health')
    .split(',').map(part => part.trim()).filter(Boolean);
  for (const item of configured) {
    const separator = item.indexOf('=');
    const name = separator > 0 ? item.slice(0, separator) : 'unknown-service';
    const url = separator > 0 ? item.slice(separator + 1) : item;
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(2500) });
      await ingest({ serviceName: name, eventType: response.ok ? 'SERVICE_HEALTH' : 'SERVICE_FAILURE', severity: response.ok ? 'LOW' : 'HIGH', endpoint: '/health', httpMethod: 'GET', statusCode: response.status, message: response.ok ? `${name} health check passed` : `${name} health check returned HTTP ${response.status}`, source: 'health-monitor', affectedEntity: name }, 'health-monitor');
    } catch (error) {
      await ingest({ serviceName: name, eventType: 'SERVICE_FAILURE', severity: 'HIGH', endpoint: '/health', httpMethod: 'GET', statusCode: 503, message: `${name} health check failed: ${error.message}`, source: 'health-monitor', affectedEntity: name }, 'health-monitor');
    }
  }
}

app.listen(PORT, async () => {
  console.log(`[SOC] SOC Service listening on ${PORT}`);
  if (driver) {
    for (let attempt = 1; attempt <= 20; attempt++) {
      try { await driver.verifyConnectivity(); graphReady = await seedGraph(); console.log('[SOC] Neo4j connected and base knowledge graph seeded.'); break; }
      catch (err) { console.error(`[SOC] Neo4j connection attempt ${attempt}/20 failed: ${err.message}`); await new Promise(resolve => setTimeout(resolve, 3000)); }
    }
  } else console.warn('[SOC] Neo4j settings missing; JSONL event/alert logging remains available, graph features will report unavailable.');
  await pollServiceHealth();
  setInterval(() => { void pollServiceHealth().catch(err => console.error('[SOC] Health polling failed:', err.message)); }, 30000).unref();
});

async function shutdown() {
  if (driver) await driver.close().catch(() => {});
  process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

