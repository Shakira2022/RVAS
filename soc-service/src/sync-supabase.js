'use strict';

// Synchronises the real Supabase/Postgres operational records into the SOC
// event stream. It is intentionally additive and idempotent: it never deletes
// SOC records and uses the source row UUID in every event ID.
const { Client } = require('pg');

const baseUrl = String(process.env.SOC_URL || 'http://127.0.0.1:4004').replace(/\/$/, '');
const dbUrl = process.env.SUPABASE_DB_URL;

if (!dbUrl) throw new Error('SUPABASE_DB_URL is required to synchronise Supabase records.');

function iso(value) {
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function jsonObject(value) {
  if (!value) return {};
  if (typeof value === 'object') return value;
  try { return JSON.parse(value); } catch { return {}; }
}

function detailText(value) {
  const parsed = jsonObject(value);
  return Object.entries(parsed)
    .filter(([key]) => !/password|token|secret/i.test(key))
    .map(([key, item]) => `${key}=${typeof item === 'object' ? JSON.stringify(item) : item}`)
    .join(', ');
}

function authEvent(row) {
  const type = String(row.event_type || '').toUpperCase();
  const failed = type === 'LOGIN_FAILED';
  const blocked = type === 'LOGIN_BLOCKED_UNVERIFIED_EMAIL';
  const statusCode = failed ? 401 : blocked ? 403 : 200;
  const eventType = failed ? 'FAILED_LOGIN' : blocked ? 'UNAUTHORISED_ACCESS' : type || 'AUTH_EVENT';
  const detail = detailText(row.details);
  return {
    eventId: `supabase-auth-${row.id}`,
    timestamp: iso(row.created_at),
    serviceName: 'user-service',
    eventType,
    severity: failed || blocked ? 'MEDIUM' : 'LOW',
    userId: row.user_id || null,
    userEmail: row.email || null,
    userRole: row.user_role || null,
    sourceIp: row.ip_address || null,
    endpoint: type.startsWith('LOGIN') ? '/api/auth/login' : `/api/auth/${type.toLowerCase().replace(/_/g, '-')}`,
    httpMethod: 'POST',
    statusCode,
    message: `Supabase auth event ${type}${detail ? ` (${detail})` : ''}.`,
    correlationId: `supabase-auth-correlation-${row.id}`,
    affectedEntity: row.email || row.user_id || type,
    source: 'supabase-auth',
  };
}

function securityEvent(row) {
  const metadata = jsonObject(row.metadata);
  const serviceName = metadata.targetService || 'access-service';
  const failed = String(row.severity || '').toUpperCase() !== 'LOW';
  return {
    eventId: `supabase-security-${row.id}`,
    timestamp: iso(row.created_at),
    serviceName,
    eventType: failed ? 'SERVICE_FAILURE' : 'SECURITY_EVENT',
    severity: String(row.severity || 'LOW').toUpperCase(),
    userId: row.user_id || null,
    userEmail: metadata.actorEmail || null,
    userRole: metadata.actorRole || null,
    sourceIp: row.source_ip || null,
    endpoint: '/health',
    httpMethod: 'GET',
    statusCode: failed ? 503 : 200,
    message: `Supabase security event ${row.event_type}: ${row.description}`,
    correlationId: `supabase-security-correlation-${row.id}`,
    affectedEntity: metadata.targetService || row.event_type,
    source: 'supabase-security',
  };
}

function accessEvent(row) {
  const denied = String(row.decision || '').toUpperCase() === 'DENIED';
  return {
    eventId: `supabase-access-${row.id}`,
    timestamp: iso(row.event_time || row.created_at),
    serviceName: 'access-service',
    eventType: denied ? 'UNAUTHORISED_ACCESS' : `ACCESS_${String(row.event_type || 'VALIDATION').toUpperCase()}`,
    severity: denied ? 'MEDIUM' : 'LOW',
    userId: row.performed_by || null,
    userEmail: null,
    userRole: null,
    sourceIp: row.source_ip || null,
    endpoint: `/api/access/${String(row.event_type || 'validation').toLowerCase()}`,
    httpMethod: 'POST',
    statusCode: denied ? 403 : 200,
    message: `Supabase access event ${row.event_type}: ${row.decision}${row.reason ? ` (${row.reason})` : ''}.`,
    correlationId: `supabase-access-correlation-${row.id}`,
    affectedEntity: row.access_code || row.visitor_id || 'access-decision',
    source: 'supabase-access',
  };
}

function visitEvent(row) {
  const status = String(row.status || 'UNKNOWN').toUpperCase();
  const approved = status === 'APPROVED';
  const actorId = approved ? (row.approved_by || row.host_user_id) : row.host_user_id;
  const actorEmail = approved ? (row.approved_by_email || row.host_email) : row.host_email;
  return {
    eventId: `supabase-visit-${row.id}`,
    timestamp: iso(row.updated_at || row.created_at),
    serviceName: 'visitor-service',
    eventType: `VISIT_${status}`,
    severity: status === 'REJECTED' ? 'MEDIUM' : 'LOW',
    userId: actorId || null,
    userEmail: actorEmail || null,
    userRole: approved ? 'SECURITY' : null,
    sourceIp: null,
    endpoint: '/api/visitors',
    httpMethod: 'POST',
    statusCode: status === 'REJECTED' ? 403 : 200,
    message: `Supabase visitor record ${row.id} is ${status} for ${row.visitor_name} at ${row.residence}${approved && row.host_email ? ` for host ${row.host_email}` : ''}.`,
    correlationId: `supabase-visit-correlation-${row.id}`,
    affectedEntity: row.access_code || row.visitor_name || row.id,
    source: 'supabase-visits',
  };
}

function visitCreatedEvent(row) {
  return {
    eventId: `supabase-visit-created-${row.id}`,
    timestamp: iso(row.created_at),
    serviceName: 'visitor-service',
    eventType: 'VISIT_CREATED',
    severity: 'LOW',
    userId: row.host_user_id || null,
    userEmail: row.host_email || null,
    userRole: null,
    sourceIp: null,
    endpoint: '/api/visitors',
    httpMethod: 'POST',
    statusCode: 201,
    message: `Supabase visitor record ${row.id} was created for ${row.visitor_name} at ${row.residence}.`,
    correlationId: `supabase-visit-created-correlation-${row.id}`,
    affectedEntity: row.access_code || row.visitor_name || row.id,
    source: 'supabase-visits',
  };
}

async function getExistingIds() {
  const response = await fetch(`${baseUrl}/api/soc/events?limit=all`);
  if (!response.ok) throw new Error(`Could not read SOC events: HTTP ${response.status}`);
  const body = await response.json();
  return new Set((body.events || []).map(item => item.eventId));
}

async function post(event) {
  const response = await fetch(`${baseUrl}/api/soc/events`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(event),
  });
  if (!response.ok) throw new Error(`Event ${event.eventId} failed: HTTP ${response.status} ${await response.text()}`);
}

async function main() {
  const client = new Client({ connectionString: dbUrl, ssl: { rejectUnauthorized: false } });
  await client.connect();
  try {
    // Keep one query in flight per client. This avoids the pg client
    // concurrency warning while preserving the source ordering in each table.
    const queries = [
      await client.query(`SELECT a.*, u.role AS user_role FROM authsvc.auth_events a LEFT JOIN authsvc.users u ON u.id = a.user_id ORDER BY a.created_at ASC`),
      await client.query(`SELECT s.* FROM accesssvc.security_events s ORDER BY s.created_at ASC`),
      await client.query(`SELECT a.* FROM accesssvc.access_events a ORDER BY COALESCE(a.event_time, a.created_at) ASC`),
      await client.query(`SELECT v.* FROM visitorsvc.visits v ORDER BY COALESCE(v.updated_at, v.created_at) ASC`),
    ];
    const records = [
      ...queries[0].rows.map(authEvent),
      ...queries[1].rows.map(securityEvent),
      ...queries[2].rows.map(accessEvent),
      ...queries[3].rows.flatMap((row) => [visitCreatedEvent(row), visitEvent(row)]),
    ].sort((left, right) => Date.parse(left.timestamp) - Date.parse(right.timestamp));
    const existingIds = await getExistingIds();
    let inserted = 0;
    let skipped = 0;
    for (const record of records) {
      if (existingIds.has(record.eventId)) {
        skipped += 1;
        continue;
      }
      await post(record);
      existingIds.add(record.eventId);
      inserted += 1;
    }
    console.log(JSON.stringify({
      source: 'Supabase/Postgres',
      authEvents: queries[0].rowCount,
      securityEvents: queries[1].rowCount,
      accessEvents: queries[2].rowCount,
      visits: queries[3].rowCount,
      generated: records.length,
      inserted,
      skipped,
      realUserIds: new Set(records.map(record => record.userId).filter(Boolean)).size,
    }, null, 2));
  } finally {
    await client.end();
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
