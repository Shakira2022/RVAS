'use strict';

const path = require('node:path');
const { Client } = require('pg');
const dotenv = require('dotenv');
dotenv.config({ path: path.resolve(process.cwd(), '.env') });
dotenv.config({ path: path.resolve(process.cwd(), '../.env') });

// Creates deterministic, clearly labelled demo records for the SOC console.
// It is safe to run repeatedly: existing demo event IDs are skipped.
const baseUrl = String(process.env.SOC_URL || 'http://127.0.0.1:4004').replace(/\/$/, '');
let users = [];
let userById = new Map();
function userAt(index) { return users[index % users.length]; }
const services = ['api-gateway', 'user-service', 'visitor-service', 'access-service'];
const endpoints = ['/api/auth/login', '/api/visitors', '/api/access', '/api/users/me', '/api/admin/users'];

function event(id, timestamp, overrides = {}) {
  const numericId = Number(id.replace(/\D/g, '') || 0);
  const defaultUser = users[numericId % users.length];
  const record = {
    eventId: `demo-${id}`,
    timestamp: new Date(timestamp).toISOString(),
    serviceName: overrides.serviceName || services[numericId % services.length],
    eventType: 'HTTP_REQUEST',
    severity: 'LOW',
    userId: defaultUser.id,
    userEmail: defaultUser.email,
    sourceIp: `198.51.100.${(numericId % 24) + 10}`,
    endpoint: endpoints[numericId % endpoints.length],
    httpMethod: 'GET',
    statusCode: 200,
    message: 'Synthetic demo event for SOC investigation and detection testing.',
    correlationId: `demo-correlation-${id}`,
    source: 'demo-seed',
    ...overrides,
  };
  if (record.userId && userById.has(record.userId)) record.userEmail = userById.get(record.userId).email;
  return record;
}

function burst(prefix, count, startTime, overrides = {}) {
  return Array.from({ length: count }, (_, index) => event(`${prefix}-${index + 1}`, startTime + index * 15_000, {
    ...overrides,
    correlationId: `demo-correlation-${prefix}-${index + 1}`,
  }));
}

async function post(record) {
  const response = await fetch(`${baseUrl}/api/soc/events`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(record),
  });
  if (!response.ok) throw new Error(`Event ${record.eventId} failed with HTTP ${response.status}: ${await response.text()}`);
  return response.json();
}

async function loadRealUsers() {
  if (!process.env.SUPABASE_DB_URL) throw new Error('SUPABASE_DB_URL is required to populate events with real users.');
  const client = new Client({ connectionString: process.env.SUPABASE_DB_URL, ssl: { rejectUnauthorized: false } });
  await client.connect();
  try {
    const result = await client.query(`
      SELECT id, email
      FROM authsvc.users
      WHERE email IS NOT NULL
      ORDER BY created_at ASC, id ASC
    `);
    users = result.rows.filter((row) => row.id && row.email);
    userById = new Map(users.map((user) => [user.id, user]));
    if (!users.length) throw new Error('No real users were returned from authsvc.users.');
  } finally {
    await client.end();
  }
}

async function main() {
  await loadRealUsers();
  const existingResponse = await fetch(`${baseUrl}/api/soc/events?limit=all`);
  if (!existingResponse.ok) throw new Error(`Could not read existing events: HTTP ${existingResponse.status}`);
  const existing = await existingResponse.json();
  const existingIds = new Set((existing.events || []).map(item => item.eventId));
  const now = Date.now();
  const records = [];

  // Normal operational traffic from many users and services.
  for (let index = 0; index < 180; index += 1) {
    records.push(event(`baseline-${index + 1}`, now - (6 * 60 * 60 * 1000) + index * 110_000, {
      serviceName: services[index % services.length],
      endpoint: endpoints[index % endpoints.length],
      userId: userAt(index).id,
      userEmail: userAt(index).email,
      sourceIp: `198.51.100.${(index % 24) + 10}`,
      message: 'Synthetic normal operational request.',
    }));
  }

  records.push(...burst('failed-login', 6, now - 50 * 60 * 1000, {
    eventType: 'FAILED_LOGIN', severity: 'MEDIUM', serviceName: 'user-service', userId: userAt(0).id,
    userEmail: userAt(0).email, sourceIp: '203.0.113.10', endpoint: '/api/auth/login',
    httpMethod: 'POST', statusCode: 401, message: 'Synthetic repeated failed login attempt.',
  }));
  records.push(...burst('unauthorised', 4, now - 45 * 60 * 1000, {
    eventType: 'UNAUTHORISED_ACCESS', severity: 'MEDIUM', serviceName: 'access-service',
    userId: userAt(3).id, sourceIp: '203.0.113.11', endpoint: '/api/access', statusCode: 403,
    message: 'Synthetic unauthorised access attempt.',
  }));
  records.push(...burst('service-failure', 4, now - 40 * 60 * 1000, {
    eventType: 'SERVICE_FAILURE', severity: 'HIGH', serviceName: 'visitor-service',
    userId: null, sourceIp: '203.0.113.12', endpoint: '/health', statusCode: 503,
    message: 'Synthetic service failure for detection testing.',
  }));
  records.push(...burst('role-change', 3, now - 35 * 60 * 1000, {
    eventType: 'ROLE_CHANGE', severity: 'HIGH', serviceName: 'access-service', userId: userAt(7).id,
    sourceIp: '203.0.113.13', endpoint: '/api/admin/users/role', statusCode: 200,
    affectedEntity: 'role-change', message: 'Synthetic role change requires verification.',
  }));
  records.push(...burst('password-reset', 3, now - 25 * 60 * 1000, {
    eventType: 'PASSWORD_RESET_REQUEST', severity: 'MEDIUM', serviceName: 'user-service', userId: userAt(11).id,
    sourceIp: '203.0.113.15', endpoint: '/api/auth/password-reset', statusCode: 202,
    affectedEntity: 'password-reset', message: 'Synthetic repeated password reset request.',
  }));
  records.push(...burst('admin-denial', 2, now - 20 * 60 * 1000, {
    eventType: 'UNAUTHORISED_ACCESS', severity: 'MEDIUM', serviceName: 'api-gateway', userId: null,
    sourceIp: '203.0.113.16', endpoint: '/api/admin/users', statusCode: 403,
    message: 'Synthetic denied administrative endpoint request.',
  }));
  records.push(...burst('endpoint-scan', 5, now - 15 * 60 * 1000, {
    eventType: 'UNAUTHORISED_ACCESS', severity: 'MEDIUM', serviceName: 'api-gateway', userId: null,
    sourceIp: '203.0.113.17', statusCode: 403, message: 'Synthetic endpoint scanning attempt.',
  }).map((record, index) => ({ ...record, endpoint: `/api/probe/${index + 1}` })));

  // Additional rule-coverage records. These are deliberately labelled and
  // idempotent so every expanded rule has a small, reviewable example in the
  // active SOC database without replacing any existing records.
  records.push(...burst('rule-coverage-role-change', 2, now - 8 * 60 * 1000, {
    eventType: 'ROLE_CHANGE', severity: 'HIGH', serviceName: 'access-service', userId: userAt(13).id,
    sourceIp: '203.0.113.30', endpoint: '/api/admin/users/role', statusCode: 200,
    affectedEntity: 'coverage-role-change', message: 'Rule coverage: repeated role change requires verification.',
  }));
  records.push(...burst('rule-coverage-password-reset', 3, now - 6 * 60 * 1000, {
    eventType: 'PASSWORD_RESET_REQUEST', severity: 'MEDIUM', serviceName: 'user-service', userId: userAt(15).id,
    sourceIp: '203.0.113.32', endpoint: '/api/auth/password-reset', statusCode: 202,
    affectedEntity: 'coverage-password-reset', message: 'Rule coverage: repeated password reset request.',
  }));
  records.push(...burst('rule-coverage-admin-denial', 2, now - 5 * 60 * 1000, {
    eventType: 'UNAUTHORISED_ACCESS', severity: 'MEDIUM', serviceName: 'api-gateway', userId: null,
    sourceIp: '203.0.113.33', endpoint: '/api/admin/users', statusCode: 403,
    message: 'Rule coverage: denied administrative endpoint request.',
  }));
  records.push(...burst('rule-coverage-endpoint-scan', 5, now - 4 * 60 * 1000, {
    eventType: 'UNAUTHORISED_ACCESS', severity: 'MEDIUM', serviceName: 'api-gateway', userId: null,
    sourceIp: '203.0.113.34', statusCode: 403, message: 'Rule coverage: denied endpoint scan request.',
  }).map((record, index) => ({ ...record, endpoint: `/api/coverage-probe/${index + 1}` })));
  records.push(...burst('rule-coverage-visitor-approval', 5, now - 3 * 60 * 1000, {
    eventType: 'VISIT_APPROVED', severity: 'MEDIUM', serviceName: 'visitor-service', userId: userAt(16).id,
    sourceIp: '203.0.113.35', endpoint: '/api/visitors/approve', statusCode: 200,
    affectedEntity: 'coverage-visitor-approval', message: 'Rule coverage: repeated visitor approval requires review.',
  }));
  records.push(...burst('rule-coverage-password-change', 3, now - 2 * 60 * 1000, {
    eventType: 'PASSWORD_CHANGE_FAILED', severity: 'MEDIUM', serviceName: 'user-service', userId: userAt(17).id,
    sourceIp: '203.0.113.36', endpoint: '/api/users/me/password', statusCode: 400,
    affectedEntity: 'coverage-password-change', message: 'Rule coverage: failed current-password validation.',
  }));
  records.push(...burst('rule-coverage-access-code', 3, now - 60 * 1000, {
    eventType: 'UNAUTHORISED_ACCESS', severity: 'MEDIUM', serviceName: 'access-service', userId: userAt(19).id,
    sourceIp: '203.0.113.38', endpoint: '/api/access/validation', statusCode: 403,
    affectedEntity: 'coverage-access-code', message: 'Rule coverage: invalid visitor access-code validation.',
  }));

  let inserted = 0;
  let skipped = 0;
  for (const record of records) {
    if (existingIds.has(record.eventId)) {
      skipped += 1;
      continue;
    }
    await post(record);
    inserted += 1;
  }
  console.log(JSON.stringify({ baseUrl, generated: records.length, inserted, skipped, users: users.length, services: services.length }, null, 2));
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
