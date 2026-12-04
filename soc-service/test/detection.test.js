'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { runDetectionRules, DETECTION_RULE_CATALOG } = require('../src/detection');

test('the detection catalog exposes every configured rule', () => {
  assert.equal(DETECTION_RULE_CATALOG.length, 11);
  assert.deepEqual(
    DETECTION_RULE_CATALOG.map((rule) => rule.ruleNumber),
    Array.from({ length: 11 }, (_, index) => index + 1),
  );
  for (const rule of DETECTION_RULE_CATALOG) {
    assert.ok(rule.name);
    assert.ok(rule.purpose);
    assert.ok(rule.inputEvents);
    assert.ok(rule.condition);
    assert.ok(rule.severity);
    assert.ok(rule.generatedAlert);
    assert.ok(rule.recommendedResponse);
  }
});

const baseTime = Date.parse('2026-10-12T10:00:00.000Z');
function event(overrides = {}, offsetMs = 0) {
  return {
    eventId: `evt-${offsetMs}-${Math.random().toString(16).slice(2, 7)}`,
    timestamp: new Date(baseTime + offsetMs).toISOString(),
    serviceName: 'user-service',
    eventType: 'HTTP_REQUEST',
    severity: 'LOW',
    userId: 'user-1',
    sourceIp: '198.51.100.10',
    endpoint: '/api/test',
    statusCode: 200,
    ...overrides,
  };
}
function detect(events, current = events[events.length - 1]) {
  const results = [];
  runDetectionRules(current, events, (...args) => results.push({
    ruleName: args[0], severity: args[1], description: args[2], relatedEvents: args[3],
    affectedService: args[4], affectedUser: args[5], affectedEntity: args[6],
    recommendedAction: args[7], threatName: args[8], controlNames: args[9],
  }));
  return results;
}

test('five failed logins from one source IP create a HIGH alert with event traceability', () => {
  const events = Array.from({ length: 5 }, (_, index) => event({
    eventType: 'FAILED_LOGIN', statusCode: 401, endpoint: '/api/auth/login', userId: null,
  }, index * 1000));
  const alerts = detect(events);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].ruleName, 'Multiple Failed Logins');
  assert.equal(alerts[0].severity, 'HIGH');
  assert.equal(alerts[0].relatedEvents.length, 5);
  assert.equal(alerts[0].threatName, 'Credential Attack');
  assert.ok(alerts[0].controlNames.includes('Multi-Factor Authentication'));
});

test('four failed logins do not trigger the five-attempt rule', () => {
  const events = Array.from({ length: 4 }, (_, index) => event({
    eventType: 'FAILED_LOGIN', statusCode: 401, endpoint: '/api/auth/login', userId: null,
  }, index * 1000));
  assert.equal(detect(events).length, 0);
});

test('three unauthorised responses create a MEDIUM alert', () => {
  const events = Array.from({ length: 3 }, (_, index) => event({
    eventType: 'UNAUTHORISED_ACCESS', statusCode: 403, endpoint: '/api/admin',
  }, index * 1000));
  const alerts = detect(events);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].ruleName, 'Repeated Unauthorised Access');
  assert.equal(alerts[0].severity, 'MEDIUM');
});

test('three failures on the same service create a HIGH service-failure alert', () => {
  const events = Array.from({ length: 3 }, (_, index) => event({
    eventType: 'SERVICE_FAILURE', statusCode: 503, serviceName: 'visitor-service', endpoint: '/health',
  }, index * 1000));
  const alerts = detect(events);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].ruleName, 'Repeated Service Failures');
  assert.equal(alerts[0].severity, 'HIGH');
  assert.equal(alerts[0].affectedService, 'visitor-service');
});

test('events older than five minutes are excluded', () => {
  const events = Array.from({ length: 4 }, (_, index) => event({
    eventType: 'FAILED_LOGIN', statusCode: 401, endpoint: '/api/auth/login', userId: null,
  }, index * 60_000));
  events.push(event({ eventType: 'FAILED_LOGIN', statusCode: 401, endpoint: '/api/auth/login', userId: null }, 6 * 60_000));
  assert.equal(detect(events).length, 0);
});


test('gateway and service log entries with the same correlation ID count as one request', () => {
  const events = [];
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const correlationId = `request-${attempt}`;
    const time = attempt * 1000;
    events.push(event({
      eventId: `gateway-${attempt}`, correlationId, source: 'api-gateway',
      eventType: 'HTTP_REQUEST', statusCode: 403, endpoint: '/api/admin',
    }, time));
    events.push(event({
      eventId: `service-${attempt}`, correlationId, source: 'service-proxy',
      eventType: 'UNAUTHORISED_ACCESS', statusCode: 403, endpoint: '/api/admin',
    }, time + 1));
  }
  assert.equal(detect(events).length, 0, 'two requests must not count as four attempts');
  const thirdTime = 3000;
  events.push(event({
    eventId: 'gateway-2', correlationId: 'request-2', source: 'api-gateway',
    eventType: 'HTTP_REQUEST', statusCode: 403, endpoint: '/api/admin',
  }, thirdTime));
  events.push(event({
    eventId: 'service-2', correlationId: 'request-2', source: 'service-proxy',
    eventType: 'UNAUTHORISED_ACCESS', statusCode: 403, endpoint: '/api/admin',
  }, thirdTime + 1));
  const alerts = detect(events);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].ruleName, 'Repeated Unauthorised Access');
  assert.equal(new Set(alerts[0].relatedEvents.map(item => item.correlationId)).size, 3);
});

test('additional investigation rules detect privilege changes and reset abuse', () => {
  for (const [eventType, ruleName, count] of [
    ['ROLE_CHANGE', 'Repeated Privilege Changes', 2],
    ['PASSWORD_RESET_REQUEST', 'Password Reset Abuse', 3],
  ]) {
    const events = Array.from({ length: count }, (_, index) => event({
      eventType,
      serviceName: 'access-service',
      endpoint: '/api/security/action',
      statusCode: 200,
    }, index * 1000));
    const alerts = detect(events);
    assert.ok(alerts.some((alert) => alert.ruleName === ruleName), `${ruleName} should trigger`);
  }
});

test('admin denials and distinct endpoint scanning create separate alerts', () => {
  const adminEvents = Array.from({ length: 2 }, (_, index) => event({
    eventType: 'UNAUTHORISED_ACCESS', statusCode: 403, endpoint: '/api/admin/users',
  }, index * 1000));
  const adminAlerts = detect(adminEvents);
  assert.ok(adminAlerts.some((alert) => alert.ruleName === 'Repeated Admin Endpoint Denials'));

  const scanEvents = Array.from({ length: 5 }, (_, index) => event({
    eventType: 'UNAUTHORISED_ACCESS', statusCode: 403, endpoint: `/api/probe/${index}`,
  }, index * 1000));
  const scanAlerts = detect(scanEvents);
  assert.ok(scanAlerts.some((alert) => alert.ruleName === 'Endpoint Scanning Pattern'));
});

test('bulk visitor approvals are detected for the same approving user', () => {
  const events = Array.from({ length: 5 }, (_, index) => event({
    eventType: 'VISIT_APPROVED',
    serviceName: 'visitor-service',
    endpoint: '/api/visitors',
    userId: 'security-user-1',
    statusCode: 200,
  }, index * 1000));
  const alerts = detect(events);
  assert.ok(alerts.some((alert) => alert.ruleName === 'Bulk Visitor Approvals'));
});

test('password-change failures and access-code failures are detected', () => {
  for (const [eventType, ruleName, endpoint, statusCode] of [
    ['PASSWORD_CHANGE_FAILED', 'Repeated Password Change Failures', '/api/users/me/password', 400],
    ['UNAUTHORISED_ACCESS', 'Repeated Access-Code Validation Failures', '/api/access/validation', 403],
  ]) {
    const events = Array.from({ length: 3 }, (_, index) => event({
      eventType,
      endpoint,
      statusCode,
      serviceName: endpoint.includes('access') ? 'access-service' : 'user-service',
    }, index * 1000));
    const alerts = detect(events);
    assert.ok(alerts.some((alert) => alert.ruleName === ruleName), `${ruleName} should trigger`);
  }
});

test('twenty requests from one source within one minute create a possible DoS alert', () => {
  const events = Array.from({ length: 20 }, (_, index) => event({
    eventType: 'HTTP_REQUEST',
    serviceName: 'api-gateway',
    sourceIp: '203.0.113.77',
    endpoint: '/api/visitors',
    statusCode: 200,
  }, index * 1000));
  const alerts = detect(events);
  assert.ok(alerts.some((alert) => alert.ruleName === 'Abnormal Request Rate'));
});
