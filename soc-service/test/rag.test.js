'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { selectGraphQuery, buildGraphEvidence, answerFromGraph } = require('../src/rag');

const queries = [
  { id: 'alert-investigation', label: 'Latest alert investigation', cypher: '...' },
  { id: 'event-investigation', label: 'Event investigation', cypher: '...' },
  { id: 'alerts-by-service', label: 'Alerts affecting each service', cypher: '...' },
  { id: 'high-alert-users', label: 'Users linked to high-severity alerts', cypher: '...' },
  { id: 'threats-by-service', label: 'Threats linked to services', cypher: '...' },
  { id: 'controls-for-alerts', label: 'Controls linked to threats', cypher: 'MATCH (c:Control)-[:MITIGATES]->(t:Threat) ...' },
  { id: 'dependency-impact', label: 'Service dependency impact', cypher: '...' },
];

test('natural-language question maps to a supported Cypher query', () => {
  assert.equal(selectGraphQuery('Why was this alert created and what should be done?', queries).id, 'alert-investigation');
  assert.equal(selectGraphQuery('Which controls can mitigate this threat?', queries).id, 'controls-for-alerts');
  assert.equal(selectGraphQuery('What is the likely impact if this service fails?', queries).id, 'dependency-impact');
  assert.equal(selectGraphQuery('Which users are linked to repeated failed logins?', queries).id, 'high-alert-users');
});

test('GraphRAG evidence explicitly reports nodes, relationships and source documents', () => {
  const selected = queries[0];
  const rows = [{
    alertId: 'alert-1', timestamp: '2026-10-12T10:00:00.000Z', ruleName: 'Multiple Failed Logins',
    severity: 'HIGH', status: 'OPEN', description: 'Five failed logins were detected.',
    recommendedAction: 'Review credentials and enforce MFA.', service: 'user-service', threat: 'Credential Attack',
    controls: ['Account Lockout', 'Multi-Factor Authentication'], eventIds: ['evt-1', 'evt-2'],
    documents: ['RVAS Incident Response Procedure'],
  }];
  const evidence = buildGraphEvidence(selected, rows);
  assert.ok(evidence.retrievedNodes.some((node) => node.label === 'Alert' && node.id === 'alert-1'));
  assert.ok(evidence.retrievedNodes.some((node) => node.label === 'Event' && node.id === 'evt-1'));
  assert.ok(evidence.retrievedRelationships.some((rel) => rel.type === 'CREATED_ALERT' && rel.from.id === 'evt-1' && rel.to.id === 'alert-1'));
  assert.ok(evidence.retrievedRelationships.some((rel) => rel.type === 'MITIGATES' && rel.from.id === 'Account Lockout' && rel.to.id === 'Credential Attack'));
  assert.ok(evidence.sourceDocuments.some((doc) => doc.name === 'RVAS Incident Response Procedure'));
  assert.deepEqual(evidence.structuredEvidence.alertId, 'alert-1');
  assert.equal(evidence.structuredEvidence.rule, 'Multiple Failed Logins');
  assert.ok(evidence.structuredEvidence.retrievedRelationships.includes('CREATED_ALERT'));
});

test('structured graph evidence exposes dependency paths and relationship types', () => {
  const selected = queries.find((query) => query.id === 'dependency-impact');
  const evidence = buildGraphEvidence(selected, [
    { dependencyPath: ['api-gateway', 'support-request-service'] },
  ]);
  assert.deepEqual(evidence.structuredEvidence.dependencyPath, ['api-gateway', 'support-request-service']);
  assert.deepEqual(evidence.structuredEvidence.retrievedRelationships, ['DEPENDS_ON']);
});

test('event structured evidence keeps the requested event as the representative record', () => {
  const selected = queries.find((query) => query.id === 'event-investigation');
  const evidence = buildGraphEvidence(selected, [{
    eventId: 'evt-401', eventType: 'HTTP_REQUEST', severity: 'MEDIUM', service: 'api-gateway',
    endpoint: '/api/auth/login', statusCode: 401, alertId: 'alert-401',
    threat: 'Unauthorised Access', controls: ['Access Log Review'],
  }]);
  assert.equal(evidence.structuredEvidence.eventId, 'evt-401');
  assert.equal(evidence.structuredEvidence.alertId, 'alert-401');
  assert.equal(evidence.structuredEvidence.statusCode, 401);
});

test('template response uses retrieved evidence and admits when no evidence is present', () => {
  const rows = [{
    alertId: 'alert-1', description: 'Five failed logins were detected.', service: 'user-service',
    threat: 'Credential Attack', recommendedAction: 'Review credentials and enforce MFA.',
    controls: ['Account Lockout', 'Multi-Factor Authentication'],
  }];
  const answer = answerFromGraph('Why was this alert created and what should be done?', rows);
  assert.match(answer, /Five failed logins were detected/);
  assert.match(answer, /Account Lockout/);
  assert.match(answer, /Review credentials and enforce MFA/);
  assert.match(answerFromGraph('Why was the alert created?', []), /no matching evidence/i);
});

test('alert investigation uses a focused query rather than an unbounded alert list', () => {
  const selected = selectGraphQuery('Why was this alert created, and what should be done?', queries);
  assert.equal(selected.id, 'alert-investigation');
});

test('the alert answer is grounded in the returned row and includes response and control information', () => {
  const rows = [{
    alertId: 'alert-current', ruleName: 'Repeated Service Failures', severity: 'HIGH', status: 'OPEN',
    description: '11 server errors were recorded for api-gateway within five minutes.',
    service: 'api-gateway', threat: 'Service Availability Threat',
    recommendedAction: 'Check health, logs and dependencies.',
    controls: ['Health Monitoring', 'Incident Response'],
    documents: ['RVAS Incident Response Procedure'], eventIds: ['evt-1', 'evt-2'],
  }];
  const answer = answerFromGraph('Why was this alert created, and what should be done?', rows);
  assert.match(answer, /alert-current/);
  assert.match(answer, /11 server errors/);
  assert.match(answer, /Check health, logs and dependencies/);
  assert.match(answer, /Health Monitoring/);
  assert.match(answer, /RVAS Incident Response Procedure/);
});

test('an explicit alert investigation with impact wording stays on the alert answer path', () => {
  const rows = [{
    alertId: 'alert-402', ruleName: 'Abnormal Request Rate', severity: 'HIGH', status: 'OPEN',
    description: 'A high request rate was detected for api-gateway.', service: 'api-gateway',
    threat: 'Service Availability Threat',
    recommendedAction: 'Apply rate limiting or temporary source blocking and inspect request paths.',
    controls: ['Rate Limiting'], eventIds: ['evt-402'],
    dependencyPath: ['api-gateway', 'access-service'],
  }];
  const answer = answerFromGraph('Investigate alert alert-402. Explain why it was created, what evidence is linked to it, the likely impact, and what response should be considered.', rows);
  assert.match(answer, /Why the alert was created/);
  assert.match(answer, /Abnormal Request Rate/);
  assert.match(answer, /Apply rate limiting/);
  assert.doesNotMatch(answer, /no dependency paths/i);
});

test('dependency impact answers explain impact and uncertainty instead of inventing a vulnerability', () => {
  const rows = [
    { dependencyPath: ['api-gateway', 'access-service'] },
    { dependencyPath: ['api-gateway', 'access-service', 'visitor-service'] },
    { dependencyPath: ['api-gateway', 'user-service'] },
  ];
  const answer = answerFromGraph('What is the likely impact if the API Gateway fails?', rows);
  assert.match(answer, /What the graph shows/);
  assert.match(answer, /Likely operational impact/);
  assert.match(answer, /Likely cause/);
  assert.match(answer, /do not by themselves prove a vulnerability/i);
  assert.match(answer, /api-gateway -> access-service/);
  assert.match(answer, /What to check next/);
});

test('event investigation answers target the event and explain a conditional likely cause', () => {
  const rows = [{
    eventId: 'evt-401', eventType: 'HTTP_REQUEST', severity: 'MEDIUM', service: 'api-gateway',
    endpoint: '/api/auth/login', statusCode: 401, sourceIp: '10.0.0.4', message: 'Gateway request completed with HTTP 401',
    alertId: 'alert-401', threat: 'Unauthorised Access', controls: ['Access Log Review'],
  }];
  const answer = answerFromGraph('Investigate event evt-401. Explain what happened, why it is security-relevant, which alert or threat it is linked to, and what should be checked next.', rows);
  assert.match(answer, /Event evt-401/);
  assert.match(answer, /Likely cause/);
  assert.match(answer, /rejected authentication/i);
  assert.match(answer, /alert\(s\) alert-401/);
  assert.match(answer, /What to check next/);
});

test('a successful unlinked HTTP event is not described as an attack or scan', () => {
  const answer = answerFromGraph('Investigate event demo-rule-coverage-endpoint-scan-4. Explain what happened, why it is security-relevant, which alert or threat it is linked to, and what should be checked next.', [{
    eventId: 'demo-rule-coverage-endpoint-scan-4', eventType: 'HTTP_REQUEST', severity: 'LOW',
    service: 'api-gateway', endpoint: '/health', statusCode: 200,
    message: 'Gateway request completed with HTTP 200',
  }]);
  assert.match(answer, /completed successfully/);
  assert.match(answer, /does not establish a specific security finding/i);
  assert.doesNotMatch(answer, /successful.*scan|attack|vulnerability/i);
});


test('controls can be explained directly from threat links without alert records', () => {
  const rows = [
    { threat: 'Credential Attack', controls: ['Account Lockout', 'Multi-Factor Authentication'], documents: ['RVAS Incident Response Procedure'] },
    { threat: 'Unauthorised Access', controls: ['Role-Based Access Control', 'Least Privilege'] },
    { threat: 'Service Availability Threat', controls: ['Incident Response', 'Dependency Resilience'] },
  ];
  const answer = answerFromGraph('Which controls can mitigate this threat?', rows);
  assert.match(answer, /Credential Attack: Account Lockout, Multi-Factor Authentication/);
  assert.match(answer, /Unauthorised Access: Role-Based Access Control, Least Privilege/);
  assert.match(answer, /Service Availability Threat: Incident Response, Dependency Resilience/);
  assert.match(answer, /RVAS Incident Response Procedure/);
});
