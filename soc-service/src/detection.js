'use strict';

const DEFAULT_WINDOW_MS = 5 * 60 * 1000;

// This is the displayable catalogue for the same rules evaluated below. Keep
// the rule descriptions next to the detection implementation so the SOC UI
// cannot report a different number or definition than the detection engine.
const DETECTION_RULE_CATALOG = [
  {
    id: 'multiple-failed-logins',
    ruleNumber: 1,
    name: 'Multiple Failed Logins',
    purpose: 'Identify possible password guessing or credential stuffing.',
    inputEvents: 'FAILED_LOGIN events emitted for failed authentication responses.',
    condition: 'Five or more matching failed-login events for the same user or source IP within five minutes.',
    severity: 'HIGH',
    generatedAlert: 'Multiple Failed Logins',
    recommendedResponse: 'Temporarily block or rate-limit the source, verify account ownership, and require password reset or MFA review.',
  },
  {
    id: 'repeated-unauthorised-access',
    ruleNumber: 2,
    name: 'Repeated Unauthorised Access',
    purpose: 'Identify repeated attempts to access protected resources.',
    inputEvents: 'HTTP 401/403 outcomes from the gateway and proxied services.',
    condition: 'Three or more matching 401/403 events from the same user or source IP within five minutes.',
    severity: 'MEDIUM',
    generatedAlert: 'Repeated Unauthorised Access',
    recommendedResponse: "Review the user's role and access logs, verify endpoint policy, and block abusive sources when appropriate.",
  },
  {
    id: 'repeated-service-failures',
    ruleNumber: 3,
    name: 'Repeated Service Failures',
    purpose: 'Identify a service outage, unstable dependency, or repeated server error.',
    inputEvents: 'SERVICE_FAILURE events from HTTP 5xx, upstream failures, and health-check failures.',
    condition: 'Three or more SERVICE_FAILURE events for one service within five minutes.',
    severity: 'HIGH',
    generatedAlert: 'Repeated Service Failures',
    recommendedResponse: 'Check service health, application logs, dependencies, and recent deployments; restore service and investigate the root cause.',
  },
  {
    id: 'repeated-privilege-changes',
    ruleNumber: 4,
    name: 'Repeated Privilege Changes',
    purpose: 'Identify possible unauthorised role or permission escalation.',
    inputEvents: 'ROLE_CHANGE and PRIVILEGE_CHANGE events.',
    condition: 'Two or more role or privilege changes for the same user or source within five minutes.',
    severity: 'HIGH',
    generatedAlert: 'Repeated Privilege Changes',
    recommendedResponse: 'Verify the change request and approver, review resulting permissions, and revert unauthorised privilege changes immediately.',
  },
  {
    id: 'password-reset-abuse',
    ruleNumber: 5,
    name: 'Password Reset Abuse',
    purpose: 'Identify repeated reset requests that may indicate account takeover activity.',
    inputEvents: 'PASSWORD_RESET and PASSWORD_RESET_REQUEST events.',
    condition: 'Three or more password-reset requests for the same user or source within five minutes.',
    severity: 'MEDIUM',
    generatedAlert: 'Password Reset Abuse',
    recommendedResponse: 'Confirm the account owner, require MFA verification, review reset destinations, and rate-limit repeated reset requests.',
  },
  {
    id: 'repeated-admin-endpoint-denials',
    ruleNumber: 6,
    name: 'Repeated Admin Endpoint Denials',
    purpose: 'Identify probing of administrative resources.',
    inputEvents: 'Unauthorised access or HTTP request events with 401/403 responses on administrative paths.',
    condition: 'Two or more matching 401/403 events for /api/admin, /api/access, or /api/users paths within five minutes.',
    severity: 'MEDIUM',
    generatedAlert: 'Repeated Admin Endpoint Denials',
    recommendedResponse: 'Review the requested resource and access policy, then block probing sources when unauthorised.',
  },
  {
    id: 'endpoint-scanning-pattern',
    ruleNumber: 7,
    name: 'Endpoint Scanning Pattern',
    purpose: 'Identify reconnaissance across multiple protected endpoints.',
    inputEvents: 'Unauthorised access or HTTP request events with denied responses.',
    condition: 'Five or more distinct denied endpoints from the same source IP within five minutes.',
    severity: 'MEDIUM',
    generatedAlert: 'Endpoint Scanning Pattern',
    recommendedResponse: 'Review source activity, apply rate limiting or blocking, and verify exposed endpoints.',
  },
  {
    id: 'bulk-visitor-approvals',
    ruleNumber: 8,
    name: 'Bulk Visitor Approvals',
    purpose: 'Identify an unusual burst of visitor approvals that could permit unauthorised entry.',
    inputEvents: 'VISIT_APPROVED events.',
    condition: 'Five or more visitor approvals by the same approving user within five minutes.',
    severity: 'MEDIUM',
    generatedAlert: 'Bulk Visitor Approvals',
    recommendedResponse: 'Verify the approving officer, visitor identities, and visit purpose; review the approval trail and revoke suspicious approvals if necessary.',
  },
  {
    id: 'repeated-password-change-failures',
    ruleNumber: 9,
    name: 'Repeated Password Change Failures',
    purpose: 'Identify repeated attempts to change a password using an incorrect current password.',
    inputEvents: 'PASSWORD_CHANGE_FAILED, PASSWORD_CHANGE_REJECTED, and failed password-change HTTP events.',
    condition: 'Three or more failed password-change attempts for the same user or source within five minutes.',
    severity: 'MEDIUM',
    generatedAlert: 'Repeated Password Change Failures',
    recommendedResponse: 'Verify the session, rate-limit attempts, and require account recovery or MFA verification if suspicious.',
  },
  {
    id: 'repeated-access-code-validation-failures',
    ruleNumber: 10,
    name: 'Repeated Access-Code Validation Failures',
    purpose: 'Identify repeated denied attempts to validate visitor access codes.',
    inputEvents: 'Denied UNAUTHORISED_ACCESS or HTTP_REQUEST events for /api/access/validation.',
    condition: 'Three or more denied access-code validation attempts for the same user or source within five minutes.',
    severity: 'MEDIUM',
    generatedAlert: 'Repeated Access-Code Validation Failures',
    recommendedResponse: 'Review the access code, visitor record, and source activity; rate-limit or block repeated invalid attempts and verify the access policy.',
  },
  {
    id: 'abnormal-request-rate',
    ruleNumber: 11,
    name: 'Abnormal Request Rate',
    purpose: 'Identify a possible denial-of-service or abusive automation pattern.',
    inputEvents: 'Non-health-check requests with a source IP and endpoint.',
    condition: 'Twenty requests reach the same service from one source IP within one minute.',
    severity: 'HIGH',
    generatedAlert: 'Abnormal Request Rate',
    recommendedResponse: 'Apply rate limiting or temporary source blocking, inspect request paths and service health, and confirm whether the activity is legitimate automation.',
  },
];

function timestampOf(event, fallback) {
  const parsed = Date.parse(event?.timestamp || '');
  return Number.isFinite(parsed) ? parsed : fallback;
}

function eventsInWindow(events, event, windowMs) {
  const eventTime = timestampOf(event, Date.now());
  return events.filter((candidate) => {
    const candidateTime = timestampOf(candidate, Number.NaN);
    return Number.isFinite(candidateTime)
      && candidateTime <= eventTime
      && eventTime - candidateTime <= windowMs;
  });
}

// Gateway summaries and upstream outcomes share one correlationId. Collapse
// them into one request attempt for threshold counting, preferring the event
// from the proxied service when both records are present.
function uniqueRequestAttempts(candidates) {
  const byCorrelation = new Map();
  for (const candidate of candidates) {
    const key = candidate.correlationId || candidate.eventId;
    const existing = byCorrelation.get(key);
    if (!existing || (existing.source === 'api-gateway' && candidate.source !== 'api-gateway')) {
      byCorrelation.set(key, candidate);
    }
  }
  return [...byCorrelation.values()];
}

// Count by one actor dimension at a time. This avoids mixing separate users and
// separate source IPs into a single threshold count.
function strongestActorGroup(candidates, event) {
  const uniqueCandidates = uniqueRequestAttempts(candidates);
  const byUser = event.userId
    ? uniqueCandidates.filter((candidate) => candidate.userId === event.userId)
    : [];
  const byIp = event.sourceIp
    ? uniqueCandidates.filter((candidate) => candidate.sourceIp === event.sourceIp)
    : [];
  if (byUser.length === 0 && byIp.length === 0) return [];
  return byUser.length >= byIp.length ? byUser : byIp;
}

/**
 * Evaluate the Phase 2 detection rules. The original three rules are kept and
 * the additional rules cover privilege changes, reset abuse, admin probing,
 * endpoint scanning, bulk visitor approvals, password-change failures,
 * failed access-code validations and abnormal request rates.
 * createAlert keeps the persistence/graph side effects in the SOC service,
 * while the matching logic remains dependency-free and unit-testable.
 */
function runDetectionRules(event, allEvents, createAlert, windowMs = DEFAULT_WINDOW_MS) {
  const recent = eventsInWindow(allEvents, event, windowMs);

  const failedLogins = strongestActorGroup(
    recent.filter((item) => item.eventType === 'FAILED_LOGIN'),
    event,
  );
  if (event.eventType === 'FAILED_LOGIN' && failedLogins.length >= 5) {
    createAlert(
      'Multiple Failed Logins',
      'HIGH',
      `${failedLogins.length} failed login attempts for the same user or source IP within five minutes.`,
      failedLogins.slice(-5),
      event.serviceName,
      event.userId,
      '/api/auth/login',
      'Temporarily block or rate-limit the source, verify account ownership, and require password reset/MFA review.',
      'Credential Attack',
      ['Account Lockout', 'Multi-Factor Authentication', 'Password Reset Procedure'],
    );
  }

  const deniedResponses = strongestActorGroup(
    recent.filter((item) => ['UNAUTHORISED_ACCESS', 'HTTP_REQUEST'].includes(item.eventType)
      && [401, 403].includes(Number(item.statusCode))),
    event,
  );
  if ([401, 403].includes(Number(event.statusCode)) && deniedResponses.length >= 3) {
    createAlert(
      'Repeated Unauthorised Access',
      'MEDIUM',
      `${deniedResponses.length} unauthorised responses for the same user or source IP within five minutes.`,
      deniedResponses.slice(-5),
      event.serviceName,
      event.userId,
      event.endpoint,
      'Review the user role and access logs; block abusive sources if appropriate and verify endpoint access policy.',
      'Unauthorised Access',
      ['Role-Based Access Control', 'Least Privilege', 'Access Log Review'],
    );
  }

  const serviceFailures = recent.filter((item) => item.eventType === 'SERVICE_FAILURE'
    && item.serviceName === event.serviceName);
  if (event.eventType === 'SERVICE_FAILURE' && serviceFailures.length >= 3) {
    createAlert(
      'Repeated Service Failures',
      'HIGH',
      `${serviceFailures.length} server errors or service failures recorded for ${event.serviceName} within five minutes.`,
      serviceFailures.slice(-5),
      event.serviceName,
      event.userId,
      event.endpoint,
      'Check service health, application logs, dependencies and recent deployments; restore service and investigate the root cause.',
      'Service Availability Threat',
      ['Health Monitoring', 'Incident Response', 'Dependency Resilience'],
    );
  }

  const requestRateEvents = event.sourceIp
    ? uniqueRequestAttempts(recent.filter((item) => item.serviceName === event.serviceName
      && item.sourceIp === event.sourceIp
      && item.eventType !== 'SERVICE_HEALTH'
      && item.source !== 'health-monitor'
      && item.endpoint))
    : [];
  if (event.sourceIp
    && event.eventType !== 'SERVICE_HEALTH'
    && event.source !== 'health-monitor'
    && requestRateEvents.length === 20) {
    createAlert(
      'Abnormal Request Rate',
      'HIGH',
      `Twenty requests reached ${event.serviceName} from the same source IP within one minute, indicating a possible denial-of-service or abusive automation pattern.`,
      requestRateEvents.slice(-20),
      event.serviceName,
      event.userId,
      event.endpoint,
      'Apply rate limiting or temporary source blocking, inspect request paths and service health, and confirm whether the activity is legitimate automation.',
      'Service Availability Threat',
      ['Rate Limiting', 'Health Monitoring', 'Dependency Resilience'],
    );
  }

  const visitorApprovals = strongestActorGroup(
    recent.filter((item) => item.eventType === 'VISIT_APPROVED'),
    event,
  );
  if (event.eventType === 'VISIT_APPROVED' && visitorApprovals.length >= 5) {
    createAlert(
      'Bulk Visitor Approvals',
      'MEDIUM',
      `${visitorApprovals.length} visitor approvals were recorded by the same approving user within five minutes.`,
      visitorApprovals.slice(-5),
      event.serviceName,
      event.userId,
      event.affectedEntity || event.endpoint,
      'Verify the approving officer, visitor identities and visit purpose; review the approval trail and revoke suspicious approvals if necessary.',
      'Unauthorised Access',
      ['Access Log Review', 'Least Privilege', 'Role-Based Access Control'],
    );
  }

  const actorEvents = (types) => strongestActorGroup(
    recent.filter((item) => types.includes(item.eventType)),
    event,
  );

  const passwordChangeFailures = strongestActorGroup(
    recent.filter((item) => ['PASSWORD_CHANGE_FAILED', 'PASSWORD_CHANGE_REJECTED'].includes(item.eventType)
      || (item.eventType === 'HTTP_REQUEST'
        && /^\/api\/users\/me\/password$/i.test(String(item.endpoint || ''))
        && [400, 401, 403].includes(Number(item.statusCode)))),
    event,
  );
  if (['PASSWORD_CHANGE_FAILED', 'PASSWORD_CHANGE_REJECTED'].includes(event.eventType)
    || (event.eventType === 'HTTP_REQUEST'
      && /^\/api\/users\/me\/password$/i.test(String(event.endpoint || ''))
      && [400, 401, 403].includes(Number(event.statusCode)))) {
    if (passwordChangeFailures.length >= 3) {
      createAlert(
        'Repeated Password Change Failures',
        'MEDIUM',
        `${passwordChangeFailures.length} failed current-password or password-change attempts for the same user or source within five minutes.`,
        passwordChangeFailures.slice(-5),
        event.serviceName,
        event.userId,
        event.endpoint,
        'Verify the user session, confirm the current-password failure, rate-limit repeated attempts and require account recovery or MFA verification if the activity is suspicious.',
        'Account Takeover',
        ['Multi-Factor Authentication', 'Password Reset Procedure', 'Account Lockout'],
      );
    }
  }

  const validationFailures = strongestActorGroup(
    recent.filter((item) => ['UNAUTHORISED_ACCESS', 'HTTP_REQUEST'].includes(item.eventType)
      && /\/api\/access\/validation$/i.test(String(item.endpoint || ''))
      && [401, 403].includes(Number(item.statusCode))),
    event,
  );
  if (['UNAUTHORISED_ACCESS', 'HTTP_REQUEST'].includes(event.eventType)
    && /\/api\/access\/validation$/i.test(String(event.endpoint || ''))
    && [401, 403].includes(Number(event.statusCode))
    && validationFailures.length >= 3) {
    createAlert(
      'Repeated Access-Code Validation Failures',
      'MEDIUM',
      `${validationFailures.length} denied access-code validation attempts were recorded for the same user or source within five minutes.`,
      validationFailures.slice(-5),
      event.serviceName,
      event.userId,
      event.endpoint,
      'Review the access code, visitor record and source activity; rate-limit or block repeated invalid validation attempts and verify the access policy.',
      'Unauthorised Access',
      ['Access Log Review', 'Rate Limiting', 'Role-Based Access Control'],
    );
  }

  const roleChanges = actorEvents(['ROLE_CHANGE', 'PRIVILEGE_CHANGE']);
  if (['ROLE_CHANGE', 'PRIVILEGE_CHANGE'].includes(event.eventType) && roleChanges.length >= 2) {
    createAlert(
      'Repeated Privilege Changes',
      'HIGH',
      `${roleChanges.length} role or privilege changes for the same user or source within five minutes.`,
      roleChanges.slice(-5),
      event.serviceName,
      event.userId,
      event.affectedEntity || event.endpoint,
      'Verify the change request and approver, review the resulting permissions, and revert unauthorised privilege changes immediately.',
      'Privilege Escalation',
      ['Role-Based Access Control', 'Least Privilege', 'Access Log Review'],
    );
  }

  const passwordResets = actorEvents(['PASSWORD_RESET', 'PASSWORD_RESET_REQUEST']);
  if (['PASSWORD_RESET', 'PASSWORD_RESET_REQUEST'].includes(event.eventType) && passwordResets.length >= 3) {
    createAlert(
      'Password Reset Abuse',
      'MEDIUM',
      `${passwordResets.length} password reset requests for the same user or source within five minutes.`,
      passwordResets.slice(-5),
      event.serviceName,
      event.userId,
      event.endpoint,
      'Confirm the account owner, require MFA verification, review reset destinations, and rate-limit repeated reset requests.',
      'Account Takeover',
      ['Multi-Factor Authentication', 'Password Reset Procedure', 'Account Lockout'],
    );
  }

  const adminDenied = actorEvents(['UNAUTHORISED_ACCESS', 'HTTP_REQUEST'])
    .filter((item) => [401, 403].includes(Number(item.statusCode))
      && /^\/api\/(admin|access|users)/i.test(String(item.endpoint || '')));
  if ([401, 403].includes(Number(event.statusCode))
    && /^\/api\/(admin|access|users)/i.test(String(event.endpoint || ''))
    && adminDenied.length >= 2) {
    createAlert(
      'Repeated Admin Endpoint Denials',
      'MEDIUM',
      `${adminDenied.length} denied requests to administrative endpoints for the same user or source within five minutes.`,
      adminDenied.slice(-5),
      event.serviceName,
      event.userId,
      event.endpoint,
      'Review the user role and requested administrative resource, confirm the access policy, and block the source if probing is unauthorised.',
      'Unauthorised Access',
      ['Role-Based Access Control', 'Least Privilege', 'Access Log Review'],
    );
  }

  const scanCandidates = event.sourceIp
    ? uniqueRequestAttempts(recent.filter((item) => item.sourceIp === event.sourceIp
      && ['UNAUTHORISED_ACCESS', 'HTTP_REQUEST'].includes(item.eventType)
      && [401, 403].includes(Number(item.statusCode))))
    : [];
  const scannedEndpoints = new Set(scanCandidates.map((item) => item.endpoint).filter(Boolean));
  if ([401, 403].includes(Number(event.statusCode)) && scannedEndpoints.size >= 5) {
    createAlert(
      'Endpoint Scanning Pattern',
      'MEDIUM',
      `${scannedEndpoints.size} distinct endpoints returned unauthorised responses from the same source within five minutes.`,
      scanCandidates.slice(-5),
      event.serviceName,
      event.userId,
      event.sourceIp,
      'Review the source activity and requested paths, apply rate limiting or blocking where appropriate, and verify exposed endpoints.',
      'Reconnaissance',
      ['Access Log Review', 'Rate Limiting', 'Least Privilege'],
    );
  }
}

module.exports = { runDetectionRules, DEFAULT_WINDOW_MS, DETECTION_RULE_CATALOG };
