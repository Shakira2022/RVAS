# Phase 2 Detection Rule Documentation

## Rule 1 — Multiple Failed Logins
- **Purpose:** identify possible password guessing or credential stuffing.
- **Input events:** `FAILED_LOGIN` events emitted for failed authentication responses.
- **Detection condition:** five or more matching failed-login events within five minutes, grouped by user ID or source IP.
- **Severity:** HIGH.
- **Alert:** `Multiple Failed Logins`, including related event IDs, affected service/user/endpoint and response recommendation.
- **Suggested response:** rate-limit or temporarily block the source, verify account ownership, review MFA and reset the password if compromise is suspected.

## Rule 2 — Repeated Unauthorised Access
- **Purpose:** identify repeated access attempts to protected resources.
- **Input events:** HTTP 401/403 outcomes from the gateway and proxied services.
- **Detection condition:** three or more matching 401/403 events from the same user or source IP within five minutes.
- **Severity:** MEDIUM.
- **Alert:** `Repeated Unauthorised Access`.
- **Suggested response:** check the user's role, verify access policy, review access logs and block abusive sources when appropriate.

## Rule 3 — Repeated Service Failures
- **Purpose:** identify a service outage, unstable dependency or repeated server error.
- **Input events:** HTTP 5xx/upstream failures and health-check failures.
- **Detection condition:** three or more `SERVICE_FAILURE` events for one service within five minutes.
- **Severity:** HIGH.
- **Alert:** `Repeated Service Failures`.
- **Suggested response:** inspect service logs and dependencies, check recent deployments, restore availability and investigate root cause.

## Additional detection rules

The SOC also evaluates the following rules for broader operational-environment coverage:

## Rule 4 - Repeated Privilege Changes
- **Purpose:** identify possible unauthorised role or permission escalation.
- **Input events:** `ROLE_CHANGE` and `PRIVILEGE_CHANGE` events.
- **Detection condition:** two or more role or privilege changes for the same user or source within five minutes.
- **Severity:** HIGH. Recommended response: verify the change request and approver, review resulting permissions and revert unauthorised changes.
- **Alert generated:** `Repeated Privilege Changes`.

## Rule 5 - Password Reset Abuse
- **Purpose:** identify repeated reset requests that may indicate account takeover activity.
- **Input events:** `PASSWORD_RESET` and `PASSWORD_RESET_REQUEST` events.
- **Detection condition:** three or more password-reset requests for the same user or source within five minutes.
- **Severity:** MEDIUM. Recommended response: confirm the account owner, require MFA verification and rate-limit repeated reset requests.
- **Alert generated:** `Password Reset Abuse`.

## Rule 6 - Repeated Admin Endpoint Denials
- **Purpose:** identify probing of administrative resources.
- **Input events:** denied unauthorised-access or HTTP-request events on administrative paths.
- **Detection condition:** two or more matching 401/403 events for `/api/admin`, `/api/access` or `/api/users` paths within five minutes.
- **Severity:** MEDIUM. Recommended response: review the requested resource and access policy, then block probing sources when unauthorised.
- **Alert generated:** `Repeated Admin Endpoint Denials`.

## Rule 7 - Endpoint Scanning Pattern
- **Purpose:** identify reconnaissance across multiple protected endpoints.
- **Input events:** denied unauthorised-access or HTTP-request events.
- **Detection condition:** five or more distinct denied endpoints from the same source IP within five minutes.
- **Severity:** MEDIUM. Recommended response: review source activity, apply rate limiting or blocking, and verify exposed endpoints.
- **Alert generated:** `Endpoint Scanning Pattern`.

## Rule 8 - Bulk Visitor Approvals
- **Purpose:** identify an unusual burst of visitor approvals that could permit unauthorised entry.
- **Input events:** `VISIT_APPROVED` events.
- **Detection condition:** five or more visitor approvals by the same approving user within five minutes.
- **Severity:** MEDIUM. Recommended response: verify the approving officer, visitor identities and visit purpose; review the approval trail and revoke suspicious approvals if necessary.
- **Alert generated:** `Bulk Visitor Approvals`.

## Rule 9 - Repeated Password Change Failures
- **Purpose:** identify repeated attempts to change a password using an incorrect current password.
- **Input events:** `PASSWORD_CHANGE_FAILED`, `PASSWORD_CHANGE_REJECTED` and failed password-change HTTP events.
- **Detection condition:** three or more failed password-change attempts for the same user or source within five minutes.
- **Severity:** MEDIUM. Recommended response: verify the session, rate-limit attempts and require account recovery or MFA verification if suspicious.
- **Alert generated:** `Repeated Password Change Failures`.

## Rule 10 - Repeated Access-Code Validation Failures
- **Purpose:** identify repeated denied attempts to validate visitor access codes.
- **Input events:** denied `UNAUTHORISED_ACCESS` or `HTTP_REQUEST` events for `/api/access/validation`.
- **Detection condition:** three or more denied access-code validation attempts for the same user or source within five minutes.
- **Severity:** MEDIUM. Recommended response: review the access code, visitor record and source activity; rate-limit or block repeated invalid validation attempts.
- **Alert generated:** `Repeated Access-Code Validation Failures`.

## Rule 11 - Abnormal Request Rate
- **Purpose:** identify a possible denial-of-service or abusive automation pattern.
- **Input events:** non-health-check requests with a source IP and endpoint.
- **Detection condition:** twenty requests reach the same service from one source IP within one minute.
- **Severity:** HIGH. Recommended response: apply rate limiting or temporary source blocking, inspect request paths and service health, and confirm whether the activity is legitimate automation.
- **Alert generated:** `Abnormal Request Rate`.

## Event schema

Events include `eventId`, `timestamp`, `serviceName`, `eventType`, `severity`, `userId`, `sourceIp`, `endpoint`, `httpMethod`, `statusCode`, `message`, `correlationId`, `affectedEntity` and `source`.

## Alert schema

Alerts include `alertId`, `timestamp`, `ruleName`, `severity`, `status`, `description`, `relatedEvents`, `affectedService`, `affectedUser`, `affectedEntity`, `recommendedAction`, `threatName` and `controlNames`.
