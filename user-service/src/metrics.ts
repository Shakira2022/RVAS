import * as client from "prom-client";

client.collectDefaultMetrics({
  prefix:
    "user_service_",
});

export const httpRequests =
  new client.Counter({
    name:
      "user_service_http_requests_total",

    help:
      "Total HTTP requests processed by the User Service",

    labelNames: [
      "method",
      "route",
      "status",
    ] as const,
  });

export const loginAttempts =
  new client.Counter({
    name:
      "user_service_login_attempts_total",

    help:
      "User login attempts",

    labelNames: [
      "result",
    ] as const,
  });

export const registrations =
  new client.Counter({
    name:
      "user_service_registrations_total",

    help:
      "User registration attempts",

    labelNames: [
      "result",
    ] as const,
  });

export const authorizationFailures =
  new client.Counter({
    name:
      "user_service_authorization_failures_total",

    help:
      "Authorization failures in the User Service",

    labelNames: [
      "reason",
    ] as const,
  });

export const register =
  client.register;