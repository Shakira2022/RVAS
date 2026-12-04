import path from "node:path";

import cors from "cors";
import dotenv from "dotenv";
import express, {
  NextFunction,
  Request,
  Response,
} from "express";
import rateLimit from "express-rate-limit";
import helmet from "helmet";
import jwt, {
  JwtPayload,
} from "jsonwebtoken";
import pino from "pino";
import pinoHttp from "pino-http";
import * as promClient from "prom-client";
import { z } from "zod";

/* =========================================================
   ENVIRONMENT
========================================================= */

// Support both the original monorepo layout and this archive's service-folder layout.
// Existing environment variables (including Docker Compose env_file values) take precedence.
dotenv.config({ path: path.resolve(process.cwd(), ".env") });
dotenv.config({ path: path.resolve(process.cwd(), "../.env") });
dotenv.config({ path: path.resolve(process.cwd(), "../../.env") });

const envSchema = z.object({
  JWT_SECRET: z
    .string()
    .min(
      32,
      "JWT_SECRET must contain at least 32 characters"
    ),

  USER_SERVICE_URL: z
    .string()
    .url(),

  VISITOR_SERVICE_URL: z
    .string()
    .url(),

  ACCESS_SERVICE_URL: z
    .string()
    .url(),

  SOC_SERVICE_URL: z.string().url().optional(),

  LOG_LEVEL: z
    .string()
    .default("info"),

  GATEWAY_PORT: z
    .coerce
    .number()
    .int()
    .positive()
    .default(8080),
});

const env =
  envSchema.parse(process.env);

/* =========================================================
   TYPES
========================================================= */

type Role =
  | "STUDENT"
  | "SECURITY"
  | "ADMIN";

interface AuthenticatedUser {
  sub: string;
  email: string;
  role: Role;
}

type ServiceName =
  | "user-service"
  | "visitor-service"
  | "access-service"
  | "soc-service";

interface ServiceHealth {
  name: ServiceName;
  ok: boolean;
  status?: number;
  error?: string;
}

/* =========================================================
   EXPRESS REQUEST EXTENSION
========================================================= */

declare global {
  namespace Express {
    interface Request {
      user?: AuthenticatedUser;
    }
  }
}

/* =========================================================
   LOGGING
========================================================= */

const logger = pino({
  level: env.LOG_LEVEL,

  base: {
    service: "api-gateway",
  },

  timestamp:
    pino.stdTimeFunctions
      .isoTime,
});

/* =========================================================
   PHASE 2 SOC EVENT FORWARDING
========================================================= */

function emitSocEvent(event: Record<string, unknown>) {
  if (!env.SOC_SERVICE_URL) return;
  void fetch(`${env.SOC_SERVICE_URL}/api/soc/events`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(event),
    signal: AbortSignal.timeout(1500),
  }).catch((error) => {
    logger.warn({ eventType: "SOC_EVENT_FORWARD_FAILED", message: error instanceof Error ? error.message : "unknown error" });
  });
}

/* =========================================================
   EXPRESS
========================================================= */

const app = express();

const port =
  env.GATEWAY_PORT;

app.disable("x-powered-by");

app.set(
  "trust proxy",
  1
);

app.use(
  helmet({
    contentSecurityPolicy: false,
  })
);

app.use(
  cors({
    origin: true,
    credentials: false,
  })
);

app.use(
  express.json({
    limit: "256kb",
  })
);

app.use(
  pinoHttp({
    logger,

    customProps() {
      return {
        service:
          "api-gateway",
      };
    },
  })
);

/* =========================================================
   PROMETHEUS METRICS
========================================================= */

promClient.collectDefaultMetrics({
  prefix:
    "gateway_",
});

const proxiedRequests =
  new promClient.Counter({
    name:
      "gateway_requests_total",

    help:
      "Number of requests proxied by the API Gateway",

    labelNames: [
      "service",
      "method",
      "status",
    ] as const,
  });

const authenticationFailures =
  new promClient.Counter({
    name:
      "gateway_authentication_failures_total",

    help:
      "Number of authentication failures at the API Gateway",

    labelNames: [
      "reason",
    ] as const,
  });

const authorizationFailures =
  new promClient.Counter({
    name:
      "gateway_authorization_failures_total",

    help:
      "Number of authorization failures at the API Gateway",

    labelNames: [
      "role",
      "path",
    ] as const,
  });

const upstreamFailures =
  new promClient.Counter({
    name:
      "gateway_upstream_failures_total",

    help:
      "Number of upstream service communication failures",

    labelNames: [
      "service",
    ] as const,
  });

/* =========================================================
   REQUEST LOGGING
========================================================= */

app.use(
  (
    req: Request,
    res: Response,
    next: NextFunction
  ) => {
    const startedAt =
      Date.now();
    const correlationId = String(
      req.headers["x-correlation-id"] ||
      req.headers["x-request-id"] ||
      `rvas-${startedAt}-${Math.random().toString(16).slice(2, 8)}`
    );
    res.locals.socCorrelationId = correlationId;
    res.setHeader("x-correlation-id", correlationId);

    req.log.info({
      eventType:
        "GATEWAY_REQUEST_RECEIVED",

      method:
        req.method,

      path:
        req.originalUrl,

      ip:
        req.ip,
    });

    res.on(
      "finish",
      () => {
        req.log.info({
          eventType:
            "GATEWAY_REQUEST_COMPLETED",

          method:
            req.method,

          path:
            req.originalUrl,

          statusCode:
            res.statusCode,

          durationMs:
            Date.now() -
            startedAt,

          userId:
            req.user?.sub ??
            null,

          role:
            req.user?.role ??
            null,
        });

        if (!req.originalUrl.startsWith("/api/soc/")) emitSocEvent({
          serviceName: "api-gateway",
          eventType: "HTTP_REQUEST",
          severity: res.statusCode >= 500 ? "HIGH" : res.statusCode >= 400 ? "MEDIUM" : "LOW",
          userId: req.user?.sub ?? null,
          userRole: req.user?.role ?? null,
          // For login requests, identify the account being attempted.
          // For authenticated requests, use the email from the verified JWT.
          userEmail: /\/api\/auth\/login/.test(req.originalUrl)
            ? (typeof req.body?.email === "string"
                ? req.body.email.trim().toLowerCase()
                : null)
            : (req.user?.email ?? null),
          sourceIp: req.ip ?? null,
          endpoint: req.originalUrl,
          httpMethod: req.method,
          statusCode: res.statusCode,
          message: `Gateway request completed with HTTP ${res.statusCode}`,
          correlationId: String(res.locals.socCorrelationId || req.headers["x-correlation-id"] || req.headers["x-request-id"] || `gw-${startedAt}`),
          affectedEntity: req.originalUrl,
          source: "api-gateway",
        });
      }
    );

    next();
  }
);

/* =========================================================
   RATE LIMITING
========================================================= */

const globalLimiter =
  rateLimit({
    windowMs:
      15 * 60 * 1000,

    limit: 200,

    standardHeaders:
      "draft-7",

    legacyHeaders: false,

    message: {
      error:
        "RATE_LIMIT_EXCEEDED",

      message:
        "Too many requests. Please try again later.",
    },

    handler(
      req,
      res,
      _next,
      options
    ) {
      req.log.warn({
        eventType:
          "RATE_LIMIT_EXCEEDED",

        limiter:
          "global",

        path:
          req.originalUrl,

        ip:
          req.ip,
      });

      res
        .status(options.statusCode)
        .json(options.message);
    },
  });

app.use(globalLimiter);

const loginLimiter =
  rateLimit({
    windowMs:
      15 * 60 * 1000,

    limit: 20,

    standardHeaders:
      "draft-7",

    legacyHeaders: false,

    message: {
      error:
        "RATE_LIMIT_EXCEEDED",

      message:
        "Too many authentication attempts. Please try again later.",
    },

    handler(
      req,
      res,
      _next,
      options
    ) {
      req.log.warn({
        eventType:
          "AUTH_RATE_LIMIT_EXCEEDED",

        path:
          req.originalUrl,

        ip:
          req.ip,
      });

      res
        .status(options.statusCode)
        .json(options.message);
    },
  });

/* =========================================================
   JWT AUTHENTICATION
========================================================= */

const jwtPayloadSchema =
  z.object({
    sub: z
      .string()
      .min(1),

    email: z
      .string()
      .email(),

    role: z.enum([
      "STUDENT",
      "SECURITY",
      "ADMIN",
    ]),
  });

function parseUserFromJwt(
  payload: JwtPayload
): AuthenticatedUser {
  return jwtPayloadSchema.parse(
    payload
  );
}

function authenticate(
  req: Request,
  res: Response,
  next: NextFunction
) {
  const authorization =
    req.headers.authorization;

  if (
    !authorization ||
    !authorization.startsWith(
      "Bearer "
    )
  ) {
    authenticationFailures.inc({
      reason:
        "missing_token",
    });

    req.log.warn({
      eventType:
        "AUTH_REQUIRED",

      method:
        req.method,

      path:
        req.originalUrl,

      ip:
        req.ip,
    });

    return res
      .status(401)
      .json({
        error:
          "AUTH_REQUIRED",

        message:
          "A valid access token is required.",
      });
  }

  const token =
    authorization.slice(7);

  try {
    const payload =
      jwt.verify(
        token,
        env.JWT_SECRET
      );

    if (
      typeof payload ===
      "string"
    ) {
      throw new Error(
        "Unexpected JWT payload"
      );
    }

    req.user =
      parseUserFromJwt(
        payload
      );

    return next();
  } catch {
    authenticationFailures.inc({
      reason:
        "invalid_token",
    });

    req.log.warn({
      eventType:
        "INVALID_TOKEN",

      method:
        req.method,

      path:
        req.originalUrl,

      ip:
        req.ip,
    });

    return res
      .status(401)
      .json({
        error:
          "INVALID_TOKEN",

        message:
          "The access token is invalid or expired.",
      });
  }
}

/* =========================================================
   ROLE AUTHORISATION
========================================================= */

function requireRoles(
  ...allowedRoles: Role[]
) {
  return (
    req: Request,
    res: Response,
    next: NextFunction
  ) => {
    if (
      !req.user ||
      !allowedRoles.includes(
        req.user.role
      )
    ) {
      authorizationFailures.inc({
        role:
          req.user?.role ??
          "UNKNOWN",

        path:
          req.originalUrl,
      });

      req.log.warn({
        eventType:
          "UNAUTHORIZED_ACCESS",

        method:
          req.method,

        path:
          req.originalUrl,

        userId:
          req.user?.sub ??
          null,

        role:
          req.user?.role ??
          null,

        requiredRoles:
          allowedRoles,

        ip:
          req.ip,
      });

      return res
        .status(403)
        .json({
          error:
            "FORBIDDEN",

          message:
            "Insufficient role at API Gateway.",
        });
    }

    return next();
  };
}

function authorizeAccessRoute(
  req: Request,
  res: Response,
  next: NextFunction
) {
  if (
    req.method.toUpperCase() ===
    "GET"
  ) {
    return requireRoles(
      "SECURITY",
      "ADMIN"
    )(req, res, next);
  }

  return requireRoles(
    "SECURITY"
  )(req, res, next);
}

/* =========================================================
   UPSTREAM PROXY
========================================================= */

async function proxyRequest(
  req: Request,
  res: Response,
  targetBaseUrl: string,
  service:
    ServiceName
) {
  try {
    const targetUrl =
      `${targetBaseUrl}${req.originalUrl}`;

    const headers:
      Record<string, string> = {
        accept:
          req.headers.accept ??
          "application/json",

        "x-forwarded-for":
          req.ip ?? "",
      };

    if (
      req.headers.authorization
    ) {
      headers.authorization =
        req.headers.authorization;
    }

    const hasBody =
      ![
        "GET",
        "HEAD",
      ].includes(
        req.method.toUpperCase()
      );

    if (hasBody) {
      headers["content-type"] =
        req.headers[
          "content-type"
        ] ??
        "application/json";
    }

    // GraphRAG requests include Neo4j retrieval followed by local Ollama
    // generation. Local model responses can legitimately take longer than
    // the normal microservice proxy timeout, so give only SOC requests the
    // time they need without weakening timeouts for other services.
    const proxyTimeoutMs =
      service === "soc-service"
        ? 90_000
        : 30_000;

    const requestInit:
      RequestInit = {
        method:
          req.method,

        headers,

        signal:
          AbortSignal.timeout(
            proxyTimeoutMs
          ),
      };

    if (hasBody) {
      requestInit.body =
        JSON.stringify(
          req.body ?? {}
        );
    }

    req.log.info({
      eventType:
        "GATEWAY_PROXY_REQUEST",

      service,

      targetUrl,

      method:
        req.method,

      userId:
        req.user?.sub ??
        null,
    });

    const upstream =
      await fetch(
        targetUrl,
        requestInit
      );

    const responseBody =
      await upstream.text();

    const isLogin = /\/api\/auth\/login/.test(req.originalUrl);
    const upstreamEventType = isLogin && upstream.status === 401
      ? "FAILED_LOGIN"
      : [401, 403].includes(upstream.status)
        ? "UNAUTHORISED_ACCESS"
        : upstream.status >= 500
          ? "SERVICE_FAILURE"
          : "HTTP_REQUEST";
    if (service !== "soc-service") emitSocEvent({
      serviceName: service,
      eventType: upstreamEventType,
      severity: upstream.status >= 500 ? "HIGH" : upstream.status >= 400 ? "MEDIUM" : "LOW",
      userId: req.user?.sub ?? null,
      userRole: req.user?.role ?? null,
      // Never log the password. Login email identifies the attempted account;
      // other requests use the email from the verified JWT when available.
      userEmail: isLogin
        ? (typeof req.body?.email === "string"
            ? req.body.email.trim().toLowerCase()
            : null)
        : (req.user?.email ?? null),
      sourceIp: req.ip ?? null,
      endpoint: req.originalUrl,
      httpMethod: req.method,
      statusCode: upstream.status,
      message: `${service} responded with HTTP ${upstream.status}`,
      correlationId: String(res.locals.socCorrelationId || req.headers["x-correlation-id"] || req.headers["x-request-id"] || `proxy-${Date.now()}`),
      affectedEntity: req.originalUrl,
      source: "service-proxy",
    });

    proxiedRequests.inc({
      service,

      method:
        req.method,

      status:
        String(
          upstream.status
        ),
    });

    const contentType =
      upstream.headers.get(
        "content-type"
      );

    if (contentType) {
      res.setHeader(
        "content-type",
        contentType
      );
    }

    const requestId =
      upstream.headers.get(
        "x-request-id"
      );

    if (requestId) {
      res.setHeader(
        "x-request-id",
        requestId
      );
    }

    res.status(
      upstream.status
    );

    if (!responseBody) {
      return res.send();
    }

    return res.send(
      responseBody
    );
  } catch (error) {
    const message =
      error instanceof Error
        ? error.message
        : "Unknown upstream error";

    upstreamFailures.inc({
      service,
    });

    if (service !== "soc-service") emitSocEvent({
      serviceName: service,
      eventType: "SERVICE_FAILURE",
      severity: "HIGH",
      userId: req.user?.sub ?? null,
      userRole: req.user?.role ?? null,
      userEmail: /\/api\/auth\/login/.test(req.originalUrl)
        ? (typeof req.body?.email === "string"
            ? req.body.email.trim().toLowerCase()
            : null)
        : (req.user?.email ?? null),
      sourceIp: req.ip ?? null,
      endpoint: req.originalUrl,
      httpMethod: req.method,
      statusCode: 503,
      message: `${service} upstream request failed: ${message}`,
      correlationId: String(res.locals.socCorrelationId || `failure-${Date.now()}`),
      affectedEntity: service,
      source: "service-proxy",
    });

    req.log.error({
      eventType:
        "GATEWAY_UPSTREAM_FAILURE",

      service,

      targetUrl:
        `${targetBaseUrl}${req.originalUrl}`,

      message,

      error,
    });

    return res
      .status(503)
      .json({
        error:
          "SERVICE_UNAVAILABLE",

        service,

        message:
          `${service} is temporarily unavailable.`,
      });
  }
}

/* =========================================================
   PUBLIC AUTH ROUTES
========================================================= */

app.post(
  "/api/auth/register",

  loginLimiter,

  (
    req,
    res
  ) => {
    void proxyRequest(
      req,
      res,
      env.USER_SERVICE_URL,
      "user-service"
    );
  }
);

app.post(
  "/api/auth/login",

  loginLimiter,

  (
    req,
    res
  ) => {
    void proxyRequest(
      req,
      res,
      env.USER_SERVICE_URL,
      "user-service"
    );
  }
);

app.post(
  "/api/auth/verify-email",

  loginLimiter,

  (
    req,
    res
  ) => {
    void proxyRequest(
      req,
      res,
      env.USER_SERVICE_URL,
      "user-service"
    );
  }
);

/* =========================================================
   USER SERVICE ROUTES
========================================================= */

app.use(
  "/api/users",

  authenticate,

  (
    req,
    res
  ) => {
    void proxyRequest(
      req,
      res,
      env.USER_SERVICE_URL,
      "user-service"
    );
  }
);

/* =========================================================
   VISITOR SERVICE ROUTES
========================================================= */

app.use(
  "/api/visitors",

  authenticate,

  (
    req,
    res
  ) => {
    void proxyRequest(
      req,
      res,
      env.VISITOR_SERVICE_URL,
      "visitor-service"
    );
  }
);

/* =========================================================
   ACCESS SERVICE ROUTES
========================================================= */

app.use(
  "/api/access",

  authenticate,

  authorizeAccessRoute,

  (
    req,
    res
  ) => {
    void proxyRequest(
      req,
      res,
      env.ACCESS_SERVICE_URL,
      "access-service"
    );
  }
);

/* =========================================================
   PHASE 2 SOC API
========================================================= */

app.use(
  "/api/soc",
  authenticate,
  requireRoles("SECURITY", "ADMIN"),
  (req, res) => {
    void proxyRequest(req, res, env.SOC_SERVICE_URL || "http://localhost:4004", "soc-service");
  }
);

/* =========================================================
   SERVICE HEALTH
========================================================= */

async function checkServiceHealth(
  name: ServiceName,
  baseUrl: string
): Promise<ServiceHealth> {
  try {
    const response =
      await fetch(
        `${baseUrl}/health`,
        {
          method: "GET",

          headers: {
            accept:
              "application/json",
          },

          signal:
            AbortSignal.timeout(
              4_000
            ),
        }
      );

    return {
      name,

      ok:
        response.ok,

      status:
        response.status,
    };
  } catch (error) {
    return {
      name,

      ok: false,

      error:
        error instanceof Error
          ? error.message
          : "Unknown health check error",
    };
  }
}

app.get(
  "/health",

  async (
    _req,
    res
  ) => {
    const services =
      await Promise.all([
        checkServiceHealth(
          "user-service",
          env.USER_SERVICE_URL
        ),

        checkServiceHealth(
          "visitor-service",
          env.VISITOR_SERVICE_URL
        ),

        checkServiceHealth(
          "access-service",
          env.ACCESS_SERVICE_URL
        ),

        ...(env.SOC_SERVICE_URL ? [checkServiceHealth("soc-service", env.SOC_SERVICE_URL)] : []),
      ]);

    const allHealthy =
      services.every(
        (service) =>
          service.ok
      );

    return res
      .status(
        allHealthy
          ? 200
          : 503
      )
      .json({
        service:
          "api-gateway",

        status:
          allHealthy
            ? "healthy"
            : "degraded",

        services,

        timestamp:
          new Date()
            .toISOString(),
      });
  }
);

/* =========================================================
   PROMETHEUS METRICS
========================================================= */

app.get(
  "/metrics",

  async (
    _req,
    res
  ) => {
    res.setHeader(
      "Content-Type",
      promClient.register
        .contentType
    );

    return res.send(
      await promClient.register
        .metrics()
    );
  }
);

/* =========================================================
   GATEWAY INFORMATION
========================================================= */

app.get(
  "/",

  (_req, res) => {
    return res.json({
      application:
        "Residence Visitor Access Management",

      service:
        "api-gateway",

      status:
        "running",

      version:
        "1.0.0",

      endpoints: {
        health:
          "/health",

        metrics:
          "/metrics",

        authentication: [
          "POST /api/auth/register",
          "POST /api/auth/login",
          "POST /api/auth/verify-email",
        ],

        users:
          "/api/users/*",

        visitors:
          "/api/visitors/*",

        access:
          "/api/access/*",

        soc:
          "/api/soc/* (SECURITY/ADMIN)",
      },
    });
  }
);

/* =========================================================
   404
========================================================= */

app.use(
  (
    req: Request,
    res: Response
  ) => {
    req.log.warn({
      eventType:
        "GATEWAY_ROUTE_NOT_FOUND",

      method:
        req.method,

      path:
        req.originalUrl,

      ip:
        req.ip,
    });

    return res
      .status(404)
      .json({
        error:
          "NOT_FOUND",

        message:
          `Gateway route ${req.method} ${req.originalUrl} was not found.`,
      });
  }
);

/* =========================================================
   GLOBAL ERROR HANDLER
========================================================= */

app.use(
  (
    error: unknown,
    req: Request,
    res: Response,
    _next: NextFunction
  ) => {
    if (
      error instanceof
      z.ZodError
    ) {
      return res
        .status(400)
        .json({
          error:
            "VALIDATION_ERROR",

          message:
            "Invalid request data.",

          details:
            error.flatten(),
        });
    }

    const message =
      error instanceof Error
        ? error.message
        : "Unknown gateway error";

    req.log.error({
      eventType:
        "GATEWAY_ERROR",

      message,

      error,

      method:
        req.method,

      path:
        req.originalUrl,
    });

    return res
      .status(500)
      .json({
        error:
          "GATEWAY_ERROR",

        message:
          "An unexpected API Gateway error occurred.",
      });
  }
);

/* =========================================================
   SERVER STARTUP / SHUTDOWN
========================================================= */

let server:
  ReturnType<
    typeof app.listen
  >;

async function shutdown(
  signal: string
) {
  logger.info({
    eventType:
      "SERVICE_SHUTTING_DOWN",

    service:
      "api-gateway",

    signal,
  });

  server.close(() => {
    logger.info({
      eventType:
        "SERVICE_STOPPED",

      service:
        "api-gateway",
    });

    process.exit(0);
  });
}

process.on(
  "SIGINT",
  () => {
    void shutdown(
      "SIGINT"
    );
  }
);

process.on(
  "SIGTERM",
  () => {
    void shutdown(
      "SIGTERM"
    );
  }
);

server = app.listen(
  port,
  () => {
    logger.info({
      eventType:
        "SERVICE_STARTED",

      service:
        "api-gateway",

      port,

      url:
        `http://localhost:${port}`,

      health:
        `http://localhost:${port}/health`,

      metrics:
        `http://localhost:${port}/metrics`,
    });
  }
);
