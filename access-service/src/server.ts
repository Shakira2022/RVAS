import path from "node:path";

import cors from "cors";
import dotenv from "dotenv";
import express, {
  NextFunction,
  Request,
  Response,
} from "express";
import helmet from "helmet";
import jwt, {
  JwtPayload,
} from "jsonwebtoken";
import { Pool } from "pg";
import pino from "pino";
import pinoHttp from "pino-http";
import * as promClient from "prom-client";
import swaggerUi from "swagger-ui-express";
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
  SUPABASE_DB_URL: z
    .string()
    .min(
      1,
      "SUPABASE_DB_URL is required"
    ),

  JWT_SECRET: z
    .string()
    .min(
      32,
      "JWT_SECRET must contain at least 32 characters"
    ),

  INTERNAL_SERVICE_TOKEN: z
    .string()
    .min(
      16,
      "INTERNAL_SERVICE_TOKEN must contain at least 16 characters"
    ),

  VISITOR_SERVICE_URL: z
    .string()
    .url(),

  LOG_LEVEL: z
    .string()
    .default("info"),

  ACCESS_SERVICE_PORT: z
    .coerce
    .number()
    .int()
    .positive()
    .default(4003),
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
  residence: string | null;
}

interface VisitorRecord {
  id: string;

  hostUserId?: string;
  hostEmail?: string | null;

  visitorName: string;
  visitorPhone?: string | null;

  residence: string;

  visitDate: string;
  startTime: string;
  endTime: string;

  purpose?: string;

  status: string;

  accessCode: string;
}

type AccessEventType =
  | "ENTRY"
  | "EXIT"
  | "VALIDATION";

type AccessDecision =
  | "GRANTED"
  | "DENIED";

interface AccessValidationResult {
  ok: boolean;
  reason: string;
}

interface CircuitBreakerState {
  failures: number;
  openUntil: number;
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
   DATABASE
========================================================= */

const db = new Pool({
  connectionString:
    env.SUPABASE_DB_URL,

  ssl: {
    rejectUnauthorized: false,
  },

  max: 5,

  idleTimeoutMillis: 30_000,

  connectionTimeoutMillis: 10_000,
});

db.on("error", (error) => {
  logger.error({
    eventType:
      "DATABASE_POOL_ERROR",

    error,
  });
});

/* =========================================================
   LOGGING
========================================================= */

const logger = pino({
  level: env.LOG_LEVEL,

  base: {
    service: "access-service",
  },

  timestamp:
    pino.stdTimeFunctions
      .isoTime,
});

/* =========================================================
   EXPRESS APP
========================================================= */

const app = express();

const port =
  env.ACCESS_SERVICE_PORT;

app.disable("x-powered-by");

app.set("trust proxy", 1);

app.use(
  helmet({
    contentSecurityPolicy: false,
  })
);

app.use(
  cors({
    origin: true,
    credentials: true,
  })
);

app.use(
  express.json({
    limit: "1mb",
  })
);

app.use(
  pinoHttp({
    logger,

    customProps() {
      return {
        service:
          "access-service",
      };
    },
  })
);

/* =========================================================
   PROMETHEUS METRICS
========================================================= */

promClient.collectDefaultMetrics({
  prefix:
    "access_service_",
});

const accessDecisions =
  new promClient.Counter({
    name:
      "access_service_decisions_total",

    help:
      "Number of access decisions processed by the Access Service",

    labelNames: [
      "decision",
      "reason",
      "event_type",
    ] as const,
  });

const dependencyFailures =
  new promClient.Counter({
    name:
      "access_service_dependency_failures_total",

    help:
      "Number of failed calls from Access Service to dependent services",
  });

const visitorServiceRequests =
  new promClient.Counter({
    name:
      "access_service_visitor_service_requests_total",

    help:
      "Number of requests made to the Visitor Service",

    labelNames: [
      "result",
    ] as const,
  });

const accessEventsCreated =
  new promClient.Counter({
    name:
      "access_service_events_created_total",

    help:
      "Number of access events persisted",

    labelNames: [
      "event_type",
    ] as const,
  });

const suspiciousEventsCreated =
  new promClient.Counter({
    name:
      "access_service_security_events_total",

    help:
      "Number of security events created",

    labelNames: [
      "event_type",
      "severity",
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

    req.log.info({
      eventType:
        "REQUEST_RECEIVED",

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
            "REQUEST_COMPLETED",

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
        });
      }
    );

    next();
  }
);

/* =========================================================
   AUTHENTICATION
========================================================= */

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
    req.log.warn({
      eventType:
        "AUTHENTICATION_REQUIRED",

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

    const parsed =
      parseAuthenticatedUser(
        payload
      );

    req.user = parsed;

    return next();
  } catch {
    req.log.warn({
      eventType:
        "INVALID_ACCESS_TOKEN",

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

function parseAuthenticatedUser(
  payload: JwtPayload
): AuthenticatedUser {
  const schema = z.object({
    sub: z.string().min(1),

    email:
      z.string().email(),

    role:
      z.enum([
        "STUDENT",
        "SECURITY",
        "ADMIN",
      ]),

    residence:
      z.string()
        .nullable()
        .default(null),
  });

  return schema.parse(
    payload
  );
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
      req.log.warn({
        eventType:
          "UNAUTHORIZED_ACCESS",

        userId:
          req.user?.sub ??
          null,

        role:
          req.user?.role ??
          null,

        method:
          req.method,

        path:
          req.originalUrl,

        ip:
          req.ip,
      });

      return res
        .status(403)
        .json({
          error:
            "FORBIDDEN",

          message:
            "You do not have permission to perform this action.",
        });
    }

    return next();
  };
}

/* =========================================================
   CIRCUIT BREAKER
========================================================= */

const circuitBreaker:
  CircuitBreakerState = {
    failures: 0,
    openUntil: 0,
  };

const MAX_RETRIES = 3;

const CIRCUIT_FAILURE_LIMIT =
  3;

const CIRCUIT_OPEN_MS =
  15_000;

function sleep(
  milliseconds: number
) {
  return new Promise<void>(
    (resolve) => {
      setTimeout(
        resolve,
        milliseconds
      );
    }
  );
}

function isCircuitOpen() {
  return (
    Date.now() <
    circuitBreaker.openUntil
  );
}

/* =========================================================
   VISITOR SERVICE CLIENT
========================================================= */

async function getVisitorByCode(
  code: string
): Promise<VisitorRecord | null> {
  if (isCircuitOpen()) {
    throw new Error(
      "CIRCUIT_OPEN"
    );
  }

  let lastError:
    Error | undefined;

  for (
    let attempt = 1;
    attempt <= MAX_RETRIES;
    attempt += 1
  ) {
    try {
      visitorServiceRequests.inc({
        result: "attempt",
      });

      const response =
        await fetch(
          `${
            env.VISITOR_SERVICE_URL
          }/internal/visitors/code/${encodeURIComponent(
            code
          )}`,
          {
            method: "GET",

            headers: {
              "x-internal-token":
                env.INTERNAL_SERVICE_TOKEN,

              accept:
                "application/json",
            },

            signal:
              AbortSignal.timeout(
                5_000
              ),
          }
        );

      if (
        response.status ===
        404
      ) {
        circuitBreaker.failures =
          0;

        visitorServiceRequests.inc({
          result:
            "not_found",
        });

        return null;
      }

      if (!response.ok) {
        throw new Error(
          `VISITOR_SERVICE_HTTP_${response.status}`
        );
      }

      const visitor =
        (await response.json()) as VisitorRecord;

      circuitBreaker.failures =
        0;

      circuitBreaker.openUntil =
        0;

      visitorServiceRequests.inc({
        result:
          "success",
      });

      return visitor;
    } catch (error) {
      dependencyFailures.inc();

      visitorServiceRequests.inc({
        result:
          "failure",
      });

      lastError =
        error instanceof Error
          ? error
          : new Error(
              "UNKNOWN_VISITOR_SERVICE_ERROR"
            );

      logger.warn({
        eventType:
          "DEPENDENCY_CALL_FAILED",

        targetService:
          "visitor-service",

        attempt,

        maximumAttempts:
          MAX_RETRIES,

        error:
          lastError.message,
      });

      if (
        attempt <
        MAX_RETRIES
      ) {
        await sleep(
          150 * attempt
        );
      }
    }
  }

  circuitBreaker.failures +=
    1;

  if (
    circuitBreaker.failures >=
    CIRCUIT_FAILURE_LIMIT
  ) {
    circuitBreaker.openUntil =
      Date.now() +
      CIRCUIT_OPEN_MS;

    logger.error({
      eventType:
        "CIRCUIT_BREAKER_OPENED",

      targetService:
        "visitor-service",

      openForMilliseconds:
        CIRCUIT_OPEN_MS,
    });
  }

  throw (
    lastError ??
    new Error(
      "VISITOR_SERVICE_UNAVAILABLE"
    )
  );
}

/* =========================================================
   SECURITY EVENTS
========================================================= */

async function createSecurityEvent(
  eventType: string,
  severity: string,
  description: string,
  req: Request,
  metadata: Record<
    string,
    unknown
  > = {}
) {
  const enrichedMetadata = {
    actorEmail:
      req.user?.email ??
      null,

    actorRole:
      req.user?.role ??
      null,

    actorResidence:
      req.user?.residence ??
      null,

    ...metadata,
  };

  await db.query(
    `
      INSERT INTO accesssvc.security_events
      (
        event_type,
        severity,
        source_ip,
        user_id,
        description,
        metadata
      )
      VALUES
      (
        $1,
        $2,
        $3,
        $4,
        $5,
        $6::jsonb
      )
    `,
    [
      eventType,
      severity,
      req.ip ?? null,
      req.user?.sub ??
        null,
      description,
      JSON.stringify(
        enrichedMetadata
      ),
    ]
  );

  suspiciousEventsCreated.inc({
    event_type:
      eventType,

    severity,
  });

  req.log.warn({
    eventType,
    severity,
    description,
    metadata:
      enrichedMetadata,
  });
}

/* =========================================================
   VISIT VALIDATION
========================================================= */

function validateVisitorForTime(
  visitor: VisitorRecord,
  when: Date
): AccessValidationResult {
  if (
    visitor.status !==
    "APPROVED"
  ) {
    return {
      ok: false,

      reason:
        `VISIT_${visitor.status}`,
    };
  }

  /*
   * Visitor Service stores visitDate
   * as YYYY-MM-DD and start/end
   * times as HH:mm.
   *
   * The comparison below uses the
   * service's local calendar values
   * consistently rather than mixing
   * UTC dates and local times.
   */

  /*
   * Docker containers commonly run in UTC.
   * RVAS residence access rules are evaluated in
   * South African local time (Africa/Johannesburg,
   * UTC+02:00 with no daylight-saving changes).
   *
   * Formatting the instant explicitly in this
   * timezone prevents a 06:23 South African access
   * attempt from being compared as 04:23 UTC.
   */
  const localParts =
    new Intl.DateTimeFormat(
      "en-GB",
      {
        timeZone:
          "Africa/Johannesburg",
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hourCycle: "h23",
      }
    ).formatToParts(when);

  const part = (
    type:
      | "year"
      | "month"
      | "day"
      | "hour"
      | "minute"
  ) =>
    localParts.find(
      (item) =>
        item.type === type
    )?.value ?? "";

  const currentDate =
    `${part("year")}-${part("month")}-${part("day")}`;

  const currentTime =
    `${part("hour")}:${part("minute")}`;

  if (
    currentDate !==
    visitor.visitDate
  ) {
    return {
      ok: false,
      reason:
        "WRONG_DATE",
    };
  }

  if (
    currentTime <
      visitor.startTime ||
    currentTime >
      visitor.endTime
  ) {
    return {
      ok: false,

      reason:
        "OUTSIDE_TIME_WINDOW",
    };
  }

  return {
    ok: true,
    reason: "VALID",
  };
}

/* =========================================================
   REQUEST VALIDATION
========================================================= */

const accessBodySchema =
  z.object({
    accessCode: z
      .string()
      .trim()
      .min(4)
      .max(100),

    residence: z
      .string()
      .trim()
      .min(1)
      .max(150)
      .optional(),

    eventTime: z
      .string()
      .datetime({
        offset: true,
      })
      .optional(),
  });

/* =========================================================
   ACCESS PROCESSING
========================================================= */

async function processAccessEvent(
  req: Request,
  res: Response,
  eventType: AccessEventType
) {
  const body =
    accessBodySchema.parse(
      req.body
    );

  const assignedResidence =
    req.user!.residence;

  if (
    assignedResidence &&
    body.residence &&
    body.residence !==
      assignedResidence
  ) {
    await createSecurityEvent(
      "SECURITY_RESIDENCE_SCOPE_DENIED",
      "WARNING",
      "A security officer attempted to process access for a residence outside their assignment.",
      req,
      {
        assignedResidence,
        requestedResidence:
          body.residence,
        accessCode:
          body.accessCode,
      }
    );

    return res
      .status(403)
      .json({
        error:
          "RESIDENCE_SCOPE_DENIED",
        message:
          "Security officers may only process access for their assigned residence.",
      });
  }

  let visitor:
    VisitorRecord | null;

  try {
    visitor =
      await getVisitorByCode(
        body.accessCode
      );
  } catch (error) {
    const message =
      error instanceof Error
        ? error.message
        : "UNKNOWN_ERROR";

    await createSecurityEvent(
      "DEPENDENCY_FAILURE",
      "HIGH",
      "Visitor Service was unavailable while validating an access request.",
      req,
      {
        targetService:
          "visitor-service",

        message,

        accessCode:
          body.accessCode,
      }
    );

    return res
      .status(503)
      .json({
        error:
          "VISITOR_SERVICE_UNAVAILABLE",

        message:
          "Visitor validation is temporarily unavailable. Please try again.",
      });
  }

  const eventTime =
    body.eventTime
      ? new Date(
          body.eventTime
        )
      : new Date();

  let decision:
    AccessDecision =
      "DENIED";

  let reason =
    "INVALID_CODE";

  let visitorId:
    string | null =
      null;

  let residence:
    string | null =
      assignedResidence ??
      body.residence ??
      null;

  if (visitor) {
    visitorId =
      visitor.id;

    residence =
      residence ??
      visitor.residence;

    const validation =
      validateVisitorForTime(
        visitor,
        eventTime
      );

    reason =
      validation.reason;

    if (
      validation.ok &&
      (!residence ||
        residence ===
          visitor.residence)
    ) {
      decision =
        "GRANTED";

      reason =
        "VALID";
    } else if (
      validation.ok &&
      residence &&
      residence !==
        visitor.residence
    ) {
      reason =
        "WRONG_RESIDENCE";
    }
  }

  await db.query(
    `
      INSERT INTO accesssvc.access_events
      (
        visitor_id,
        access_code,
        residence,
        event_type,
        decision,
        reason,
        performed_by,
        source_ip,
        event_time,
        metadata
      )
      VALUES
      (
        $1,
        $2,
        $3,
        $4,
        $5,
        $6,
        $7,
        $8,
        $9,
        $10::jsonb
      )
    `,
    [
      visitorId,
      body.accessCode,
      residence,
      eventType,
      decision,
      reason,
      req.user!.sub,
      req.ip ?? null,
      eventTime.toISOString(),

      JSON.stringify({
        visitorName:
          visitor?.visitorName ??
          null,

        hostUserId:
          visitor?.hostUserId ??
          null,

        hostEmail:
          visitor?.hostEmail ??
          null,

        performedByEmail:
          req.user!.email,

        performedByRole:
          req.user!.role,

        securityResidence:
          req.user!.residence,
      }),
    ]
  );

  accessEventsCreated.inc({
    event_type:
      eventType,
  });

  accessDecisions.inc({
    decision,
    reason,
    event_type:
      eventType,
  });

  req.log.info({
    eventType:
      decision === "GRANTED"
        ? "ACCESS_GRANTED"
        : "ACCESS_DENIED",

    accessEventType:
      eventType,

    visitorId,

    accessCode:
      body.accessCode,

    residence,

    decision,

    reason,

    performedBy:
      req.user!.sub,
  });

  /*
   * Detect repeated denied
   * requests from the same source.
   */

  if (
    decision === "DENIED"
  ) {
    const deniedAttempts =
      await db.query<{
        count: number;
      }>(
        `
          SELECT
            COUNT(*)::int AS count

          FROM
            accesssvc.access_events

          WHERE
            source_ip = $1

            AND decision =
              'DENIED'

            AND event_time >
              NOW() -
              INTERVAL '5 minutes'
        `,
        [
          req.ip ?? null,
        ]
      );

    const count =
      deniedAttempts
        .rows[0]
        ?.count ?? 0;

    if (count >= 5) {
      await createSecurityEvent(
        "SUSPICIOUS_ACCESS_ATTEMPTS",
        "HIGH",
        "Five or more denied access attempts occurred from the same source within five minutes.",
        req,
        {
          count,

          accessCode:
            body.accessCode,

          residence,
        }
      );
    }
  }

  const statusCode =
    decision === "GRANTED"
      ? 200
      : 403;

  return res
    .status(statusCode)
    .json({
      decision,
      reason,

      visitor,

      eventType,

      eventTime:
        eventTime.toISOString(),
    });
}

/* =========================================================
   ACCESS ROUTES
========================================================= */

app.post(
  "/api/access/validate",

  authenticate,

  requireRoles(
    "SECURITY"
  ),

  (
    req,
    res,
    next
  ) => {
    processAccessEvent(
      req,
      res,
      "VALIDATION"
    ).catch(next);
  }
);

app.post(
  "/api/access/entry",

  authenticate,

  requireRoles(
    "SECURITY"
  ),

  (
    req,
    res,
    next
  ) => {
    processAccessEvent(
      req,
      res,
      "ENTRY"
    ).catch(next);
  }
);

app.post(
  "/api/access/exit",

  authenticate,

  requireRoles(
    "SECURITY"
  ),

  (
    req,
    res,
    next
  ) => {
    processAccessEvent(
      req,
      res,
      "EXIT"
    ).catch(next);
  }
);

/* =========================================================
   ACCESS EVENT HISTORY
========================================================= */

app.get(
  "/api/access/events",

  authenticate,

  requireRoles(
    "SECURITY",
    "ADMIN"
  ),

  async (
    req,
    res,
    next
  ) => {
    try {
      const assignedResidence =
        req.user!.role ===
          "SECURITY"
          ? req.user!.residence
          : null;

      const result =
        assignedResidence
          ? await db.query(
              `
                SELECT
                  *,
                  metadata ->> 'visitorName'
                    AS visitor_name,
                  metadata ->> 'performedByEmail'
                    AS performed_by_email,
                  metadata ->> 'hostEmail'
                    AS host_email
                FROM
                  accesssvc.access_events
                WHERE
                  residence = $1
                ORDER BY
                  event_time DESC
                LIMIT 100
              `,
              [assignedResidence]
            )
          : await db.query(
              `
                SELECT
                  *,
                  metadata ->> 'visitorName'
                    AS visitor_name,
                  metadata ->> 'performedByEmail'
                    AS performed_by_email,
                  metadata ->> 'hostEmail'
                    AS host_email
                FROM
                  accesssvc.access_events
                ORDER BY
                  event_time DESC
                LIMIT 100
              `
            );

      return res.json(
        result.rows
      );
    } catch (error) {
      return next(error);
    }
  }
);

/* =========================================================
   SECURITY / SUSPICIOUS EVENTS
========================================================= */

app.get(
  "/api/access/suspicious",

  authenticate,

  requireRoles(
    "SECURITY",
    "ADMIN"
  ),

  async (
    req,
    res,
    next
  ) => {
    try {
      const assignedResidence =
        req.user!.role ===
          "SECURITY"
          ? req.user!.residence
          : null;

      const result =
        assignedResidence
          ? await db.query(
              `
                SELECT *
                FROM accesssvc.security_events
                WHERE
                  user_id = $1
                  OR metadata ->> 'residence' = $2
                  OR metadata ->> 'assignedResidence' = $2
                ORDER BY created_at DESC
                LIMIT 100
              `,
              [
                req.user!.sub,
                assignedResidence,
              ]
            )
          : await db.query(
              `
                SELECT *
                FROM accesssvc.security_events
                ORDER BY created_at DESC
                LIMIT 100
              `
            );

      return res.json(
        result.rows
      );
    } catch (error) {
      return next(error);
    }
  }
);

/* =========================================================
   HEALTH CHECK
========================================================= */

app.get(
  "/health",
  async (
    _req,
    res
  ) => {
    try {
      await db.query(
        "SELECT 1"
      );

      return res.json({
        service:
          "access-service",

        status:
          "healthy",

        database:
          "connected",

        visitorServiceCircuit:
          isCircuitOpen()
            ? "open"
            : "closed",

        circuitFailures:
          circuitBreaker.failures,

        timestamp:
          new Date()
            .toISOString(),
      });
    } catch (error) {
      logger.error({
        eventType:
          "HEALTH_CHECK_FAILED",

        error,
      });

      return res
        .status(503)
        .json({
          service:
            "access-service",

          status:
            "unhealthy",

          database:
            "unavailable",

          timestamp:
            new Date()
              .toISOString(),
        });
    }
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
   OPENAPI / SWAGGER
========================================================= */

const openApiSpecification = {
  openapi: "3.0.3",

  info: {
    title:
      "Residence Visitor Access - Access Service API",

    version:
      "1.0.0",

    description:
      "API responsible for visitor access validation, residence entry and exit events, access history and suspicious access activity.",
  },

  servers: [
    {
      url:
        "http://localhost:4003",

      description:
        "Access Service direct development URL",
    },

    {
      url:
        "http://localhost:8080",

      description:
        "API Gateway URL",
    },
  ],

  components: {
    securitySchemes: {
      bearerAuth: {
        type: "http",
        scheme: "bearer",
        bearerFormat:
          "JWT",
      },
    },

    schemas: {
      AccessRequest: {
        type: "object",

        required: [
          "accessCode",
        ],

        properties: {
          accessCode: {
            type: "string",
            example:
              "VIS-8X2K91",
          },

          residence: {
            type: "string",
            example:
              "Building A",
          },

          eventTime: {
            type: "string",
            format:
              "date-time",

            example:
              "2026-09-03T18:30:00+02:00",
          },
        },
      },

      AccessResponse: {
        type: "object",

        properties: {
          decision: {
            type: "string",

            enum: [
              "GRANTED",
              "DENIED",
            ],

            example:
              "GRANTED",
          },

          reason: {
            type: "string",

            example:
              "VALID",
          },

          eventType: {
            type: "string",

            example:
              "ENTRY",
          },

          eventTime: {
            type: "string",

            format:
              "date-time",
          },
        },
      },

      ErrorResponse: {
        type: "object",

        properties: {
          error: {
            type: "string",

            example:
              "FORBIDDEN",
          },

          message: {
            type: "string",
          },
        },
      },
    },
  },

  paths: {
    "/api/access/validate": {
      post: {
        summary:
          "Validate a visitor access code",

        description:
          "SECURITY only. Validates whether an approved visitor may access the officer's assigned residence at the current or supplied event time.",

        security: [
          {
            bearerAuth: [],
          },
        ],

        requestBody: {
          required: true,

          content: {
            "application/json": {
              schema: {
                $ref:
                  "#/components/schemas/AccessRequest",
              },

              example: {
                accessCode:
                  "VIS-8X2K91",

                residence:
                  "Building A",
              },
            },
          },
        },

        responses: {
          "200": {
            description:
              "Access validation succeeded",
          },

          "401": {
            description:
              "Authentication token required or invalid",
          },

          "403": {
            description:
              "Access denied or insufficient role",
          },

          "503": {
            description:
              "Visitor Service unavailable",
          },
        },
      },
    },

    "/api/access/entry": {
      post: {
        summary:
          "Validate and record visitor entry",

        description:
          "SECURITY only. Validates the supplied visitor access code and records an ENTRY access event with the security officer identity in event metadata.",

        security: [
          {
            bearerAuth: [],
          },
        ],

        requestBody: {
          required: true,

          content: {
            "application/json": {
              schema: {
                $ref:
                  "#/components/schemas/AccessRequest",
              },

              example: {
                accessCode:
                  "VIS-8X2K91",

                residence:
                  "Building A",
              },
            },
          },
        },

        responses: {
          "200": {
            description:
              "Visitor access granted and entry recorded",
          },

          "401": {
            description:
              "Authentication required",
          },

          "403": {
            description:
              "Visitor access denied or user role forbidden",
          },

          "503": {
            description:
              "Visitor Service dependency unavailable",
          },
        },
      },
    },

    "/api/access/exit": {
      post: {
        summary:
          "Validate and record visitor exit (SECURITY)",

        security: [
          {
            bearerAuth: [],
          },
        ],

        requestBody: {
          required: true,

          content: {
            "application/json": {
              schema: {
                $ref:
                  "#/components/schemas/AccessRequest",
              },
            },
          },
        },

        responses: {
          "200": {
            description:
              "Exit recorded successfully",
          },

          "403": {
            description:
              "Access validation failed",
          },

          "503": {
            description:
              "Visitor Service unavailable",
          },
        },
      },
    },

    "/api/access/events": {
      get: {
        summary:
          "Get recent access events",

        description:
          "Returns the latest recorded access events. SECURITY is scoped to its assigned residence; ADMIN receives system-wide read-only history.",

        security: [
          {
            bearerAuth: [],
          },
        ],

        responses: {
          "200": {
            description:
              "Access event list returned",
          },

          "403": {
            description:
              "Security or administrator role required",
          },
        },
      },
    },

    "/api/access/suspicious": {
      get: {
        summary:
          "Get suspicious security events",

        description:
          "Returns recent suspicious or security-relevant events created by the Access Service.",

        security: [
          {
            bearerAuth: [],
          },
        ],

        responses: {
          "200": {
            description:
              "Security event list returned",
          },

          "403": {
            description:
              "Security or administrator role required",
          },
        },
      },
    },

    "/health": {
      get: {
        summary:
          "Access Service health check",

        responses: {
          "200": {
            description:
              "Service and database are healthy",
          },

          "503": {
            description:
              "Service dependency is unhealthy",
          },
        },
      },
    },

    "/metrics": {
      get: {
        summary:
          "Prometheus metrics",

        responses: {
          "200": {
            description:
              "Prometheus-formatted service metrics",
          },
        },
      },
    },
  },
};

app.use(
  "/docs",

  swaggerUi.serve,

  swaggerUi.setup(
    openApiSpecification,
    {
      customSiteTitle:
        "Access Service API",
    }
  )
);

app.get(
  "/openapi.json",

  (_req, res) => {
    return res.json(
      openApiSpecification
    );
  }
);

/* =========================================================
   404 HANDLER
========================================================= */

app.use(
  (
    req: Request,
    res: Response
  ) => {
    return res
      .status(404)
      .json({
        error:
          "NOT_FOUND",

        message:
          `Route ${req.method} ${req.originalUrl} was not found.`,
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
            "The request contains invalid data.",

          details:
            error.flatten(),
        });
    }

    const message =
      error instanceof Error
        ? error.message
        : "Unknown error";

    req.log.error({
      eventType:
        "SERVICE_ERROR",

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
          "INTERNAL_ERROR",

        message:
          "An unexpected error occurred in the Access Service.",
      });
  }
);

/* =========================================================
   GRACEFUL SHUTDOWN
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

    signal,
  });

  server.close(
    async () => {
      try {
        await db.end();

        logger.info({
          eventType:
            "SERVICE_STOPPED",
        });

        process.exit(0);
      } catch (error) {
        logger.error({
          eventType:
            "SHUTDOWN_ERROR",

          error,
        });

        process.exit(1);
      }
    }
  );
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

/* =========================================================
   START SERVER
========================================================= */

server = app.listen(
  port,
  () => {
    logger.info({
      eventType:
        "SERVICE_STARTED",

      service:
        "access-service",

      port,

      docs:
        `http://localhost:${port}/docs`,

      health:
        `http://localhost:${port}/health`,

      metrics:
        `http://localhost:${port}/metrics`,
    });
  }
);