import crypto from "node:crypto";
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

// Support both the original monorepo layout and this archive's service-folder layout.
// Existing environment variables (including Docker Compose env_file values) take precedence.
dotenv.config({ path: path.resolve(process.cwd(), ".env") });
dotenv.config({ path: path.resolve(process.cwd(), "../.env") });
dotenv.config({ path: path.resolve(process.cwd(), "../../.env") });

const envSchema = z.object({
  SUPABASE_DB_URL: z
    .string()
    .min(1),
  JWT_SECRET: z
    .string()
    .min(32),
  INTERNAL_SERVICE_TOKEN: z
    .string()
    .min(16),
  USER_SERVICE_URL: z
    .string()
    .url()
    .default("http://localhost:4001"),
  LOG_LEVEL: z
    .string()
    .default("info"),
  VISITOR_SERVICE_PORT: z
    .coerce
    .number()
    .int()
    .positive()
    .default(4002),
});

const env =
  envSchema.parse(
    process.env
  );

type Role =
  | "STUDENT"
  | "SECURITY"
  | "ADMIN";

interface AuthenticatedUser {
  sub: string;
  email: string;
  role: Role;
  residence:
    | string
    | null;
}

interface VisitRow {
  id: string;
  host_user_id: string;
  host_email:
    | string
    | null;
  visitor_name: string;
  visitor_phone:
    | string
    | null;
  visitor_id_number:
    | string
    | null;
  residence: string;
  visit_date:
    | string
    | Date;
  start_time: string;
  end_time: string;
  purpose:
    | string
    | null;
  status: string;
  access_code: string;
  approved_by:
    | string
    | null;
  approved_by_email:
    | string
    | null;
  approved_at:
    | string
    | Date
    | null;
  rejected_by:
    | string
    | null;
  rejected_by_email:
    | string
    | null;
  rejected_at:
    | string
    | Date
    | null;
  decision_note:
    | string
    | null;
  created_at:
    | string
    | Date;
  updated_at:
    | string
    | Date;
}

declare global {
  namespace Express {
    interface Request {
      user?: AuthenticatedUser;
    }
  }
}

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

const logger = pino({
  level: env.LOG_LEVEL,
  base: {
    service:
      "visitor-service",
  },
  timestamp:
    pino.stdTimeFunctions
      .isoTime,
});

const app = express();
const port =
  env.VISITOR_SERVICE_PORT;

app.disable(
  "x-powered-by"
);
app.set(
  "trust proxy",
  1
);
app.use(
  helmet({
    contentSecurityPolicy:
      false,
  })
);
app.use(
  cors({
    origin: true,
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
          "visitor-service",
      };
    },
  })
);

promClient.collectDefaultMetrics({
  prefix:
    "visitor_service_",
});

const requests =
  new promClient.Counter({
    name:
      "visitor_service_http_requests_total",
    help:
      "Visitor Service HTTP requests",
    labelNames: [
      "method",
      "status",
    ] as const,
  });

const created =
  new promClient.Counter({
    name:
      "visitor_service_visits_created_total",
    help:
      "Visitor requests created",
  });

const decisions =
  new promClient.Counter({
    name:
      "visitor_service_visit_decisions_total",
    help:
      "Visitor approval and rejection decisions",
    labelNames: [
      "decision",
    ] as const,
  });

app.use(
  (
    req: Request,
    res: Response,
    next: NextFunction
  ) => {
    const started =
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
        requests.inc({
          method:
            req.method,
          status:
            String(
              res.statusCode
            ),
        });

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
            started,
          userId:
            req.user?.sub ??
            null,
          role:
            req.user?.role ??
            null,
        });
      }
    );

    next();
  }
);

function parseUser(
  payload: JwtPayload
): AuthenticatedUser {
  return z
    .object({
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
      residence: z
        .string()
        .nullable()
        .default(null),
    })
    .parse(payload);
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
    return res
      .status(401)
      .json({
        error:
          "AUTH_REQUIRED",
        message:
          "Bearer token required.",
      });
  }

  try {
    const payload =
      jwt.verify(
        authorization.slice(7),
        env.JWT_SECRET
      );

    if (
      typeof payload ===
      "string"
    ) {
      throw new Error(
        "Invalid JWT payload"
      );
    }

    req.user =
      parseUser(payload);

    return next();
  } catch {
    return res
      .status(401)
      .json({
        error:
          "INVALID_TOKEN",
        message:
          "Token is invalid or expired.",
      });
  }
}

function requireRoles(
  ...allowed: Role[]
) {
  return (
    req: Request,
    res: Response,
    next: NextFunction
  ) => {
    if (
      !req.user ||
      !allowed.includes(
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
        path:
          req.originalUrl,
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

const visitSchema =
  z.object({
    visitorName: z
      .string()
      .trim()
      .min(2)
      .max(120),
    visitorPhone: z
      .string()
      .trim()
      .max(40)
      .optional(),
    visitorIdNumber: z
      .string()
      .trim()
      .max(80)
      .optional(),
    residence: z
      .string()
      .trim()
      .min(2)
      .max(120),
    visitDate: z
      .string()
      .regex(
        /^\d{4}-\d{2}-\d{2}$/
      ),
    startTime: z
      .string()
      .regex(
        /^\d{2}:\d{2}$/
      ),
    endTime: z
      .string()
      .regex(
        /^\d{2}:\d{2}$/
      ),
    purpose: z
      .string()
      .trim()
      .max(300)
      .optional(),
  });

const rejectSchema =
  z.object({
    reason: z
      .string()
      .trim()
      .max(300)
      .optional(),
  });

function generateCode() {
  return `VIS-${crypto
    .randomBytes(4)
    .toString("hex")
    .toUpperCase()}`;
}

type UserDirectoryEntry = {
  id: string;
  fullName: string;
};

async function resolveUser(
  userId: string
): Promise<UserDirectoryEntry | null> {
  const configuredBaseUrl =
    env.USER_SERVICE_URL.replace(
      /\/+$/,
      ""
    );

  const candidateBaseUrls =
    Array.from(
      new Set([
        configuredBaseUrl,
        "http://user-service:4001",
      ])
    );

  for (
    const baseUrl of
    candidateBaseUrls
  ) {
    try {
      const response =
        await fetch(
          `${baseUrl}/internal/users/${encodeURIComponent(
            userId
          )}`,
          {
            headers: {
              "x-internal-token":
                env.INTERNAL_SERVICE_TOKEN,
            },
          }
        );

      if (
        response.status ===
        404
      ) {
        return null;
      }

      if (!response.ok) {
        logger.warn({
          eventType:
            "USER_DIRECTORY_LOOKUP_FAILED",
          userId,
          userServiceUrl:
            baseUrl,
          statusCode:
            response.status,
        });

        continue;
      }

      const parsed =
        z.object({
          id: z.string().uuid(),
          fullName: z
            .string()
            .min(1),
        })
          .parse(
            await response.json()
          );

      return parsed;
    } catch (error) {
      logger.warn({
        eventType:
          "USER_DIRECTORY_LOOKUP_ERROR",
        userId,
        userServiceUrl:
          baseUrl,
        error:
          error instanceof Error
            ? error.message
            : String(error),
      });
    }
  }

  return null;
}

function formatVisitDate(
  value: string | Date
) {
  if (value instanceof Date) {
    return value.toISOString().slice(0, 10);
  }

  const text = String(value).trim();

  if (/^\d{4}-\d{2}-\d{2}$/.test(text)) {
    return text;
  }

  if (/^\d{4}-\d{2}-\d{2}/.test(text)) {
    return text.slice(0, 10);
  }

  const parsed = new Date(text);

  if (!Number.isNaN(parsed.getTime())) {
    return parsed.toISOString().slice(0, 10);
  }

  return text;
}

function mapVisit(
  row: VisitRow,
  hostName:
    | string
    | null = null
) {
  return {
    id: row.id,
    hostUserId:
      row.host_user_id,
    hostName,
    hostEmail:
      row.host_email,
    visitorName:
      row.visitor_name,
    visitorPhone:
      row.visitor_phone,
    visitorIdNumber:
      row.visitor_id_number,
    residence:
      row.residence,
    visitDate:
      formatVisitDate(
        row.visit_date
      ),
    startTime:
      String(
        row.start_time
      ).slice(0, 5),
    endTime:
      String(
        row.end_time
      ).slice(0, 5),
    purpose:
      row.purpose,
    status:
      row.status,
    accessCode:
      row.access_code,
    approvedBy:
      row.approved_by,
    approvedByEmail:
      row.approved_by_email,
    approvedAt:
      row.approved_at,
    rejectedBy:
      row.rejected_by,
    rejectedByEmail:
      row.rejected_by_email,
    rejectedAt:
      row.rejected_at,
    decisionNote:
      row.decision_note,
    createdAt:
      row.created_at,
    updatedAt:
      row.updated_at,
  };
}

async function mapVisitWithHostName(
  row: VisitRow
) {
  const user =
    await resolveUser(
      row.host_user_id
    );

  return mapVisit(
    row,
    user?.fullName ??
      null
  );
}

async function mapVisitsWithHostNames(
  rows: VisitRow[]
) {
  const uniqueHostIds =
    Array.from(
      new Set(
        rows.map(
          (row) =>
            row.host_user_id
        )
      )
    );

  const entries =
    await Promise.all(
      uniqueHostIds.map(
        async (hostUserId) => {
          const user =
            await resolveUser(
              hostUserId
            );

          return [
            hostUserId,
            user?.fullName ??
              null,
          ] as const;
        }
      )
    );

  const hostNames =
    new Map<
      string,
      string | null
    >(entries);

  return rows.map(
    (row) =>
      mapVisit(
        row,
        hostNames.get(
          row.host_user_id
        ) ?? null
      )
  );
}

function securityCanAccessResidence(
  req: Request,
  residence: string
) {
  if (
    req.user?.role !==
    "SECURITY"
  ) {
    return true;
  }

  if (!req.user.residence) {
    return true;
  }

  return (
    req.user.residence ===
    residence
  );
}

function denyWrongResidence(
  req: Request,
  res: Response,
  residence: string
) {
  req.log.warn({
    eventType:
      "SECURITY_RESIDENCE_SCOPE_DENIED",
    userId:
      req.user?.sub ??
      null,
    assignedResidence:
      req.user?.residence ??
      null,
    targetResidence:
      residence,
  });

  return res
    .status(403)
    .json({
      error:
        "RESIDENCE_SCOPE_DENIED",
      message:
        "Security officers may only manage visitor requests for their assigned residence.",
    });
}

app.post(
  "/api/visitors",
  authenticate,
  requireRoles("STUDENT"),
  async (
    req,
    res,
    next
  ) => {
    try {
      const body =
        visitSchema.parse(
          req.body
        );

      if (
        body.endTime <=
        body.startTime
      ) {
        return res
          .status(400)
          .json({
            error:
              "INVALID_TIME_RANGE",
            message:
              "End time must be later than start time.",
          });
      }

      if (
        req.user!.residence &&
        body.residence !==
          req.user!.residence
      ) {
        return res
          .status(403)
          .json({
            error:
              "RESIDENCE_SCOPE_DENIED",
            message:
              "Students may only register visitors for their own residence.",
          });
      }

      const residence =
        req.user!.residence ??
        body.residence;

      const result =
        await db.query<VisitRow>(
          `
            INSERT INTO visitorsvc.visits
            (
              host_user_id,
              host_email,
              visitor_name,
              visitor_phone,
              visitor_id_number,
              residence,
              visit_date,
              start_time,
              end_time,
              purpose,
              access_code
            )
            VALUES
            (
              $1,$2,$3,$4,$5,
              $6,$7,$8,$9,$10,$11
            )
            RETURNING *
          `,
          [
            req.user!.sub,
            req.user!.email,
            body.visitorName,
            body.visitorPhone ??
              null,
            body.visitorIdNumber ??
              null,
            residence,
            body.visitDate,
            body.startTime,
            body.endTime,
            body.purpose ??
              null,
            generateCode(),
          ]
        );

      created.inc();

      const visit =
        result.rows[0];

      req.log.info({
        eventType:
          "VISITOR_REQUEST_CREATED",
        visitId:
          visit?.id,
        hostUserId:
          req.user!.sub,
        residence,
      });

      return res
        .status(201)
        .json(
          mapVisit(
            visit!
          )
        );
    } catch (error) {
      return next(error);
    }
  }
);

app.get(
  "/api/visitors/my",
  authenticate,
  requireRoles("STUDENT"),
  async (
    req,
    res,
    next
  ) => {
    try {
      const result =
        await db.query<VisitRow>(
          `
            SELECT *
            FROM visitorsvc.visits
            WHERE host_user_id = $1
            ORDER BY created_at DESC
          `,
          [req.user!.sub]
        );

      return res.json(
        result.rows.map(
          (row) =>
            mapVisit(row)
        )
      );
    } catch (error) {
      return next(error);
    }
  }
);

app.get(
  "/api/visitors",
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
      const securityResidence =
        req.user!.role ===
          "SECURITY"
          ? req.user!
              .residence
          : null;

      const result =
        securityResidence
          ? await db.query<VisitRow>(
              `
                SELECT *
                FROM visitorsvc.visits
                WHERE residence = $1
                ORDER BY created_at DESC
              `,
              [
                securityResidence,
              ]
            )
          : await db.query<VisitRow>(
              `
                SELECT *
                FROM visitorsvc.visits
                ORDER BY created_at DESC
              `
            );

      return res.json(
        await mapVisitsWithHostNames(
          result.rows
        )
      );
    } catch (error) {
      return next(error);
    }
  }
);

app.get(
  "/api/visitors/:id",
  authenticate,
  async (
    req,
    res,
    next
  ) => {
    try {
      const result =
        await db.query<VisitRow>(
          `
            SELECT *
            FROM visitorsvc.visits
            WHERE id = $1
          `,
          [req.params.id]
        );

      const visit =
        result.rows[0];

      if (!visit) {
        return res
          .status(404)
          .json({
            error:
              "VISIT_NOT_FOUND",
          });
      }

      if (
        req.user!.role ===
          "STUDENT" &&
        visit.host_user_id !==
          req.user!.sub
      ) {
        return res
          .status(403)
          .json({
            error:
              "FORBIDDEN",
          });
      }

      if (
        !securityCanAccessResidence(
          req,
          visit.residence
        )
      ) {
        return denyWrongResidence(
          req,
          res,
          visit.residence
        );
      }

      return res.json(
        await mapVisitWithHostName(
          visit
        )
      );
    } catch (error) {
      return next(error);
    }
  }
);

app.put(
  "/api/visitors/:id",
  authenticate,
  requireRoles("STUDENT"),
  async (
    req,
    res,
    next
  ) => {
    try {
      const existing =
        await db.query<VisitRow>(
          `
            SELECT *
            FROM visitorsvc.visits
            WHERE id = $1
          `,
          [req.params.id]
        );

      const visit =
        existing.rows[0];

      if (!visit) {
        return res
          .status(404)
          .json({
            error:
              "VISIT_NOT_FOUND",
          });
      }

      if (
        visit.host_user_id !==
        req.user!.sub
      ) {
        return res
          .status(403)
          .json({
            error:
              "FORBIDDEN",
          });
      }

      if (
        visit.status !==
        "PENDING"
      ) {
        return res
          .status(409)
          .json({
            error:
              "VISIT_NOT_EDITABLE",
            message:
              "Only pending visitor requests can be edited.",
          });
      }

      const body =
        visitSchema
          .partial()
          .parse(req.body);

      const residence =
        req.user!.residence ??
        body.residence ??
        visit.residence;

      const startTime =
        body.startTime ??
        String(
          visit.start_time
        ).slice(0, 5);

      const endTime =
        body.endTime ??
        String(
          visit.end_time
        ).slice(0, 5);

      if (
        endTime <=
        startTime
      ) {
        return res
          .status(400)
          .json({
            error:
              "INVALID_TIME_RANGE",
          });
      }

      const result =
        await db.query<VisitRow>(
          `
            UPDATE visitorsvc.visits
            SET
              visitor_name = $1,
              visitor_phone = $2,
              visitor_id_number = $3,
              residence = $4,
              visit_date = $5,
              start_time = $6,
              end_time = $7,
              purpose = $8,
              updated_at = NOW()
            WHERE id = $9
            RETURNING *
          `,
          [
            body.visitorName ??
              visit.visitor_name,
            body.visitorPhone ??
              visit.visitor_phone,
            body.visitorIdNumber ??
              visit.visitor_id_number,
            residence,
            body.visitDate ??
              formatVisitDate(
                visit.visit_date
              ),
            startTime,
            endTime,
            body.purpose ??
              visit.purpose,
            req.params.id,
          ]
        );

      return res.json(
        mapVisit(
          result.rows[0]!
        )
      );
    } catch (error) {
      return next(error);
    }
  }
);

app.post(
  "/api/visitors/:id/approve",
  authenticate,
  requireRoles("SECURITY"),
  async (
    req,
    res,
    next
  ) => {
    try {
      const existing =
        await db.query<VisitRow>(
          `
            SELECT *
            FROM visitorsvc.visits
            WHERE id = $1
          `,
          [req.params.id]
        );

      const visit =
        existing.rows[0];

      if (!visit) {
        return res
          .status(404)
          .json({
            error:
              "VISIT_NOT_FOUND",
          });
      }

      if (
        !securityCanAccessResidence(
          req,
          visit.residence
        )
      ) {
        return denyWrongResidence(
          req,
          res,
          visit.residence
        );
      }

      if (
        visit.status !==
        "PENDING"
      ) {
        return res
          .status(409)
          .json({
            error:
              "VISIT_NOT_PENDING",
          });
      }

      const result =
        await db.query<VisitRow>(
          `
            UPDATE visitorsvc.visits
            SET
              status = 'APPROVED',
              approved_by = $1,
              approved_by_email = $2,
              approved_at = NOW(),
              rejected_by = NULL,
              rejected_by_email = NULL,
              rejected_at = NULL,
              decision_note = NULL,
              updated_at = NOW()
            WHERE id = $3
            RETURNING *
          `,
          [
            req.user!.sub,
            req.user!.email,
            req.params.id,
          ]
        );

      decisions.inc({
        decision:
          "APPROVED",
      });

      req.log.info({
        eventType:
          "VISITOR_REQUEST_APPROVED",
        visitId:
          req.params.id,
        securityUserId:
          req.user!.sub,
        securityEmail:
          req.user!.email,
        residence:
          visit.residence,
      });

      return res.json(
        mapVisit(
          result.rows[0]!
        )
      );
    } catch (error) {
      return next(error);
    }
  }
);

app.post(
  "/api/visitors/:id/reject",
  authenticate,
  requireRoles("SECURITY"),
  async (
    req,
    res,
    next
  ) => {
    try {
      const body =
        rejectSchema.parse(
          req.body ?? {}
        );

      const existing =
        await db.query<VisitRow>(
          `
            SELECT *
            FROM visitorsvc.visits
            WHERE id = $1
          `,
          [req.params.id]
        );

      const visit =
        existing.rows[0];

      if (!visit) {
        return res
          .status(404)
          .json({
            error:
              "VISIT_NOT_FOUND",
          });
      }

      if (
        !securityCanAccessResidence(
          req,
          visit.residence
        )
      ) {
        return denyWrongResidence(
          req,
          res,
          visit.residence
        );
      }

      if (
        visit.status !==
        "PENDING"
      ) {
        return res
          .status(409)
          .json({
            error:
              "VISIT_NOT_PENDING",
          });
      }

      const reason =
        body.reason ??
        "Rejected by security officer";

      const result =
        await db.query<VisitRow>(
          `
            UPDATE visitorsvc.visits
            SET
              status = 'REJECTED',
              rejected_by = $1,
              rejected_by_email = $2,
              rejected_at = NOW(),
              decision_note = $3,
              approved_by = NULL,
              approved_by_email = NULL,
              approved_at = NULL,
              updated_at = NOW()
            WHERE id = $4
            RETURNING *
          `,
          [
            req.user!.sub,
            req.user!.email,
            reason,
            req.params.id,
          ]
        );

      decisions.inc({
        decision:
          "REJECTED",
      });

      req.log.warn({
        eventType:
          "VISITOR_REQUEST_REJECTED",
        visitId:
          req.params.id,
        securityUserId:
          req.user!.sub,
        securityEmail:
          req.user!.email,
        residence:
          visit.residence,
        reason,
      });

      return res.json(
        mapVisit(
          result.rows[0]!
        )
      );
    } catch (error) {
      return next(error);
    }
  }
);

app.post(
  "/api/visitors/:id/cancel",
  authenticate,
  requireRoles("STUDENT"),
  async (
    req,
    res,
    next
  ) => {
    try {
      const existing =
        await db.query<VisitRow>(
          `
            SELECT *
            FROM visitorsvc.visits
            WHERE id = $1
          `,
          [req.params.id]
        );

      const visit =
        existing.rows[0];

      if (!visit) {
        return res
          .status(404)
          .json({
            error:
              "VISIT_NOT_FOUND",
          });
      }

      if (
        visit.host_user_id !==
        req.user!.sub
      ) {
        return res
          .status(403)
          .json({
            error:
              "FORBIDDEN",
          });
      }

      if (
        ![
          "PENDING",
          "APPROVED",
        ].includes(
          visit.status
        )
      ) {
        return res
          .status(409)
          .json({
            error:
              "VISIT_NOT_CANCELLABLE",
          });
      }

      const result =
        await db.query<VisitRow>(
          `
            UPDATE visitorsvc.visits
            SET
              status = 'CANCELLED',
              decision_note = 'Cancelled by student',
              updated_at = NOW()
            WHERE id = $1
            RETURNING *
          `,
          [req.params.id]
        );

      req.log.info({
        eventType:
          "VISITOR_REQUEST_CANCELLED",
        visitId:
          req.params.id,
        studentUserId:
          req.user!.sub,
      });

      return res.json(
        mapVisit(
          result.rows[0]!
        )
      );
    } catch (error) {
      return next(error);
    }
  }
);

app.delete(
  "/api/visitors/:id",
  authenticate,
  requireRoles("ADMIN"),
  async (
    req,
    res,
    next
  ) => {
    try {
      const result =
        await db.query<{
          id: string;
        }>(
          `
            DELETE FROM visitorsvc.visits
            WHERE id = $1
            RETURNING id
          `,
          [req.params.id]
        );

      if (!result.rows[0]) {
        return res
          .status(404)
          .json({
            error:
              "VISIT_NOT_FOUND",
          });
      }

      req.log.warn({
        eventType:
          "ADMIN_VISITOR_RECORD_DELETED",
        visitId:
          req.params.id,
        adminUserId:
          req.user!.sub,
      });

      return res
        .status(204)
        .send();
    } catch (error) {
      return next(error);
    }
  }
);

app.get(
  "/internal/visitors/code/:code",
  async (
    req,
    res,
    next
  ) => {
    if (
      req.headers[
        "x-internal-token"
      ] !==
      env.INTERNAL_SERVICE_TOKEN
    ) {
      return res
        .status(401)
        .json({
          error:
            "INVALID_INTERNAL_TOKEN",
        });
    }

    try {
      const result =
        await db.query<VisitRow>(
          `
            SELECT *
            FROM visitorsvc.visits
            WHERE access_code = $1
          `,
          [req.params.code]
        );

      const visit =
        result.rows[0];

      if (!visit) {
        return res
          .status(404)
          .json({
            error:
              "VISIT_NOT_FOUND",
          });
      }

      req.log.info({
        eventType:
          "INTERNAL_VISITOR_LOOKUP",
        visitId:
          visit.id,
        target:
          "access-service",
      });

      return res.json(
        await mapVisitWithHostName(
          visit
        )
      );
    } catch (error) {
      return next(error);
    }
  }
);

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
          "visitor-service",
        status:
          "healthy",
        database:
          "connected",
        timestamp:
          new Date()
            .toISOString(),
      });
    } catch {
      return res
        .status(503)
        .json({
          service:
            "visitor-service",
          status:
            "unhealthy",
          database:
            "unreachable",
        });
    }
  }
);

app.get(
  "/metrics",
  async (
    _req,
    res
  ) => {
    res.setHeader(
      "content-type",
      promClient.register
        .contentType
    );

    return res.send(
      await promClient.register
        .metrics()
    );
  }
);

const openapi = {
  openapi: "3.0.3",
  info: {
    title:
      "Residence Visitor Access - Visitor Service API",
    version: "1.1.0",
    description:
      "Visitor-request microservice for RVAS. Students create and manage their own visitor requests, Security reviews requests for its assigned residence, Admin has read/maintenance oversight, and the Access Service performs an authenticated internal lookup by access code. All public application requests are intended to enter through the API Gateway.",
  },
  tags: [
    {
      name: "Visitor Requests",
      description:
        "Student, Security and Admin visitor-request operations.",
    },
    {
      name: "Internal",
      description:
        "Service-to-service endpoints protected by the internal service token.",
    },
    {
      name: "Observability",
      description:
        "Health and Prometheus metrics endpoints.",
    },
  ],
  components: {
    securitySchemes: {
      bearerAuth: {
        type: "http",
        scheme: "bearer",
        bearerFormat:
          "JWT",
        description:
          "JWT issued by the User Service and normally forwarded by the API Gateway.",
      },
      internalToken: {
        type: "apiKey",
        in: "header",
        name:
          "X-Internal-Token",
        description:
          "Shared internal token used only for service-to-service communication.",
      },
    },
    schemas: {
      VisitorStatus: {
        type: "string",
        enum: [
          "PENDING",
          "APPROVED",
          "REJECTED",
          "CANCELLED",
          "EXPIRED",
        ],
        example:
          "PENDING",
      },
      VisitorRequestInput: {
        type: "object",
        required: [
          "visitorName",
          "residence",
          "visitDate",
          "startTime",
          "endTime",
        ],
        properties: {
          visitorName: {
            type: "string",
            minLength: 2,
            maxLength: 120,
            example:
              "Thabo Nkosi",
          },
          visitorPhone: {
            type: "string",
            maxLength: 40,
            nullable: true,
            example:
              "0821234567",
          },
          visitorIdNumber: {
            type: "string",
            maxLength: 80,
            nullable: true,
            example:
              "9001011234083",
          },
          residence: {
            type: "string",
            minLength: 2,
            maxLength: 120,
            example:
              "Building A",
          },
          visitDate: {
            type: "string",
            format: "date",
            example:
              "2026-09-10",
          },
          startTime: {
            type: "string",
            pattern:
              "^\\d{2}:\\d{2}$",
            example:
              "18:00",
          },
          endTime: {
            type: "string",
            pattern:
              "^\\d{2}:\\d{2}$",
            example:
              "21:00",
          },
          purpose: {
            type: "string",
            maxLength: 300,
            nullable: true,
            example:
              "Study session",
          },
        },
      },
      VisitorUpdateInput: {
        type: "object",
        description:
          "Any subset of editable visitor fields. Only the owning student may update a PENDING request.",
        properties: {
          visitorName: {
            type: "string",
            minLength: 2,
            maxLength: 120,
            example:
              "Thabo Nkosi",
          },
          visitorPhone: {
            type: "string",
            maxLength: 40,
            example:
              "0821234567",
          },
          visitorIdNumber: {
            type: "string",
            maxLength: 80,
            example:
              "9001011234083",
          },
          residence: {
            type: "string",
            minLength: 2,
            maxLength: 120,
            example:
              "Building A",
          },
          visitDate: {
            type: "string",
            format: "date",
            example:
              "2026-09-11",
          },
          startTime: {
            type: "string",
            pattern:
              "^\\d{2}:\\d{2}$",
            example:
              "17:30",
          },
          endTime: {
            type: "string",
            pattern:
              "^\\d{2}:\\d{2}$",
            example:
              "20:30",
          },
          purpose: {
            type: "string",
            maxLength: 300,
            example:
              "Project meeting",
          },
        },
      },
      RejectRequest: {
        type: "object",
        properties: {
          reason: {
            type: "string",
            maxLength: 300,
            example:
              "Visitor details could not be confirmed.",
          },
        },
      },
      Visitor: {
        type: "object",
        required: [
          "id",
          "hostUserId",
          "visitorName",
          "residence",
          "visitDate",
          "startTime",
          "endTime",
          "status",
          "accessCode",
          "createdAt",
          "updatedAt",
        ],
        properties: {
          id: {
            type: "string",
            format: "uuid",
            example:
              "5f8b6c27-8a24-4b65-bac6-38968dbe828e",
          },
          hostUserId: {
            type: "string",
            format: "uuid",
            example:
              "1d95eb4e-fa88-487f-a0de-34afd5f5a4f9",
          },
          hostName: {
            type: "string",
            nullable: true,
            example:
              "Muhle Mabunda",
            description:
              "Full name resolved from the User Service for Admin and Security views.",
          },
          hostEmail: {
            type: "string",
            format: "email",
            nullable: true,
            example:
              "student@example.com",
          },
          visitorName: {
            type: "string",
            example:
              "Thabo Nkosi",
          },
          visitorPhone: {
            type: "string",
            nullable: true,
            example:
              "0821234567",
          },
          visitorIdNumber: {
            type: "string",
            nullable: true,
            example:
              "9001011234083",
          },
          residence: {
            type: "string",
            example:
              "Building A",
          },
          visitDate: {
            type: "string",
            format: "date",
            example:
              "2026-09-10",
          },
          startTime: {
            type: "string",
            example:
              "18:00",
          },
          endTime: {
            type: "string",
            example:
              "21:00",
          },
          purpose: {
            type: "string",
            nullable: true,
            example:
              "Study session",
          },
          status: {
            $ref:
              "#/components/schemas/VisitorStatus",
          },
          accessCode: {
            type: "string",
            example:
              "VIS-8X2K91AB",
          },
          approvedBy: {
            type: "string",
            format: "uuid",
            nullable: true,
          },
          approvedByEmail: {
            type: "string",
            format: "email",
            nullable: true,
            example:
              "security@rvas.local",
          },
          approvedAt: {
            type: "string",
            format: "date-time",
            nullable: true,
          },
          rejectedBy: {
            type: "string",
            format: "uuid",
            nullable: true,
          },
          rejectedByEmail: {
            type: "string",
            format: "email",
            nullable: true,
          },
          rejectedAt: {
            type: "string",
            format: "date-time",
            nullable: true,
          },
          decisionNote: {
            type: "string",
            nullable: true,
            example:
              "Visitor details could not be confirmed.",
          },
          createdAt: {
            type: "string",
            format: "date-time",
          },
          updatedAt: {
            type: "string",
            format: "date-time",
          },
        },
      },
      ErrorResponse: {
        type: "object",
        required: [
          "error",
        ],
        properties: {
          error: {
            type: "string",
            example:
              "FORBIDDEN",
          },
          message: {
            type: "string",
            nullable: true,
            example:
              "You do not have permission to perform this action.",
          },
        },
      },
      ValidationErrorResponse: {
        type: "object",
        properties: {
          error: {
            type: "string",
            example:
              "VALIDATION_ERROR",
          },
          message: {
            type: "string",
            example:
              "Invalid visitor request data.",
          },
          details: {
            type: "object",
            additionalProperties:
              true,
          },
        },
      },
      HealthResponse: {
        type: "object",
        properties: {
          service: {
            type: "string",
            example:
              "visitor-service",
          },
          status: {
            type: "string",
            enum: [
              "healthy",
              "unhealthy",
            ],
            example:
              "healthy",
          },
          database: {
            type: "string",
            enum: [
              "connected",
              "unreachable",
            ],
            example:
              "connected",
          },
          timestamp: {
            type: "string",
            format: "date-time",
          },
        },
      },
    },
    responses: {
      ValidationError: {
        description:
          "Request body validation failed",
        content: {
          "application/json": {
            schema: {
              $ref:
                "#/components/schemas/ValidationErrorResponse",
            },
          },
        },
      },
      Unauthorized: {
        description:
          "JWT or internal authentication is missing, invalid or expired",
        content: {
          "application/json": {
            schema: {
              $ref:
                "#/components/schemas/ErrorResponse",
            },
            example: {
              error:
                "AUTH_REQUIRED",
              message:
                "Bearer token required.",
            },
          },
        },
      },
      Forbidden: {
        description:
          "Authenticated actor does not have permission for this operation or residence",
        content: {
          "application/json": {
            schema: {
              $ref:
                "#/components/schemas/ErrorResponse",
            },
            example: {
              error:
                "FORBIDDEN",
              message:
                "You do not have permission to perform this action.",
            },
          },
        },
      },
      NotFound: {
        description:
          "Visitor request was not found",
        content: {
          "application/json": {
            schema: {
              $ref:
                "#/components/schemas/ErrorResponse",
            },
            example: {
              error:
                "VISIT_NOT_FOUND",
            },
          },
        },
      },
      Conflict: {
        description:
          "The visitor request is not in a state that permits this operation",
        content: {
          "application/json": {
            schema: {
              $ref:
                "#/components/schemas/ErrorResponse",
            },
            example: {
              error:
                "VISIT_NOT_PENDING",
            },
          },
        },
      },
      InternalError: {
        description:
          "Unexpected Visitor Service error",
        content: {
          "application/json": {
            schema: {
              $ref:
                "#/components/schemas/ErrorResponse",
            },
            example: {
              error:
                "INTERNAL_ERROR",
              message:
                "Unexpected Visitor Service error.",
            },
          },
        },
      },
    },
  },
  paths: {
    "/api/visitors": {
      get: {
        tags: [
          "Visitor Requests",
        ],
        summary:
          "List visitor requests",
        description:
          "SECURITY receives requests for its assigned residence. ADMIN receives all visitor requests. STUDENT is not permitted to use this endpoint.",
        security: [
          {
            bearerAuth: [],
          },
        ],
        responses: {
          "200": {
            description:
              "Visitor requests returned",
            content: {
              "application/json": {
                schema: {
                  type: "array",
                  items: {
                    $ref:
                      "#/components/schemas/Visitor",
                  },
                },
              },
            },
          },
          "401": {
            $ref:
              "#/components/responses/Unauthorized",
          },
          "403": {
            $ref:
              "#/components/responses/Forbidden",
          },
          "500": {
            $ref:
              "#/components/responses/InternalError",
          },
        },
      },
      post: {
        tags: [
          "Visitor Requests",
        ],
        summary:
          "Create a visitor request",
        description:
          "STUDENT only. The host user is taken from the JWT, not from the request body. A student with an assigned residence may only register visitors for that residence.",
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
                  "#/components/schemas/VisitorRequestInput",
              },
              example: {
                visitorName:
                  "Thabo Nkosi",
                visitorPhone:
                  "0821234567",
                visitorIdNumber:
                  "9001011234083",
                residence:
                  "Building A",
                visitDate:
                  "2026-09-10",
                startTime:
                  "18:00",
                endTime:
                  "21:00",
                purpose:
                  "Study session",
              },
            },
          },
        },
        responses: {
          "201": {
            description:
              "Visitor request created",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/Visitor",
                },
              },
            },
          },
          "400": {
            description:
              "Validation failed or end time is not later than start time",
            content: {
              "application/json": {
                schema: {
                  oneOf: [
                    {
                      $ref:
                        "#/components/schemas/ValidationErrorResponse",
                    },
                    {
                      $ref:
                        "#/components/schemas/ErrorResponse",
                    },
                  ],
                },
                example: {
                  error:
                    "INVALID_TIME_RANGE",
                  message:
                    "End time must be later than start time.",
                },
              },
            },
          },
          "401": {
            $ref:
              "#/components/responses/Unauthorized",
          },
          "403": {
            description:
              "Role is not STUDENT or the requested residence is outside the student's scope",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/ErrorResponse",
                },
                example: {
                  error:
                    "RESIDENCE_SCOPE_DENIED",
                  message:
                    "Students may only register visitors for their own residence.",
                },
              },
            },
          },
          "500": {
            $ref:
              "#/components/responses/InternalError",
          },
        },
      },
    },
    "/api/visitors/my": {
      get: {
        tags: [
          "Visitor Requests",
        ],
        summary:
          "Get the current student's visitor requests",
        description:
          "STUDENT only. The host user ID is read from the JWT, so a student cannot request another student's records.",
        security: [
          {
            bearerAuth: [],
          },
        ],
        responses: {
          "200": {
            description:
              "Student visitor requests returned",
            content: {
              "application/json": {
                schema: {
                  type: "array",
                  items: {
                    $ref:
                      "#/components/schemas/Visitor",
                  },
                },
              },
            },
          },
          "401": {
            $ref:
              "#/components/responses/Unauthorized",
          },
          "403": {
            $ref:
              "#/components/responses/Forbidden",
          },
          "500": {
            $ref:
              "#/components/responses/InternalError",
          },
        },
      },
    },
    "/api/visitors/{id}": {
      parameters: [
        {
          name: "id",
          in: "path",
          required: true,
          description:
            "Visitor request UUID",
          schema: {
            type: "string",
            format: "uuid",
          },
          example:
            "5f8b6c27-8a24-4b65-bac6-38968dbe828e",
        },
      ],
      get: {
        tags: [
          "Visitor Requests",
        ],
        summary:
          "Get one visitor request",
        description:
          "Authenticated users may read a record within their scope: STUDENT may read only their own request, SECURITY only its assigned residence, and ADMIN any request.",
        security: [
          {
            bearerAuth: [],
          },
        ],
        responses: {
          "200": {
            description:
              "Visitor request returned",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/Visitor",
                },
              },
            },
          },
          "401": {
            $ref:
              "#/components/responses/Unauthorized",
          },
          "403": {
            $ref:
              "#/components/responses/Forbidden",
          },
          "404": {
            $ref:
              "#/components/responses/NotFound",
          },
          "500": {
            $ref:
              "#/components/responses/InternalError",
          },
        },
      },
      put: {
        tags: [
          "Visitor Requests",
        ],
        summary:
          "Edit a pending visitor request",
        description:
          "STUDENT only. The student must own the record and the request must still be PENDING.",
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
                  "#/components/schemas/VisitorUpdateInput",
              },
              example: {
                startTime:
                  "17:30",
                endTime:
                  "20:30",
                purpose:
                  "Updated project meeting",
              },
            },
          },
        },
        responses: {
          "200": {
            description:
              "Visitor request updated",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/Visitor",
                },
              },
            },
          },
          "400": {
            $ref:
              "#/components/responses/ValidationError",
          },
          "401": {
            $ref:
              "#/components/responses/Unauthorized",
          },
          "403": {
            $ref:
              "#/components/responses/Forbidden",
          },
          "404": {
            $ref:
              "#/components/responses/NotFound",
          },
          "409": {
            description:
              "Only PENDING requests can be edited",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/ErrorResponse",
                },
                example: {
                  error:
                    "VISIT_NOT_EDITABLE",
                  message:
                    "Only pending visitor requests can be edited.",
                },
              },
            },
          },
          "500": {
            $ref:
              "#/components/responses/InternalError",
          },
        },
      },
      delete: {
        tags: [
          "Visitor Requests",
        ],
        summary:
          "Delete a visitor record",
        description:
          "ADMIN only. This is a maintenance operation and returns no response body on success.",
        security: [
          {
            bearerAuth: [],
          },
        ],
        responses: {
          "204": {
            description:
              "Visitor record deleted",
          },
          "401": {
            $ref:
              "#/components/responses/Unauthorized",
          },
          "403": {
            $ref:
              "#/components/responses/Forbidden",
          },
          "404": {
            $ref:
              "#/components/responses/NotFound",
          },
          "500": {
            $ref:
              "#/components/responses/InternalError",
          },
        },
      },
    },
    "/api/visitors/{id}/approve": {
      post: {
        tags: [
          "Visitor Requests",
        ],
        summary:
          "Approve a pending visitor request",
        description:
          "SECURITY only. The request must be PENDING and belong to the Security officer's assigned residence. The Security officer ID/email and approval timestamp are recorded.",
        security: [
          {
            bearerAuth: [],
          },
        ],
        parameters: [
          {
            name: "id",
            in: "path",
            required: true,
            schema: {
              type: "string",
              format: "uuid",
            },
          },
        ],
        responses: {
          "200": {
            description:
              "Visitor request approved",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/Visitor",
                },
              },
            },
          },
          "401": {
            $ref:
              "#/components/responses/Unauthorized",
          },
          "403": {
            $ref:
              "#/components/responses/Forbidden",
          },
          "404": {
            $ref:
              "#/components/responses/NotFound",
          },
          "409": {
            $ref:
              "#/components/responses/Conflict",
          },
          "500": {
            $ref:
              "#/components/responses/InternalError",
          },
        },
      },
    },
    "/api/visitors/{id}/reject": {
      post: {
        tags: [
          "Visitor Requests",
        ],
        summary:
          "Reject a pending visitor request",
        description:
          "SECURITY only. Records the Security officer, rejection timestamp and optional decision reason.",
        security: [
          {
            bearerAuth: [],
          },
        ],
        parameters: [
          {
            name: "id",
            in: "path",
            required: true,
            schema: {
              type: "string",
              format: "uuid",
            },
          },
        ],
        requestBody: {
          required: false,
          content: {
            "application/json": {
              schema: {
                $ref:
                  "#/components/schemas/RejectRequest",
              },
              example: {
                reason:
                  "Visitor details could not be confirmed.",
              },
            },
          },
        },
        responses: {
          "200": {
            description:
              "Visitor request rejected",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/Visitor",
                },
              },
            },
          },
          "400": {
            $ref:
              "#/components/responses/ValidationError",
          },
          "401": {
            $ref:
              "#/components/responses/Unauthorized",
          },
          "403": {
            $ref:
              "#/components/responses/Forbidden",
          },
          "404": {
            $ref:
              "#/components/responses/NotFound",
          },
          "409": {
            $ref:
              "#/components/responses/Conflict",
          },
          "500": {
            $ref:
              "#/components/responses/InternalError",
          },
        },
      },
    },
    "/api/visitors/{id}/cancel": {
      post: {
        tags: [
          "Visitor Requests",
        ],
        summary:
          "Cancel the student's own visitor request",
        description:
          "STUDENT only. The student must own the record. PENDING and APPROVED requests can be cancelled.",
        security: [
          {
            bearerAuth: [],
          },
        ],
        parameters: [
          {
            name: "id",
            in: "path",
            required: true,
            schema: {
              type: "string",
              format: "uuid",
            },
          },
        ],
        responses: {
          "200": {
            description:
              "Visitor request cancelled",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/Visitor",
                },
              },
            },
          },
          "401": {
            $ref:
              "#/components/responses/Unauthorized",
          },
          "403": {
            $ref:
              "#/components/responses/Forbidden",
          },
          "404": {
            $ref:
              "#/components/responses/NotFound",
          },
          "409": {
            description:
              "Request cannot be cancelled in its current state",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/ErrorResponse",
                },
                example: {
                  error:
                    "VISIT_NOT_CANCELLABLE",
                },
              },
            },
          },
          "500": {
            $ref:
              "#/components/responses/InternalError",
          },
        },
      },
    },
    "/internal/visitors/code/{code}": {
      get: {
        tags: [
          "Internal",
        ],
        summary:
          "Look up a visitor request by access code",
        description:
          "Internal service-to-service endpoint used by the Access Service. It is not intended for browser clients and requires X-Internal-Token.",
        security: [
          {
            internalToken: [],
          },
        ],
        parameters: [
          {
            name: "code",
            in: "path",
            required: true,
            description:
              "Generated visitor access code",
            schema: {
              type: "string",
            },
            example:
              "VIS-8X2K91AB",
          },
        ],
        responses: {
          "200": {
            description:
              "Visitor request returned",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/Visitor",
                },
              },
            },
          },
          "401": {
            description:
              "Internal token is missing or invalid",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/ErrorResponse",
                },
                example: {
                  error:
                    "INVALID_INTERNAL_TOKEN",
                },
              },
            },
          },
          "404": {
            $ref:
              "#/components/responses/NotFound",
          },
          "500": {
            $ref:
              "#/components/responses/InternalError",
          },
        },
      },
    },
    "/health": {
      get: {
        tags: [
          "Observability",
        ],
        summary:
          "Visitor Service health check",
        description:
          "Reports service status and verifies that the Visitor Service can reach its PostgreSQL database.",
        responses: {
          "200": {
            description:
              "Service and database are healthy",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/HealthResponse",
                },
                example: {
                  service:
                    "visitor-service",
                  status:
                    "healthy",
                  database:
                    "connected",
                  timestamp:
                    "2026-09-09T06:00:00.000Z",
                },
              },
            },
          },
          "503": {
            description:
              "Database dependency is unavailable",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/HealthResponse",
                },
                example: {
                  service:
                    "visitor-service",
                  status:
                    "unhealthy",
                  database:
                    "unreachable",
                },
              },
            },
          },
        },
      },
    },
    "/metrics": {
      get: {
        tags: [
          "Observability",
        ],
        summary:
          "Prometheus metrics",
        description:
          "Returns Visitor Service runtime, HTTP request, creation and decision metrics in Prometheus text format.",
        responses: {
          "200": {
            description:
              "Prometheus metrics",
            content: {
              "text/plain": {
                schema: {
                  type: "string",
                },
                example:
                  "visitor_service_http_requests_total{method=\"GET\",status=\"200\"} 12",
              },
            },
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
    openapi,
    {
      customSiteTitle:
        "Visitor Service API",
    }
  )
);

app.get(
  "/openapi.json",
  (_req, res) =>
    res.json(openapi)
);

app.get(
  "/",
  (_req, res) =>
    res.json({
      service:
        "visitor-service",
      application:
        "Residence Visitor Access Management",
      status:
        "running",
      version:
        "1.1.0",
      endpoints: {
        health: "/health",
        metrics: "/metrics",
        docs: "/docs",
      },
    })
);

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
            "Invalid visitor request data.",
          details:
            error.flatten(),
        });
    }

    req.log.error({
      eventType:
        "SERVICE_ERROR",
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
          "Unexpected Visitor Service error.",
      });
  }
);

const server = app.listen(
  port,
  () => {
    logger.info({
      eventType:
        "SERVICE_STARTED",
      service:
        "visitor-service",
      port,
      url:
        `http://localhost:${port}`,
      health:
        `http://localhost:${port}/health`,
      docs:
        `http://localhost:${port}/docs`,
      metrics:
        `http://localhost:${port}/metrics`,
    });
  }
);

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
      await db.end();
      process.exit(0);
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
