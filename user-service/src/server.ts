import { randomBytes, randomInt } from "node:crypto";

import bcrypt from "bcryptjs";
import cors from "cors";
import express, {
  NextFunction,
  Request,
  Response,
} from "express";
import helmet from "helmet";
import pinoHttp from "pino-http";
import swaggerUi from "swagger-ui-express";
import { z } from "zod";

import {
  requireAuth,
  requireRole,
  signToken,
} from "./auth";

import { config } from "./config";
import { db } from "./db";
import {
  sendManagedAccountEmail,
  sendVerificationEmail,
} from "./email";
import { logger } from "./logger";

import {
  httpRequests,
  loginAttempts,
  registrations,
  register,
} from "./metrics";

import { openapi } from "./openapi";

import type {
  PublicUser,
  Role,
} from "./types";

import "./types";

/* =========================================================
   EXPRESS
========================================================= */

const app =
  express();

const port =
  config.USER_SERVICE_PORT;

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
          "user-service",
      };
    },
  })
);

/* =========================================================
   REQUEST LOGGING / METRICS
========================================================= */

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
        const route =
          req.route?.path ??
          req.path;

        httpRequests.inc({
          method:
            req.method,

          route:
            String(route),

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

          status:
            res.statusCode,

          durationMs:
            Date.now() -
            started,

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
   DATABASE AUTH EVENT LOGGING
========================================================= */

async function authEvent(
  eventType: string,
  email:
    | string
    | null,
  userId:
    | string
    | null,
  ip:
    | string
    | undefined,
  details:
    Record<
      string,
      unknown
    > = {}
) {
  try {
    await db.query(
      `
        INSERT INTO authsvc.auth_events
        (
          event_type,
          email,
          user_id,
          ip_address,
          details
        )
        VALUES
        (
          $1,
          $2,
          $3,
          $4,
          $5::jsonb
        )
      `,
      [
        eventType,
        email,
        userId,
        ip ?? null,
        JSON.stringify(
          details
        ),
      ]
    );
  } catch (error) {
    /*
     * Audit logging should be attempted,
     * but failure to write the audit event
     * should not unexpectedly destroy a
     * successful authentication operation.
     */

    logger.error({
      eventType:
        "AUTH_EVENT_WRITE_FAILED",

      attemptedEventType:
        eventType,

      userId,

      email,

      error,
    });
  }
}

/* =========================================================
   HELPERS
========================================================= */

function toPublicUser(
  user: {
    id: string;
    full_name: string;
    email: string;
    role: Role;
    residence:
      | string
      | null;
    email_verified?:
      | boolean
      | null;
    created_at?:
      | string
      | Date;
    updated_at?:
      | string
      | Date
      | null;
  }
): PublicUser {
  return {
    id:
      user.id,

    fullName:
      user.full_name,

    email:
      user.email,

    role:
      user.role,

    residence:
      user.residence,

    emailVerified:
      user.email_verified ??
      false,

    ...(user.created_at
      ? {
          createdAt:
            user.created_at,
        }
      : {}),

    ...(user.updated_at
      ? {
          updatedAt:
            user.updated_at,
        }
      : {}),
  };
}

const userIdSchema =
  z.string().uuid();

const RESIDENCES = [
  "Building A",
  "Building B",
  "Building C",
] as const;

const fullNameSchema =
  z.string()
    .trim()
    .min(
      2,
      "Full name must contain at least 2 characters."
    )
    .max(
      120,
      "Full name cannot exceed 120 characters."
    )
    .regex(
      /^[\p{L}][\p{L}\p{M}' .-]*$/u,
      "Full name may contain letters, spaces, apostrophes, hyphens and full stops only."
    );

const emailSchema =
  z.string()
    .trim()
    .max(
      254,
      "Email address is too long."
    )
    .email(
      "Enter a valid email address."
    )
    .transform(
      (value) =>
        value.toLowerCase()
    );

const passwordSchema =
  z.string()
    .min(
      10,
      "Password must contain at least 10 characters."
    )
    .max(
      100,
      "Password cannot exceed 100 characters."
    )
    .regex(
      /[a-z]/,
      "Password must contain a lowercase letter."
    )
    .regex(
      /[A-Z]/,
      "Password must contain an uppercase letter."
    )
    .regex(
      /[0-9]/,
      "Password must contain a number."
    )
    .regex(
      /[^A-Za-z0-9]/,
      "Password must contain a special character."
    );

const residenceSchema =
  z.enum(
    RESIDENCES,
    {
      errorMap: () => ({
        message:
          "Select a valid residence.",
      }),
    }
  );

function generateTemporaryPassword(
  length = 16
) {
  const upper =
    "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower =
    "abcdefghijkmnopqrstuvwxyz";
  const digits =
    "23456789";
  const symbols =
    "!@#$%&*?";

  const all =
    upper +
    lower +
    digits +
    symbols;

  const password = [
    upper.charAt(
      randomInt(
        upper.length
      )
    ),
    lower.charAt(
      randomInt(
        lower.length
      )
    ),
    digits.charAt(
      randomInt(
        digits.length
      )
    ),
    symbols.charAt(
      randomInt(
        symbols.length
      )
    ),
  ];

  while (
    password.length <
    length
  ) {
    password.push(
      all.charAt(
        randomInt(
          all.length
        )
      )
    );
  }

for (let i = password.length - 1; i > 0; i--) {
  const j = Math.floor(Math.random() * (i + 1));

  const temp = password[i]!;
  password[i] = password[j]!;
  password[j] = temp;
}

  return password.join("");
}

/* =========================================================
   REGISTRATION
========================================================= */

const registerSchema =
  z.object({
    fullName:
      fullNameSchema,

    email:
      emailSchema,

    password:
      passwordSchema,

    confirmPassword: z
      .string()
      .min(
        1,
        "Confirm your password."
      )
      .max(100),

    residence:
      residenceSchema,
  })
    .strict()
    .refine(
      (body) =>
        body.password ===
        body.confirmPassword,
      {
        path: [
          "confirmPassword",
        ],
        message:
          "Passwords do not match.",
      }
    );

app.post(
  "/api/auth/register",

  async (
    req,
    res,
    next
  ) => {
    try {
      const body =
        registerSchema.parse(
          req.body
        );

      const passwordHash =
        await bcrypt.hash(
          body.password,
          12
        );

      const verificationToken =
        randomBytes(32)
          .toString("hex");

      const tokenExpiry =
        new Date(
          Date.now() +
            24 * 60 * 60 * 1000
        );

      const result =
        await db.query(
          `
            INSERT INTO authsvc.users
            (
              full_name,
              email,
              password_hash,
              residence,
              email_verified,
              verification_token,
              token_expiry
            )
            VALUES
            (
              $1,
              $2,
              $3,
              $4,
              FALSE,
              $5,
              $6
            )

            RETURNING
              id,
              full_name,
              email,
              role,
              residence,
              email_verified,
              created_at,
              updated_at
          `,
          [
            body.fullName,
            body.email,
            passwordHash,
            body.residence ??
              null,
            verificationToken,
            tokenExpiry,
          ]
        );

      const user =
        result.rows[0];

      if (!user) {
        throw new Error(
          "REGISTERED_USER_NOT_RETURNED"
        );
      }

      try {
        await sendVerificationEmail(
          user.full_name,
          user.email,
          verificationToken
        );
      } catch (emailError) {
        /*
         * If delivery fails, remove only the
         * unverified account created by this
         * request. This lets the student retry
         * registration after mail configuration
         * is corrected.
         */
        await db.query(
          `
            DELETE FROM authsvc.users
            WHERE id = $1
              AND email_verified = FALSE
          `,
          [user.id]
        );

        registrations.inc({
          result:
            "email_failed",
        });

        req.log.error({
          eventType:
            "VERIFICATION_EMAIL_SEND_FAILED",

          userId:
            user.id,

          email:
            user.email,

          error:
            emailError,
        });

        return res
          .status(502)
          .json({
            error:
              "VERIFICATION_EMAIL_FAILED",

            message:
              "The account could not be created because the verification email could not be sent. Please try again.",
          });
      }

      registrations.inc({
        result:
          "success",
      });

      await authEvent(
        "REGISTRATION_PENDING_VERIFICATION",
        user.email,
        user.id,
        req.ip,
        {
          role:
            user.role,

          residence:
            user.residence,

          verificationExpiresAt:
            tokenExpiry
              .toISOString(),
        }
      );

      req.log.info({
        eventType:
          "REGISTRATION_PENDING_VERIFICATION",

        userId:
          user.id,

        email:
          user.email,

        role:
          user.role,
      });

      return res
        .status(201)
        .json({
          success: true,

          message:
            "Registration successful. Check your email and click the verification link before logging in.",

          user:
            toPublicUser(
              user
            ),
        });
    } catch (error) {
      if (
        typeof error ===
          "object" &&
        error !== null &&
        "code" in error &&
        error.code ===
          "23505"
      ) {
        registrations.inc({
          result:
            "duplicate",
        });

        req.log.warn({
          eventType:
            "REGISTRATION_DUPLICATE_EMAIL",

          email:
            req.body?.email,

          ip:
            req.ip,
        });

        return res
          .status(409)
          .json({
            error:
              "EMAIL_EXISTS",

            message:
              "An account with this email already exists.",
          });
      }

      registrations.inc({
        result:
          "failed",
      });

      return next(
        error
      );
    }
  }
);

/* =========================================================
   EMAIL VERIFICATION
========================================================= */

const verifyEmailSchema =
  z.object({
    token: z
      .string()
      .trim()
      .min(32)
      .max(200),
  });

app.post(
  "/api/auth/verify-email",

  async (
    req,
    res,
    next
  ) => {
    try {
      const body =
        verifyEmailSchema.parse(
          req.body
        );

      const result =
        await db.query(
          `
            SELECT
              id,
              email,
              email_verified,
              token_expiry

            FROM
              authsvc.users

            WHERE
              verification_token = $1
          `,
          [body.token]
        );

      const user =
        result.rows[0];

      if (!user) {
        return res
          .status(400)
          .json({
            error:
              "INVALID_VERIFICATION_TOKEN",

            message:
              "This verification link is invalid or has already been used.",
          });
      }

      if (
        !user.token_expiry ||
        new Date(
          user.token_expiry
        ).getTime() <=
          Date.now()
      ) {
        await authEvent(
          "EMAIL_VERIFICATION_EXPIRED",
          user.email,
          user.id,
          req.ip
        );

        return res
          .status(400)
          .json({
            error:
              "VERIFICATION_TOKEN_EXPIRED",

            message:
              "This verification link has expired. Please register again to receive a new link.",
          });
      }

      await db.query(
        `
          UPDATE authsvc.users

          SET
            email_verified = TRUE,
            verification_token = NULL,
            token_expiry = NULL,
            updated_at = NOW()

          WHERE
            id = $1
        `,
        [user.id]
      );

      await authEvent(
        "EMAIL_VERIFIED",
        user.email,
        user.id,
        req.ip
      );

      req.log.info({
        eventType:
          "EMAIL_VERIFIED",

        userId:
          user.id,

        email:
          user.email,
      });

      return res.json({
        success: true,

        message:
          "Email verified successfully. You can now log in.",
      });
    } catch (error) {
      return next(
        error
      );
    }
  }
);

/* =========================================================
   LOGIN
========================================================= */

const loginSchema =
  z.object({
    email:
      emailSchema,

    password: z
      .string()
      .min(
        1,
        "Password is required."
      )
      .max(100),
  })
    .strict();

app.post(
  "/api/auth/login",

  async (
    req,
    res,
    next
  ) => {
    try {
      const body =
        loginSchema.parse(
          req.body
        );

      const result =
        await db.query(
          `
            SELECT
              id,
              full_name,
              email,
              password_hash,
              role,
              residence,
              email_verified

            FROM
              authsvc.users

            WHERE
              email = $1
          `,
          [
            body.email,
          ]
        );

      const user =
        result.rows[0];

      const passwordValid =
        user
          ? await bcrypt.compare(
              body.password,
              user.password_hash
            )
          : false;

      if (
        !user ||
        !passwordValid
      ) {
        loginAttempts.inc({
          result:
            "failed",
        });

        await authEvent(
          "LOGIN_FAILED",
          body.email,
          user?.id ??
            null,
          req.ip,
          {
            reason:
              "INVALID_CREDENTIALS",
          }
        );

        req.log.warn({
          eventType:
            "LOGIN_FAILED",

          email:
            body.email,

          ipAddress:
            req.ip,
        });

        return res
          .status(401)
          .json({
            error:
              "INVALID_CREDENTIALS",

            message:
              "Email or password is incorrect.",
          });
      }

      if (!user.email_verified) {
        loginAttempts.inc({
          result:
            "blocked_unverified",
        });

        await authEvent(
          "LOGIN_BLOCKED_UNVERIFIED_EMAIL",
          user.email,
          user.id,
          req.ip,
          {
            reason:
              "EMAIL_NOT_VERIFIED",
          }
        );

        req.log.warn({
          eventType:
            "LOGIN_BLOCKED_UNVERIFIED_EMAIL",

          userId:
            user.id,

          email:
            user.email,
        });

        return res
          .status(403)
          .json({
            error:
              "EMAIL_NOT_VERIFIED",

            message:
              "Please verify your email before logging in.",
          });
      }

      loginAttempts.inc({
        result:
          "success",
      });

      const token =
        signToken({
          sub:
            user.id,

          email:
            user.email,

          role:
            user.role,

          residence:
            user.residence,
        });

      await authEvent(
        "LOGIN_SUCCESS",
        user.email,
        user.id,
        req.ip,
        {
          role:
            user.role,
        }
      );

      req.log.info({
        eventType:
          "LOGIN_SUCCESS",

        userId:
          user.id,

        email:
          user.email,

        role:
          user.role,
      });

      return res.json({
        token,

        user: {
          id:
            user.id,

          fullName:
            user.full_name,

          email:
            user.email,

          role:
            user.role,

          residence:
            user.residence,

          emailVerified:
            user.email_verified,
        },
      });
    } catch (error) {
      return next(
        error
      );
    }
  }
);

/* =========================================================
   CURRENT PROFILE
========================================================= */

app.get(
  "/api/users/me",

  requireAuth,

  async (
    req,
    res,
    next
  ) => {
    try {
      const result =
        await db.query(
          `
            SELECT
              id,
              full_name,
              email,
              role,
              residence,
              email_verified,
              created_at,
              updated_at

            FROM
              authsvc.users

            WHERE
              id = $1
          `,
          [
            req.user!.sub,
          ]
        );

      const user =
        result.rows[0];

      if (!user) {
        return res
          .status(404)
          .json({
            error:
              "USER_NOT_FOUND",

            message:
              "User account was not found.",
          });
      }

      return res.json(
        toPublicUser(
          user
        )
      );
    } catch (error) {
      return next(
        error
      );
    }
  }
);

/* =========================================================
   UPDATE CURRENT PROFILE
========================================================= */

const updateMeSchema =
  z.object({
    fullName:
      fullNameSchema
        .optional(),

    residence:
      residenceSchema
        .optional(),
  })
    .strict();

app.put(
  "/api/users/me",

  requireAuth,

  async (
    req,
    res,
    next
  ) => {
    try {
      const body =
        updateMeSchema.parse(
          req.body
        );

      if (
        Object.prototype
          .hasOwnProperty.call(
            body,
            "residence"
          ) &&
        req.user!.role !==
          "STUDENT"
      ) {
        return res
          .status(403)
          .json({
            error:
              "RESIDENCE_MANAGED_BY_ADMIN",

            message:
              "Security and administrator residence scope can only be changed by an administrator.",
          });
      }

      const residenceProvided =
        Object.prototype
          .hasOwnProperty.call(
            body,
            "residence"
          );

      const result =
        await db.query(
          `
            UPDATE
              authsvc.users

            SET
              full_name =
                COALESCE(
                  $1,
                  full_name
                ),

              residence =
                CASE
                  WHEN $2::boolean
                    THEN $3
                  ELSE residence
                END,

              updated_at =
                NOW()

            WHERE
              id = $4

            RETURNING
              id,
              full_name,
              email,
              role,
              residence,
              email_verified,
              created_at,
              updated_at
          `,
          [
            body.fullName ??
              null,

            residenceProvided,

            body.residence ??
              null,

            req.user!.sub,
          ]
        );

      const user =
        result.rows[0];

      if (!user) {
        return res
          .status(404)
          .json({
            error:
              "USER_NOT_FOUND",
          });
      }

      await authEvent(
        "PROFILE_UPDATED",
        user.email,
        user.id,
        req.ip,
        {
          fields:
            Object.keys(
              body
            ),
        }
      );

      req.log.info({
        eventType:
          "PROFILE_UPDATED",

        userId:
          user.id,

        fields:
          Object.keys(
            body
          ),
      });

      const refreshedToken =
        signToken({
          sub:
            user.id,

          email:
            user.email,

          role:
            user.role,

          residence:
            user.residence,
        });

      return res.json({
        token:
          refreshedToken,

        user:
          toPublicUser(
            user
          ),
      });
    } catch (error) {
      return next(
        error
      );
    }
  }
);


/* =========================================================
   CHANGE CURRENT PASSWORD
========================================================= */

const changePasswordSchema =
  z.object({
    currentPassword: z
      .string()
      .min(
        1,
        "Current password is required."
      )
      .max(100),

    newPassword:
      passwordSchema,

    confirmPassword: z
      .string()
      .min(
        1,
        "Confirm your new password."
      )
      .max(100),
  })
    .strict()
    .refine(
      (body) =>
        body.newPassword ===
        body.confirmPassword,
      {
        path: [
          "confirmPassword",
        ],
        message:
          "New passwords do not match.",
      }
    );

app.put(
  "/api/users/me/password",

  requireAuth,

  async (
    req,
    res,
    next
  ) => {
    try {
      const body =
        changePasswordSchema.parse(
          req.body
        );

      const result =
        await db.query(
          `
            SELECT
              id,
              email,
              password_hash

            FROM
              authsvc.users

            WHERE
              id = $1
          `,
          [
            req.user!.sub,
          ]
        );

      const currentUser =
        result.rows[0];

      if (!currentUser) {
        return res
          .status(404)
          .json({
            error:
              "USER_NOT_FOUND",

            message:
              "User account was not found.",
          });
      }

      const currentValid =
        await bcrypt.compare(
          body.currentPassword,
          currentUser.password_hash
        );

      if (!currentValid) {
        await authEvent(
          "PASSWORD_CHANGE_FAILED",
          currentUser.email,
          currentUser.id,
          req.ip,
          {
            reason:
              "CURRENT_PASSWORD_INCORRECT",
          }
        );

        return res
          .status(400)
          .json({
            error:
              "CURRENT_PASSWORD_INCORRECT",

            message:
              "The current password is incorrect.",
          });
      }

      const samePassword =
        await bcrypt.compare(
          body.newPassword,
          currentUser.password_hash
        );

      if (samePassword) {
        return res
          .status(400)
          .json({
            error:
              "PASSWORD_UNCHANGED",

            message:
              "Choose a new password that is different from your current password.",
          });
      }

      const passwordHash =
        await bcrypt.hash(
          body.newPassword,
          12
        );

      await db.query(
        `
          UPDATE authsvc.users

          SET
            password_hash = $1,
            updated_at = NOW()

          WHERE
            id = $2
        `,
        [
          passwordHash,
          currentUser.id,
        ]
      );

      await authEvent(
        "PASSWORD_CHANGED",
        currentUser.email,
        currentUser.id,
        req.ip
      );

      req.log.info({
        eventType:
          "PASSWORD_CHANGED",

        userId:
          currentUser.id,
      });

      return res.json({
        success: true,

        message:
          "Password changed successfully.",
      });
    } catch (error) {
      return next(
        error
      );
    }
  }
);

/* =========================================================
   ADMIN - CREATE MANAGED USER
========================================================= */

const adminCreateUserSchema =
  z.object({
    fullName:
      fullNameSchema,

    email:
      emailSchema,

    role: z.enum([
      "STUDENT",
      "SECURITY",
    ]),

    residence:
      residenceSchema,
  })
    .strict();

app.post(
  "/api/users",

  requireAuth,

  requireRole(
    "ADMIN"
  ),

  async (
    req,
    res,
    next
  ) => {
    try {
      const body =
        adminCreateUserSchema.parse(
          req.body
        );

      const temporaryPassword =
        generateTemporaryPassword();

      const passwordHash =
        await bcrypt.hash(
          temporaryPassword,
          12
        );

      const result =
        await db.query(
          `
            INSERT INTO authsvc.users
            (
              full_name,
              email,
              password_hash,
              role,
              residence,
              email_verified,
              verification_token,
              token_expiry
            )
            VALUES
            (
              $1,
              $2,
              $3,
              $4,
              $5,
              TRUE,
              NULL,
              NULL
            )

            RETURNING
              id,
              full_name,
              email,
              role,
              residence,
              email_verified,
              created_at,
              updated_at
          `,
          [
            body.fullName,
            body.email,
            passwordHash,
            body.role,
            body.residence,
          ]
        );

      const createdUser =
        result.rows[0];

      if (!createdUser) {
        throw new Error(
          "ADMIN_CREATED_USER_NOT_RETURNED"
        );
      }

      try {
        await sendManagedAccountEmail({
          fullName:
            createdUser.full_name,

          email:
            createdUser.email,

          role:
            createdUser.role,

          residence:
            createdUser.residence,

          temporaryPassword,
        });
      } catch (emailError) {
        await db.query(
          `
            DELETE FROM authsvc.users
            WHERE id = $1
          `,
          [
            createdUser.id,
          ]
        );

        registrations.inc({
          result:
            "admin_email_failed",
        });

        req.log.error({
          eventType:
            "MANAGED_ACCOUNT_EMAIL_SEND_FAILED",

          targetUserId:
            createdUser.id,

          targetRole:
            createdUser.role,

          adminUserId:
            req.user!.sub,

          error:
            emailError,
        });

        return res
          .status(502)
          .json({
            error:
              "ACCOUNT_EMAIL_FAILED",

            message:
              "The account was not created because the temporary-password email could not be sent. Please try again.",
          });
      }

      registrations.inc({
        result:
          "admin_created",
      });

      await authEvent(
        "ADMIN_USER_CREATED",
        createdUser.email,
        createdUser.id,
        req.ip,
        {
          createdBy:
            req.user!.sub,

          role:
            createdUser.role,

          residence:
            createdUser.residence,
        }
      );

      await authEvent(
        "MANAGED_ACCOUNT_CREDENTIALS_SENT",
        createdUser.email,
        createdUser.id,
        req.ip,
        {
          sentBy:
            req.user!.sub,

          delivery:
            "email",
        }
      );

      req.log.info({
        eventType:
          "ADMIN_USER_CREATED",

        targetUserId:
          createdUser.id,

        targetRole:
          createdUser.role,

        residence:
          createdUser.residence,

        adminUserId:
          req.user!.sub,
      });

      return res
        .status(201)
        .json(
          toPublicUser(
            createdUser
          )
        );
    } catch (error) {
      if (
        typeof error ===
          "object" &&
        error !== null &&
        "code" in error &&
        error.code ===
          "23505"
      ) {
        return res
          .status(409)
          .json({
            error:
              "EMAIL_EXISTS",

            message:
              "An account with this email already exists.",
          });
      }

      return next(
        error
      );
    }
  }
);

/* =========================================================
   ADMIN - LIST USERS
========================================================= */

app.get(
  "/api/users",

  requireAuth,

  requireRole(
    "ADMIN"
  ),

  async (
    req,
    res,
    next
  ) => {
    try {
      const result =
        await db.query(
          `
            SELECT
              id,
              full_name,
              email,
              role,
              residence,
              email_verified,
              created_at,
              updated_at

            FROM
              authsvc.users

            ORDER BY
              created_at DESC
          `
        );

      req.log.info({
        eventType:
          "ADMIN_USER_LIST_ACCESSED",

        adminUserId:
          req.user!.sub,

        resultCount:
          result.rows.length,
      });

      return res.json(
        result.rows.map(
          toPublicUser
        )
      );
    } catch (error) {
      return next(
        error
      );
    }
  }
);

/* =========================================================
   ADMIN - GET USER
========================================================= */

app.get(
  "/api/users/:id",

  requireAuth,

  requireRole(
    "ADMIN"
  ),

  async (
    req,
    res,
    next
  ) => {
    try {
      const userId =
        userIdSchema.parse(
          req.params.id
        );

      const result =
        await db.query(
          `
            SELECT
              id,
              full_name,
              email,
              role,
              residence,
              email_verified,
              created_at,
              updated_at

            FROM
              authsvc.users

            WHERE
              id = $1
          `,
          [
            userId,
          ]
        );

      const user =
        result.rows[0];

      if (!user) {
        return res
          .status(404)
          .json({
            error:
              "USER_NOT_FOUND",
          });
      }

      return res.json(
        toPublicUser(
          user
        )
      );
    } catch (error) {
      return next(
        error
      );
    }
  }
);

/* =========================================================
   ADMIN - UPDATE USER
========================================================= */

const adminUpdateSchema =
  z.object({
    fullName:
      fullNameSchema
        .optional(),

    residence:
      residenceSchema
        .optional(),

    role: z
      .enum([
        "STUDENT",
        "SECURITY",
      ])
      .optional(),
  })
    .strict();

app.put(
  "/api/users/:id",

  requireAuth,

  requireRole(
    "ADMIN"
  ),

  async (
    req,
    res,
    next
  ) => {
    try {
      const userId =
        userIdSchema.parse(
          req.params.id
        );

      const body =
        adminUpdateSchema.parse(
          req.body
        );

      const residenceProvided =
        Object.prototype
          .hasOwnProperty.call(
            body,
            "residence"
          );

      const result =
        await db.query(
          `
            UPDATE
              authsvc.users

            SET
              full_name =
                COALESCE(
                  $1,
                  full_name
                ),

              role =
                COALESCE(
                  $2,
                  role
                ),

              residence =
                CASE
                  WHEN $3::boolean
                    THEN $4
                  ELSE residence
                END,

              updated_at =
                NOW()

            WHERE
              id = $5

            RETURNING
              id,
              full_name,
              email,
              role,
              residence,
              email_verified,
              created_at,
              updated_at
          `,
          [
            body.fullName ??
              null,

            body.role ??
              null,

            residenceProvided,

            body.residence ??
              null,

            userId,
          ]
        );

      const user =
        result.rows[0];

      if (!user) {
        return res
          .status(404)
          .json({
            error:
              "USER_NOT_FOUND",
          });
      }

      await authEvent(
        "ADMIN_USER_UPDATED",
        user.email,
        user.id,
        req.ip,
        {
          changedBy:
            req.user!.sub,

          fields:
            Object.keys(
              body
            ),
        }
      );

      req.log.info({
        eventType:
          "ADMIN_USER_UPDATED",

        targetUserId:
          user.id,

        adminUserId:
          req.user!.sub,

        fields:
          Object.keys(
            body
          ),
      });

      return res.json(
        toPublicUser(
          user
        )
      );
    } catch (error) {
      return next(
        error
      );
    }
  }
);

/* =========================================================
   ADMIN - DELETE USER
========================================================= */

app.delete(
  "/api/users/:id",

  requireAuth,

  requireRole(
    "ADMIN"
  ),

  async (
    req,
    res,
    next
  ) => {
    try {
      const userId =
        userIdSchema.parse(
          req.params.id
        );

      /*
       * Prevent an administrator from
       * accidentally deleting the account
       * currently being used to administer
       * the system.
       */

      if (
        userId ===
        req.user!.sub
      ) {
        return res
          .status(400)
          .json({
            error:
              "CANNOT_DELETE_SELF",

            message:
              "An administrator cannot delete their own active account.",
          });
      }

      const existing =
        await db.query(
          `
            SELECT
              id,
              email,
              role

            FROM
              authsvc.users

            WHERE
              id = $1
          `,
          [
            userId,
          ]
        );

      const targetUser =
        existing.rows[0];

      if (!targetUser) {
        return res
          .status(404)
          .json({
            error:
              "USER_NOT_FOUND",
          });
      }

      if (
        targetUser.role ===
        "ADMIN"
      ) {
        return res
          .status(400)
          .json({
            error:
              "ADMIN_ACCOUNT_PROTECTED",

            message:
              "Administrator accounts are protected from deletion through user management.",
          });
      }

      const result =
        await db.query(
          `
            DELETE FROM
              authsvc.users

            WHERE
              id = $1

            RETURNING
              id
          `,
          [
            userId,
          ]
        );

      if (!result.rows[0]) {
        return res
          .status(404)
          .json({
            error:
              "USER_NOT_FOUND",
          });
      }

      await authEvent(
        "ADMIN_USER_DELETED",
        targetUser.email,
        targetUser.id,
        req.ip,
        {
          changedBy:
            req.user!.sub,

          deletedRole:
            targetUser.role,
        }
      );

      req.log.warn({
        eventType:
          "ADMIN_USER_DELETED",

        targetUserId:
          targetUser.id,

        adminUserId:
          req.user!.sub,
      });

      return res
        .status(204)
        .send();
    } catch (error) {
      return next(
        error
      );
    }
  }
);

/* =========================================================
   INTERNAL USER DIRECTORY
========================================================= */

app.get(
  "/internal/users/:id",

  async (
    req,
    res,
    next
  ) => {
    if (
      !process.env
        .INTERNAL_SERVICE_TOKEN ||
      req.headers[
        "x-internal-token"
      ] !==
        process.env
          .INTERNAL_SERVICE_TOKEN
    ) {
      return res
        .status(401)
        .json({
          error:
            "INVALID_INTERNAL_TOKEN",

          message:
            "A valid internal service token is required.",
        });
    }

    try {
      const userId =
        userIdSchema.parse(
          req.params.id
        );

      const result =
        await db.query(
          `
            SELECT
              id,
              full_name

            FROM
              authsvc.users

            WHERE
              id = $1
          `,
          [
            userId,
          ]
        );

      const user =
        result.rows[0];

      if (!user) {
        return res
          .status(404)
          .json({
            error:
              "USER_NOT_FOUND",
          });
      }

      req.log.info({
        eventType:
          "INTERNAL_USER_LOOKUP",

        targetUserId:
          user.id,

        caller:
          "visitor-service",
      });

      return res.json({
        id:
          user.id,

        fullName:
          user.full_name,
      });
    } catch (error) {
      return next(
        error
      );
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
          "user-service",

        status:
          "healthy",

        database:
          "connected",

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
            "user-service",

          status:
            "unhealthy",

          database:
            "unreachable",

          timestamp:
            new Date()
              .toISOString(),
        });
    }
  }
);

/* =========================================================
   METRICS
========================================================= */

app.get(
  "/metrics",

  async (
    _req,
    res
  ) => {
    res.setHeader(
      "Content-Type",
      register.contentType
    );

    return res.send(
      await register.metrics()
    );
  }
);

/* =========================================================
   SWAGGER / OPENAPI
========================================================= */

app.use(
  "/docs",

  swaggerUi.serve,

  swaggerUi.setup(
    openapi,
    {
      customSiteTitle:
        "User Service API",
    }
  )
);

app.get(
  "/openapi.json",

  (_req, res) => {
    return res.json(
      openapi
    );
  }
);

/* =========================================================
   SERVICE INFORMATION
========================================================= */

app.get(
  "/",

  (_req, res) => {
    return res.json({
      service:
        "user-service",

      application:
        "Residence Visitor Access Management",

      status:
        "running",

      version:
        "1.0.0",

      endpoints: {
        health:
          "/health",

        metrics:
          "/metrics",

        docs:
          "/docs",

        openapi:
          "/openapi.json",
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
   ERROR HANDLER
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
            "The supplied data is invalid.",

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
          "Unexpected User Service error.",
      });
  }
);

/* =========================================================
   START / SHUTDOWN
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

server = app.listen(
  port,
  () => {
    logger.info({
      eventType:
        "SERVICE_STARTED",

      service:
        "user-service",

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