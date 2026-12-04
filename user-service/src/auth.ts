import type {
  NextFunction,
  Request,
  Response,
} from "express";

import jwt, {
  type JwtPayload,
  type SignOptions,
} from "jsonwebtoken";

import { z } from "zod";

import { config } from "./config";
import {
  authorizationFailures,
} from "./metrics";
import type {
  JwtUser,
  Role,
} from "./types";

const jwtUserSchema =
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

    residence: z
      .string()
      .nullable()
      .default(null),
  });

function parseJwtUser(
  payload: JwtPayload
): JwtUser {
  return jwtUserSchema.parse(
    payload
  );
}

export function signToken(
  user: JwtUser
): string {
  const options: SignOptions = {
    expiresIn:
      config.JWT_EXPIRES_IN as
        SignOptions["expiresIn"],
  };

  return jwt.sign(
    user,
    config.JWT_SECRET,
    options
  );
}

export function requireAuth(
  req: Request,
  res: Response,
  next: NextFunction
) {
  const header =
    req.headers.authorization;

  if (
    !header ||
    !header.startsWith(
      "Bearer "
    )
  ) {
    authorizationFailures.inc({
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
          "Bearer token required.",
      });
  }

  const token =
    header.slice(7);

  try {
    const decoded =
      jwt.verify(
        token,
        config.JWT_SECRET
      );

    if (
      typeof decoded ===
      "string"
    ) {
      throw new Error(
        "Invalid JWT payload"
      );
    }

    req.user =
      parseJwtUser(
        decoded
      );

    return next();
  } catch {
    authorizationFailures.inc({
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
          "Token is invalid or expired.",
      });
  }
}

export function requireRole(
  ...roles: Role[]
) {
  return (
    req: Request,
    res: Response,
    next: NextFunction
  ) => {
    if (!req.user) {
      authorizationFailures.inc({
        reason:
          "missing_user",
      });

      return res
        .status(401)
        .json({
          error:
            "AUTH_REQUIRED",
        });
    }

    if (
      !roles.includes(
        req.user.role
      )
    ) {
      authorizationFailures.inc({
        reason:
          "insufficient_role",
      });

      req.log.warn({
        eventType:
          "UNAUTHORIZED_ACCESS",

        userId:
          req.user.sub,

        role:
          req.user.role,

        requiredRoles:
          roles,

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
            "Insufficient role.",
        });
    }

    return next();
  };
}