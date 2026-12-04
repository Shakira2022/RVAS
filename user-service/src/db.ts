import { Pool } from "pg";

import { config } from "./config";
import { logger } from "./logger";

export const db =
  new Pool({
    connectionString:
      config.SUPABASE_DB_URL,

    ssl: {
      rejectUnauthorized:
        false,
    },

    max: 5,

    idleTimeoutMillis:
      30_000,

    connectionTimeoutMillis:
      10_000,
  });

db.on(
  "error",
  (error) => {
    logger.error({
      eventType:
        "DATABASE_POOL_ERROR",

      error,
    });
  }
);