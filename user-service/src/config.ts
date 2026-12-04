import path from "node:path";

import dotenv from "dotenv";
import { z } from "zod";

// Support both the original monorepo layout and this archive's service-folder layout.
// Existing environment variables (including Docker Compose env_file values) take precedence.
dotenv.config({ path: path.resolve(process.cwd(), ".env") });
dotenv.config({ path: path.resolve(process.cwd(), "../.env") });
dotenv.config({ path: path.resolve(process.cwd(), "../../.env") });

const schema = z.object({
  SUPABASE_DB_URL: z
    .string()
    .min(10),

  JWT_SECRET: z
    .string()
    .min(32),

  JWT_EXPIRES_IN: z
    .string()
    .default("8h"),

  USER_SERVICE_PORT: z
    .coerce
    .number()
    .int()
    .positive()
    .default(4001),

  MAIL_USER: z
    .string()
    .email(),

  MAIL_APP_PASSWORD: z
    .string()
    .min(1),

  APP_URL: z
    .string()
    .url()
    .default(
      "http://localhost:3000"
    ),

  LOG_LEVEL: z
    .string()
    .default("info"),
});

export const config =
  schema.parse(
    process.env
  );
