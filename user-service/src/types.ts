export type Role =
  | "STUDENT"
  | "SECURITY"
  | "ADMIN";

export interface JwtUser {
  sub: string;
  email: string;
  role: Role;
  residence: string | null;
}

export interface UserRecord {
  id: string;
  full_name: string;
  email: string;
  password_hash?: string;
  role: Role;
  residence: string | null;
  email_verified: boolean;
  verification_token?:
    | string
    | null;
  token_expiry?:
    | string
    | Date
    | null;
  created_at?:
    | string
    | Date;
  updated_at?:
    | string
    | Date
    | null;
}

export interface PublicUser {
  id: string;
  fullName: string;
  email: string;
  role: Role;
  residence: string | null;
  emailVerified: boolean;
  createdAt?:
    | string
    | Date;
  updatedAt?:
    | string
    | Date
    | null;
}

declare global {
  namespace Express {
    interface Request {
      user?: JwtUser;
    }
  }
}

export {};
