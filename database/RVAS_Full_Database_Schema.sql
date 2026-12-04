-- RVAS Full Database Schema
-- Consolidated from:
--   001_init.sql
--   002_email_verification_and_role_workflow.sql
--   003_input_validation_constraints.sql
--
-- Purpose:
--   Creates the complete RVAS database structure in one file.
--   It is also safe to run on an existing RVAS database created by the earlier
--   migrations because migration-added columns use ADD COLUMN IF NOT EXISTS
--   and updated constraints are recreated safely.
--
-- Target: PostgreSQL / Supabase

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS authsvc;
CREATE SCHEMA IF NOT EXISTS visitorsvc;
CREATE SCHEMA IF NOT EXISTS accesssvc;

BEGIN;

-- ============================================================
-- USER / AUTH SERVICE
-- ============================================================

CREATE TABLE IF NOT EXISTS authsvc.users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    full_name text NOT NULL,
    email text NOT NULL UNIQUE,
    password_hash text NOT NULL,
    role text NOT NULL DEFAULT 'STUDENT',
    residence text,
    email_verified boolean NOT NULL DEFAULT FALSE,
    verification_token text,
    token_expiry timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT users_role_check
        CHECK (role IN ('STUDENT', 'SECURITY', 'ADMIN'))
);

-- These ALTER statements allow this consolidated script to also work
-- against a database that was originally created from 001_init.sql.
ALTER TABLE authsvc.users
    ADD COLUMN IF NOT EXISTS email_verified boolean NOT NULL DEFAULT FALSE;

ALTER TABLE authsvc.users
    ADD COLUMN IF NOT EXISTS verification_token text;

ALTER TABLE authsvc.users
    ADD COLUMN IF NOT EXISTS token_expiry timestamptz;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_verification_token
    ON authsvc.users(verification_token)
    WHERE verification_token IS NOT NULL;

CREATE TABLE IF NOT EXISTS authsvc.auth_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid,
    email text,
    event_type text NOT NULL,
    ip_address text,
    details jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_auth_events_created
    ON authsvc.auth_events(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_auth_events_email
    ON authsvc.auth_events(email);

-- Database-level validation constraints.
-- NOT VALID preserves compatibility with any older existing data while
-- still enforcing the checks for new or updated rows.

ALTER TABLE authsvc.users
    DROP CONSTRAINT IF EXISTS users_full_name_length_check;

ALTER TABLE authsvc.users
    ADD CONSTRAINT users_full_name_length_check
    CHECK (
        char_length(trim(full_name)) BETWEEN 2 AND 120
    ) NOT VALID;

ALTER TABLE authsvc.users
    DROP CONSTRAINT IF EXISTS users_email_length_check;

ALTER TABLE authsvc.users
    ADD CONSTRAINT users_email_length_check
    CHECK (
        char_length(trim(email)) BETWEEN 3 AND 254
    ) NOT VALID;

ALTER TABLE authsvc.users
    DROP CONSTRAINT IF EXISTS users_residence_check;

ALTER TABLE authsvc.users
    ADD CONSTRAINT users_residence_check
    CHECK (
        residence IS NULL
        OR residence IN (
            'Building A',
            'Building B',
            'Building C'
        )
    ) NOT VALID;


-- ============================================================
-- VISITOR SERVICE
-- ============================================================

CREATE TABLE IF NOT EXISTS visitorsvc.visits (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    host_user_id uuid NOT NULL,
    host_email text,
    visitor_name text NOT NULL,
    visitor_phone text,
    visitor_id_number text,
    residence text NOT NULL,
    visit_date date NOT NULL,
    start_time time NOT NULL,
    end_time time NOT NULL,
    purpose text,
    status text NOT NULL DEFAULT 'PENDING',
    access_code text NOT NULL UNIQUE,
    approved_by uuid,
    approved_by_email text,
    approved_at timestamptz,
    rejected_by uuid,
    rejected_by_email text,
    rejected_at timestamptz,
    decision_note text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT visits_time_window_check
        CHECK (end_time > start_time)
);

-- Migration-added columns for compatibility with an existing 001 database.
ALTER TABLE visitorsvc.visits
    ADD COLUMN IF NOT EXISTS host_email text;

ALTER TABLE visitorsvc.visits
    ADD COLUMN IF NOT EXISTS approved_by_email text;

ALTER TABLE visitorsvc.visits
    ADD COLUMN IF NOT EXISTS rejected_by uuid;

ALTER TABLE visitorsvc.visits
    ADD COLUMN IF NOT EXISTS rejected_by_email text;

ALTER TABLE visitorsvc.visits
    ADD COLUMN IF NOT EXISTS rejected_at timestamptz;

ALTER TABLE visitorsvc.visits
    ADD COLUMN IF NOT EXISTS decision_note text;

-- Final visitor status constraint.
ALTER TABLE visitorsvc.visits
    DROP CONSTRAINT IF EXISTS visits_status_check;

ALTER TABLE visitorsvc.visits
    ADD CONSTRAINT visits_status_check
    CHECK (
        status IN (
            'PENDING',
            'APPROVED',
            'REJECTED',
            'CANCELLED',
            'EXPIRED'
        )
    ) NOT VALID;

ALTER TABLE visitorsvc.visits
    DROP CONSTRAINT IF EXISTS visits_residence_check;

ALTER TABLE visitorsvc.visits
    ADD CONSTRAINT visits_residence_check
    CHECK (
        residence IN (
            'Building A',
            'Building B',
            'Building C'
        )
    ) NOT VALID;

CREATE INDEX IF NOT EXISTS idx_visits_host
    ON visitorsvc.visits(host_user_id);

CREATE INDEX IF NOT EXISTS idx_visits_code
    ON visitorsvc.visits(access_code);

CREATE INDEX IF NOT EXISTS idx_visits_date
    ON visitorsvc.visits(visit_date);

CREATE INDEX IF NOT EXISTS idx_visits_status_residence
    ON visitorsvc.visits(status, residence, visit_date);


-- ============================================================
-- ACCESS SERVICE
-- ============================================================

CREATE TABLE IF NOT EXISTS accesssvc.access_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    visitor_id uuid,
    access_code text NOT NULL,
    residence text,
    event_type text NOT NULL,
    decision text NOT NULL,
    reason text,
    performed_by uuid,
    source_ip text,
    event_time timestamptz NOT NULL DEFAULT now(),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT access_events_event_type_check
        CHECK (event_type IN ('ENTRY', 'EXIT', 'VALIDATION')),
    CONSTRAINT access_events_decision_check
        CHECK (decision IN ('GRANTED', 'DENIED'))
);

CREATE INDEX IF NOT EXISTS idx_access_events_time
    ON accesssvc.access_events(event_time DESC);

CREATE INDEX IF NOT EXISTS idx_access_events_ip
    ON accesssvc.access_events(source_ip, event_time DESC);

CREATE INDEX IF NOT EXISTS idx_access_events_code
    ON accesssvc.access_events(access_code);

CREATE TABLE IF NOT EXISTS accesssvc.security_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    event_type text NOT NULL,
    severity text NOT NULL,
    source_ip text,
    user_id uuid,
    description text NOT NULL,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT security_events_severity_check
        CHECK (
            severity IN (
                'INFO',
                'WARNING',
                'HIGH',
                'CRITICAL'
            )
        )
);

CREATE INDEX IF NOT EXISTS idx_security_events_time
    ON accesssvc.security_events(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_security_events_type
    ON accesssvc.security_events(event_type);

COMMIT;
