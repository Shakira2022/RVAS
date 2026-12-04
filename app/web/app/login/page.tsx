"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  FormEvent,
  useState,
} from "react";

import {
  api,
  saveAuth,
} from "../../lib/api";

interface LoginResponse {
  token: string;

  user: {
    id: string;
    email: string;
    fullName: string;

    role:
      | "STUDENT"
      | "SECURITY"
      | "ADMIN";

    residence: string | null;
    emailVerified: boolean;
  };
}

export default function LoginPage() {
  const router = useRouter();

  const [email, setEmail] =
    useState("");

  const [password, setPassword] =
    useState("");

  const [error, setError] =
    useState("");

  const [submitting, setSubmitting] =
    useState(false);

  async function handleSubmit(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();

    setError("");
    setSubmitting(true);

    try {
      const response =
        (await api(
          "/api/auth/login",
          {
            method: "POST",

            body: JSON.stringify({
              email,
              password,
            }),
          }
        )) as LoginResponse;

      saveAuth(
        response.token,
        response.user
      );

      router.push(
        "/dashboard"
      );
      router.refresh();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Login failed."
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="auth-shell">
      <section
        className="card auth-card"
        aria-labelledby="login-heading"
      >
        <div className="stack compact-stack">
          <div>
            <p className="muted">
              Residence Visitor Access System
            </p>

            <h1
              id="login-heading"
              className="title"
            >
              Login
            </h1>
          </div>

          <form
            className="stack"
            onSubmit={handleSubmit}
          >
            <label
              className="label"
              htmlFor="email"
            >
              Email

              <input
                id="email"
                className="input"
                value={email}
                onChange={(event) =>
                  setEmail(
                    event.target.value
                  )
                }
                type="email"
                autoComplete="email"
                required
              />
            </label>

            <label
              className="label"
              htmlFor="password"
            >
              Password

              <input
                id="password"
                className="input"
                value={password}
                onChange={(event) =>
                  setPassword(
                    event.target.value
                  )
                }
                type="password"
                autoComplete="current-password"
                required
              />
            </label>

            {error && (
              <div
                className="alert alert-error"
                role="alert"
              >
                {error}
              </div>
            )}

            <button
              className="btn"
              type="submit"
              disabled={submitting}
            >
              {submitting
                ? "Signing in..."
                : "Login"}
            </button>
          </form>

          <p className="muted auth-footer">
            Need a student account?{" "}
            <Link href="/register">
              Register here
            </Link>
            .
          </p>
        </div>
      </section>
    </main>
  );
}
