"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  FormEvent,
  useState,
} from "react";

import { api } from "../../lib/api";

const residences = [
  "Building A",
  "Building B",
  "Building C",
];

interface RegisterResponse {
  success: boolean;
  message: string;

  user: {
    id: string;
    fullName: string;
    email: string;

    role:
      | "STUDENT"
      | "SECURITY"
      | "ADMIN";

    residence: string | null;
    emailVerified: boolean;
  };
}

function validatePassword(
  password: string
) {
  if (password.length < 10) {
    return "Password must contain at least 10 characters.";
  }

  if (!/[a-z]/.test(password)) {
    return "Password must contain a lowercase letter.";
  }

  if (!/[A-Z]/.test(password)) {
    return "Password must contain an uppercase letter.";
  }

  if (!/[0-9]/.test(password)) {
    return "Password must contain a number.";
  }

  if (!/[^A-Za-z0-9]/.test(password)) {
    return "Password must contain a special character.";
  }

  return "";
}

export default function RegisterPage() {
  const router = useRouter();

  const [form, setForm] = useState({
    fullName: "",
    email: "",
    password: "",
    confirmPassword: "",
    residence: "Building A",
  });

  const [error, setError] =
    useState("");

  const [submitting, setSubmitting] =
    useState(false);

  async function handleSubmit(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();

    setError("");

    const trimmedName =
      form.fullName.trim();

    if (
      trimmedName.length < 2 ||
      !/^[\p{L}][\p{L}\p{M}' .-]*$/u.test(
        trimmedName
      )
    ) {
      setError(
        "Enter a valid full name using letters, spaces, apostrophes, hyphens or full stops."
      );
      return;
    }

    const passwordError =
      validatePassword(
        form.password
      );

    if (passwordError) {
      setError(
        passwordError
      );
      return;
    }

    if (
      form.password !==
      form.confirmPassword
    ) {
      setError(
        "Passwords do not match."
      );
      return;
    }

    setSubmitting(true);

    try {
      const response =
        (await api(
          "/api/auth/register",
          {
            method: "POST",

            body: JSON.stringify({
              ...form,
              fullName:
                trimmedName,
              email:
                form.email
                  .trim()
                  .toLowerCase(),
            }),
          }
        )) as RegisterResponse;

      router.push(
        `/verify-email?email=${encodeURIComponent(
          response.user.email
        )}`
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Registration failed."
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="auth-shell">
      <section
        className="card auth-card"
        aria-labelledby="register-heading"
      >
        <div className="stack compact-stack">
          <div>
            <p className="muted">
              Student account
            </p>

            <h1
              id="register-heading"
              className="title"
            >
              Register
            </h1>
          </div>

          <form
            className="stack"
            onSubmit={handleSubmit}
          >
            <label
              className="label"
              htmlFor="fullName"
            >
              Full name

              <input
                id="fullName"
                className="input"
                type="text"
                value={form.fullName}
                onChange={(event) =>
                  setForm((current) => ({
                    ...current,
                    fullName:
                      event.target.value,
                  }))
                }
                autoComplete="name"
                minLength={2}
                maxLength={120}
                required
              />
            </label>

            <label
              className="label"
              htmlFor="registerEmail"
            >
              Email

              <input
                id="registerEmail"
                className="input"
                type="email"
                value={form.email}
                onChange={(event) =>
                  setForm((current) => ({
                    ...current,
                    email:
                      event.target.value,
                  }))
                }
                autoComplete="email"
                maxLength={254}
                required
              />
            </label>

            <label
              className="label"
              htmlFor="registerPassword"
            >
              Password

              <input
                id="registerPassword"
                className="input"
                type="password"
                value={form.password}
                onChange={(event) =>
                  setForm((current) => ({
                    ...current,
                    password:
                      event.target.value,
                  }))
                }
                autoComplete="new-password"
                minLength={10}
                maxLength={100}
                required
              />
            </label>

            <p className="muted">
              Use at least 10 characters with uppercase, lowercase, a number and a special character.
            </p>

            <label
              className="label"
              htmlFor="confirmPassword"
            >
              Confirm password

              <input
                id="confirmPassword"
                className="input"
                type="password"
                value={form.confirmPassword}
                onChange={(event) =>
                  setForm((current) => ({
                    ...current,
                    confirmPassword:
                      event.target.value,
                  }))
                }
                autoComplete="new-password"
                minLength={10}
                maxLength={100}
                required
              />
            </label>

            <label
              className="label"
              htmlFor="residence"
            >
              Residence

              <select
                id="residence"
                className="input"
                value={form.residence}
                onChange={(event) =>
                  setForm((current) => ({
                    ...current,
                    residence:
                      event.target.value,
                  }))
                }
                required
              >
                {residences.map(
                  (residence) => (
                    <option
                      key={residence}
                      value={residence}
                    >
                      {residence}
                    </option>
                  )
                )}
              </select>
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
                ? "Creating account..."
                : "Create account"}
            </button>
          </form>

          <p className="muted auth-footer">
            Already registered?{" "}
            <Link href="/login">
              Login here
            </Link>
            .
          </p>
        </div>
      </section>
    </main>
  );
}
