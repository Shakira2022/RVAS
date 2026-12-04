"use client";

import Link from "next/link";
import {
  useEffect,
  useRef,
  useState,
} from "react";

import { api } from "../../lib/api";

type VerificationState =
  | "waiting"
  | "verifying"
  | "success"
  | "error";

interface VerificationResponse {
  success: boolean;
  message: string;
}

export default function VerifyEmailPage() {
  const started =
    useRef(false);

  const [status, setStatus] =
    useState<VerificationState>(
      "waiting"
    );

  const [message, setMessage] =
    useState(
      "Check your inbox for the verification email."
    );

  useEffect(() => {
    if (started.current) {
      return;
    }

    started.current = true;

    const params =
      new URLSearchParams(
        window.location.search
      );

    const token =
      params.get("token");

    const email =
      params.get("email");

    if (!token) {
      setStatus("waiting");

      setMessage(
        email
          ? `We sent a verification link to ${email}. Open the email and click Verify email before logging in.`
          : "Check your inbox and click the verification link before logging in."
      );

      return;
    }

    setStatus("verifying");
    setMessage(
      "Verifying your email..."
    );

    void (async () => {
      try {
        const response =
          (await api(
            "/api/auth/verify-email",
            {
              method: "POST",

              body: JSON.stringify({
                token,
              }),
            }
          )) as VerificationResponse;

        setStatus("success");
        setMessage(
          response.message ||
            "Email verified successfully. You can now log in."
        );
      } catch (error) {
        setStatus("error");
        setMessage(
          error instanceof Error
            ? error.message
            : "Email verification failed."
        );
      }
    })();
  }, []);

  return (
    <main className="auth-shell">
      <section
        className="card auth-card"
        aria-labelledby="verify-email-heading"
      >
        <div className="stack compact-stack">
          <div>
            <p className="muted">
              Residence Visitor Access System
            </p>

            <h1
              id="verify-email-heading"
              className="title"
            >
              Verify email
            </h1>
          </div>

          {status ===
            "verifying" && (
            <div className="alert">
              {message}
            </div>
          )}

          {status ===
            "waiting" && (
            <div className="alert">
              {message}
            </div>
          )}

          {status ===
            "success" && (
            <div
              className="alert"
              role="status"
            >
              {message}
            </div>
          )}

          {status ===
            "error" && (
            <div
              className="alert alert-error"
              role="alert"
            >
              {message}
            </div>
          )}

          {status ===
            "success" && (
            <Link
              className="btn"
              href="/login"
            >
              Continue to login
            </Link>
          )}

          {status ===
            "error" && (
            <Link
              className="btn"
              href="/register"
            >
              Return to registration
            </Link>
          )}

          {status ===
            "waiting" && (
            <p className="muted auth-footer">
              Already verified?{" "}
              <Link href="/login">
                Login here
              </Link>
              .
            </p>
          )}
        </div>
      </section>
    </main>
  );
}
