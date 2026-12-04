import nodemailer from "nodemailer";

import { config } from "./config";
import type { Role } from "./types";

const transporter = nodemailer.createTransport({
  host: "smtp.gmail.com",
  port: 465,
  secure: true,

  auth: {
    user: config.MAIL_USER.trim(),
    pass: config.MAIL_APP_PASSWORD
      .replace(/\s/g, "")
      .trim(),
  },

  connectionTimeout: 15_000,
  greetingTimeout: 15_000,
  socketTimeout: 20_000,

  tls: {
    servername: "smtp.gmail.com",
  },
});

function escapeHtml(
  value: string
) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function sender() {
  return `"Residence Visitor Access" <${config.MAIL_USER.trim()}>`;
}

export async function sendVerificationEmail(
  fullName: string,
  email: string,
  token: string
) {
  const verificationUrl =
    `${config.APP_URL}/verify-email?token=${encodeURIComponent(
      token
    )}`;

  const safeName =
    escapeHtml(fullName);

  const safeUrl =
    escapeHtml(
      verificationUrl
    );

  await transporter.sendMail({
    from:
      sender(),

    to: email,

    subject:
      "Verify your Residence Visitor Access email",

    text:
      `Hello ${fullName},\n\n` +
      "Welcome to the Residence Visitor Access System.\n\n" +
      "Verify your email by opening this link:\n" +
      `${verificationUrl}\n\n` +
      "This verification link expires in 24 hours.\n\n" +
      "If you did not create this account, you can ignore this email.",

    html: `
      <div
        style="
          font-family: Arial, sans-serif;
          max-width: 620px;
          margin: 0 auto;
          color: #111827;
          line-height: 1.6;
        "
      >
        <div
          style="
            border: 1px solid #e5e7eb;
            border-radius: 12px;
            padding: 32px;
          "
        >
          <p
            style="
              margin: 0 0 8px;
              color: #6b7280;
              font-size: 13px;
            "
          >
            Residence Visitor Access System
          </p>

          <h1
            style="
              margin: 0 0 20px;
              font-size: 26px;
            "
          >
            Verify your email
          </h1>

          <p>
            Hello ${safeName},
          </p>

          <p>
            Thanks for registering. Confirm that this
            email address belongs to you before signing in.
          </p>

          <p style="margin: 28px 0;">
            <a
              href="${safeUrl}"
              style="
                display: inline-block;
                background: #111827;
                color: #ffffff;
                text-decoration: none;
                padding: 12px 20px;
                border-radius: 8px;
                font-weight: 700;
              "
            >
              Verify email
            </a>
          </p>

          <p
            style="
              color: #6b7280;
              font-size: 14px;
            "
          >
            This verification link expires in 24 hours.
          </p>

          <p
            style="
              color: #6b7280;
              font-size: 14px;
            "
          >
            If you did not create this account,
            you can ignore this email.
          </p>
        </div>
      </div>
    `,
  });
}

type ManagedAccountEmailInput = {
  fullName: string;
  email: string;
  role: Role;
  residence: string | null;
  temporaryPassword: string;
};

export async function sendManagedAccountEmail({
  fullName,
  email,
  role,
  residence,
  temporaryPassword,
}: ManagedAccountEmailInput) {
  const loginUrl =
    `${config.APP_URL}/login`;

  const safeName =
    escapeHtml(fullName);

  const safeEmail =
    escapeHtml(email);

  const safeRole =
    escapeHtml(role);

  const safeResidence =
    escapeHtml(
      residence ||
        "System-wide"
    );

  const safePassword =
    escapeHtml(
      temporaryPassword
    );

  const safeLoginUrl =
    escapeHtml(
      loginUrl
    );

  await transporter.sendMail({
    from:
      sender(),

    to: email,

    subject:
      "Your Residence Visitor Access account",

    text:
      `Hello ${fullName},\n\n` +
      "An RVAS administrator created an account for you.\n\n" +
      `Role: ${role}\n` +
      `Residence: ${residence || "System-wide"}\n` +
      `Email: ${email}\n` +
      `Temporary password: ${temporaryPassword}\n\n` +
      `Login: ${loginUrl}\n\n` +
      "For security, log in and change this temporary password from your Profile page as soon as possible.\n\n" +
      "If you were not expecting this account, contact the RVAS administrator.",

    html: `
      <div
        style="
          font-family: Arial, sans-serif;
          max-width: 620px;
          margin: 0 auto;
          color: #111827;
          line-height: 1.6;
        "
      >
        <div
          style="
            border: 1px solid #e5e7eb;
            border-radius: 12px;
            padding: 32px;
          "
        >
          <p
            style="
              margin: 0 0 8px;
              color: #6b7280;
              font-size: 13px;
            "
          >
            Residence Visitor Access System
          </p>

          <h1
            style="
              margin: 0 0 20px;
              font-size: 26px;
            "
          >
            Your account is ready
          </h1>

          <p>
            Hello ${safeName},
          </p>

          <p>
            An RVAS administrator created an account for you.
            Use the temporary credentials below to sign in.
          </p>

          <div
            style="
              margin: 24px 0;
              padding: 18px;
              border: 1px solid #e5e7eb;
              border-radius: 10px;
              background: #f9fafb;
            "
          >
            <p style="margin: 0 0 8px;"><strong>Role:</strong> ${safeRole}</p>
            <p style="margin: 0 0 8px;"><strong>Residence:</strong> ${safeResidence}</p>
            <p style="margin: 0 0 8px;"><strong>Email:</strong> ${safeEmail}</p>
            <p style="margin: 0;"><strong>Temporary password:</strong> <code>${safePassword}</code></p>
          </div>

          <p style="margin: 28px 0;">
            <a
              href="${safeLoginUrl}"
              style="
                display: inline-block;
                background: #111827;
                color: #ffffff;
                text-decoration: none;
                padding: 12px 20px;
                border-radius: 8px;
                font-weight: 700;
              "
            >
              Open RVAS login
            </a>
          </p>

          <p
            style="
              color: #6b7280;
              font-size: 14px;
            "
          >
            For security, change the temporary password from
            your Profile page after signing in. RVAS stores only
            the password hash and does not log the temporary password.
          </p>

          <p
            style="
              color: #6b7280;
              font-size: 14px;
            "
          >
            If you were not expecting this account, contact the RVAS administrator.
          </p>
        </div>
      </div>
    `,
  });
}
