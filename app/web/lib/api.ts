"use client";

import {
  useMemo,
  useSyncExternalStore,
} from "react";

export const API_URL =
  process.env.NEXT_PUBLIC_API_URL ||
  "http://localhost:8080";

export type UserRole =
  | "STUDENT"
  | "SECURITY"
  | "ADMIN";

export type User = {
  id: string;
  fullName: string;
  email: string;
  role: UserRole;
  residence?: string | null;
  emailVerified?: boolean;
  createdAt?: string;
  updatedAt?: string | null;
};

const AUTH_CHANGED_EVENT =
  "rvas-auth-changed";

const PUBLIC_AUTH_PATHS =
  new Set([
    "/api/auth/register",
    "/api/auth/login",
    "/api/auth/verify-email",
  ]);

export function token() {
  if (
    typeof window ===
    "undefined"
  ) {
    return null;
  }

  return localStorage.getItem(
    "token"
  );
}

export function user():
  | User
  | null {
  if (
    typeof window ===
    "undefined"
  ) {
    return null;
  }

  const raw =
    localStorage.getItem(
      "user"
    );

  if (!raw) {
    return null;
  }

  try {
    return JSON.parse(
      raw
    ) as User;
  } catch {
    return null;
  }
}

function notifyAuthChanged() {
  if (
    typeof window ===
    "undefined"
  ) {
    return;
  }

  window.dispatchEvent(
    new Event(
      AUTH_CHANGED_EVENT
    )
  );
}

export function saveAuth(
  value: string,
  currentUser: User
) {
  if (
    typeof window ===
    "undefined"
  ) {
    return;
  }

  localStorage.setItem(
    "token",
    value
  );

  localStorage.setItem(
    "user",
    JSON.stringify(
      currentUser
    )
  );

  notifyAuthChanged();
}

export function updateStoredUser(
  currentUser: User
) {
  if (
    typeof window ===
    "undefined"
  ) {
    return;
  }

  localStorage.setItem(
    "user",
    JSON.stringify(
      currentUser
    )
  );

  notifyAuthChanged();
}

export function logout() {
  if (
    typeof window ===
    "undefined"
  ) {
    return;
  }

  localStorage.removeItem(
    "token"
  );

  localStorage.removeItem(
    "user"
  );

  notifyAuthChanged();
}

export async function api(
  path: string,
  options: RequestInit = {}
) {
  const headers =
    new Headers(
      options.headers
    );

  const hasBody =
    options.body !==
      undefined &&
    options.body !== null;

  if (
    hasBody &&
    !headers.has(
      "content-type"
    )
  ) {
    headers.set(
      "content-type",
      "application/json"
    );
  }

  const accessToken =
    token();

  if (
    accessToken &&
    !PUBLIC_AUTH_PATHS.has(
      path
    )
  ) {
    headers.set(
      "authorization",
      `Bearer ${accessToken}`
    );
  } else {
    headers.delete(
      "authorization"
    );
  }

  const response =
    await fetch(
      API_URL + path,
      {
        ...options,
        headers,
        cache: "no-store",
      }
    );

  const text =
    await response.text();

  let data: any = null;

  if (text) {
    try {
      data =
        JSON.parse(text);
    } catch {
      data = text;
    }
  }

  if (!response.ok) {
    const fieldErrors =
      data?.details?.fieldErrors;

    const firstFieldError =
      fieldErrors &&
      typeof fieldErrors ===
        "object"
        ? Object.values(
            fieldErrors
          )
            .flat()
            .find(
              (value) =>
                typeof value ===
                "string"
            )
        : null;

    throw new Error(
      (typeof firstFieldError ===
      "string"
        ? firstFieldError
        : null) ||
        data?.message ||
        data?.error ||
        `Request failed (${response.status})`
    );
  }

  return data;
}

function subscribeAuth(
  callback: () => void
) {
  if (
    typeof window ===
    "undefined"
  ) {
    return () => {};
  }

  window.addEventListener(
    AUTH_CHANGED_EVENT,
    callback
  );

  window.addEventListener(
    "storage",
    callback
  );

  return () => {
    window.removeEventListener(
      AUTH_CHANGED_EVENT,
      callback
    );

    window.removeEventListener(
      "storage",
      callback
    );
  };
}

function getUserSnapshot() {
  if (
    typeof window ===
    "undefined"
  ) {
    return null;
  }

  return localStorage.getItem(
    "user"
  );
}

function getServerSnapshot() {
  return null;
}

export function useAuthUser() {
  const rawUser =
    useSyncExternalStore(
      subscribeAuth,
      getUserSnapshot,
      getServerSnapshot
    );

  const currentUser =
    useMemo<User | null>(
      () => {
        if (!rawUser) {
          return null;
        }

        try {
          return JSON.parse(
            rawUser
          ) as User;
        } catch {
          return null;
        }
      },
      [rawUser]
    );

  const ready =
    typeof window !==
    "undefined";

  return {
    user: currentUser,
    ready,
  };
}
