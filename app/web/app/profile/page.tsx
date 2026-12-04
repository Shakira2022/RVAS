"use client";

import {
  FormEvent,
  useEffect,
  useState,
} from "react";
import {
  useRouter,
} from "next/navigation";

import {
  api,
  saveAuth,
  updateStoredUser,
  useAuthUser,
  type User,
} from "../../lib/api";

const residences = [
  "Building A",
  "Building B",
  "Building C",
];

type ProfileUpdateResponse = {
  token: string;
  user: User;
};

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

export default function ProfilePage() {
  const {
    user,
    ready,
  } = useAuthUser();

  const router =
    useRouter();

  const [fullName, setFullName] =
    useState("");

  const [residence, setResidence] =
    useState("Building A");

  const [profileMessage, setProfileMessage] =
    useState("");

  const [profileError, setProfileError] =
    useState("");

  const [savingProfile, setSavingProfile] =
    useState(false);

  const [currentPassword, setCurrentPassword] =
    useState("");

  const [newPassword, setNewPassword] =
    useState("");

  const [confirmPassword, setConfirmPassword] =
    useState("");

  const [passwordMessage, setPasswordMessage] =
    useState("");

  const [passwordError, setPasswordError] =
    useState("");

  const [savingPassword, setSavingPassword] =
    useState(false);

  useEffect(() => {
    if (!ready) {
      return;
    }

    if (!user) {
      router.replace("/login");
      return;
    }

    setFullName(
      user.fullName
    );

    setResidence(
      user.residence ||
        "Building A"
    );

    void api(
      "/api/users/me"
    )
      .then(
        (
          freshUser: User
        ) => {
          updateStoredUser(
            freshUser
          );

          setFullName(
            freshUser.fullName
          );

          setResidence(
            freshUser.residence ||
              "Building A"
          );
        }
      )
      .catch(() => {
        /* Existing authenticated profile remains usable. */
      });
  }, [
    ready,
    router,
    user,
  ]);

  async function saveProfile(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();

    if (!user) {
      return;
    }

    setProfileMessage("");
    setProfileError("");

    const trimmedName =
      fullName.trim();

    if (
      trimmedName.length < 2 ||
      !/^[\p{L}][\p{L}\p{M}' .-]*$/u.test(
        trimmedName
      )
    ) {
      setProfileError(
        "Enter a valid full name using letters, spaces, apostrophes, hyphens or full stops."
      );
      return;
    }

    setSavingProfile(true);

    try {
      const body =
        user.role ===
        "STUDENT"
          ? {
              fullName:
                trimmedName,
              residence,
            }
          : {
              fullName:
                trimmedName,
            };

      const response =
        (await api(
          "/api/users/me",
          {
            method: "PUT",
            body:
              JSON.stringify(
                body
              ),
          }
        )) as ProfileUpdateResponse;

      saveAuth(
        response.token,
        response.user
      );

      setProfileMessage(
        "Profile details updated successfully."
      );
    } catch (err) {
      setProfileError(
        err instanceof Error
          ? err.message
          : "Unable to update profile details."
      );
    } finally {
      setSavingProfile(false);
    }
  }

  async function changePassword(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();

    setPasswordMessage("");
    setPasswordError("");

    const validationError =
      validatePassword(
        newPassword
      );

    if (validationError) {
      setPasswordError(
        validationError
      );
      return;
    }

    if (
      newPassword !==
      confirmPassword
    ) {
      setPasswordError(
        "New passwords do not match."
      );
      return;
    }

    setSavingPassword(true);

    try {
      const response =
        (await api(
          "/api/users/me/password",
          {
            method: "PUT",
            body:
              JSON.stringify({
                currentPassword,
                newPassword,
                confirmPassword,
              }),
          }
        )) as {
          success: boolean;
          message: string;
        };

      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");

      setPasswordMessage(
        response.message ||
          "Password changed successfully."
      );
    } catch (err) {
      setPasswordError(
        err instanceof Error
          ? err.message
          : "Unable to change password."
      );
    } finally {
      setSavingPassword(false);
    }
  }

  if (!ready || !user) {
    return (
      <main className="page-shell">
        <section className="card">
          Loading profile...
        </section>
      </main>
    );
  }

  return (
    <main className="page-shell stack">
      <header className="page-header">
        <div>
          <p className="muted">
            Manage your RVAS account details and password
          </p>

          <h1 className="title">
            Profile
          </h1>
        </div>
      </header>

      <section className="card">
        <h2>
          Account details
        </h2>

        <p className="muted section-copy">
          Your email address and role are protected account identifiers and cannot be changed from this page.
        </p>

        <form
          className="stack"
          onSubmit={saveProfile}
        >
          <div className="form-grid">
            <label className="label">
              Full name

              <input
                className="input"
                value={fullName}
                onChange={(event) =>
                  setFullName(
                    event.target.value
                  )
                }
                minLength={2}
                maxLength={120}
                autoComplete="name"
                required
              />
            </label>

            <label className="label">
              Email

              <input
                className="input"
                value={user.email}
                readOnly
                disabled
              />
            </label>

            <label className="label">
              Role

              <input
                className="input"
                value={user.role}
                readOnly
                disabled
              />
            </label>

            {user.role ===
            "STUDENT" ? (
              <label className="label">
                Residence

                <select
                  className="input"
                  value={residence}
                  onChange={(event) =>
                    setResidence(
                      event.target.value
                    )
                  }
                  required
                >
                  {residences.map(
                    (item) => (
                      <option
                        key={item}
                        value={item}
                      >
                        {item}
                      </option>
                    )
                  )}
                </select>
              </label>
            ) : (
              <label className="label">
                Residence scope

                <input
                  className="input"
                  value={
                    user.role ===
                    "ADMIN"
                      ? "System-wide"
                      : user.residence ||
                        "Not assigned"
                  }
                  readOnly
                  disabled
                />
              </label>
            )}
          </div>

          {user.role !==
          "STUDENT" ? (
            <p className="muted">
              Security residence scope is assigned by an administrator so an officer cannot grant themselves access to another residence.
            </p>
          ) : null}

          {profileError ? (
            <div
              className="alert alert-error"
              role="alert"
            >
              {profileError}
            </div>
          ) : null}

          {profileMessage ? (
            <div
              className="alert alert-success"
              role="status"
            >
              {profileMessage}
            </div>
          ) : null}

          <div className="row action-row">
            <button
              className="btn"
              type="submit"
              disabled={savingProfile}
            >
              {savingProfile
                ? "Saving..."
                : "Save details"}
            </button>
          </div>
        </form>
      </section>

      <section className="card">
        <h2>
          Change password
        </h2>

        <p className="muted section-copy">
          Managed accounts should replace the temporary password emailed by RVAS after the first login.
        </p>

        <form
          className="stack"
          onSubmit={changePassword}
        >
          <div className="form-grid">
            <label className="label">
              Current password

              <input
                className="input"
                type="password"
                value={currentPassword}
                onChange={(event) =>
                  setCurrentPassword(
                    event.target.value
                  )
                }
                autoComplete="current-password"
                maxLength={100}
                required
              />
            </label>

            <label className="label">
              New password

              <input
                className="input"
                type="password"
                value={newPassword}
                onChange={(event) =>
                  setNewPassword(
                    event.target.value
                  )
                }
                autoComplete="new-password"
                minLength={10}
                maxLength={100}
                required
              />
            </label>

            <label className="label">
              Confirm new password

              <input
                className="input"
                type="password"
                value={confirmPassword}
                onChange={(event) =>
                  setConfirmPassword(
                    event.target.value
                  )
                }
                autoComplete="new-password"
                minLength={10}
                maxLength={100}
                required
              />
            </label>
          </div>

          <p className="muted">
            Use at least 10 characters with uppercase, lowercase, a number and a special character.
          </p>

          {passwordError ? (
            <div
              className="alert alert-error"
              role="alert"
            >
              {passwordError}
            </div>
          ) : null}

          {passwordMessage ? (
            <div
              className="alert alert-success"
              role="status"
            >
              {passwordMessage}
            </div>
          ) : null}

          <div className="row action-row">
            <button
              className="btn"
              type="submit"
              disabled={savingPassword}
            >
              {savingPassword
                ? "Changing password..."
                : "Change password"}
            </button>
          </div>
        </form>
      </section>
    </main>
  );
}
