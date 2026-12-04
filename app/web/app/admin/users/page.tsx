"use client";

import {
  FormEvent,
  useCallback,
  useEffect,
  useMemo,
  useState,
} from "react";
import {
  useRouter,
} from "next/navigation";

import {
  api,
  useAuthUser,
  type User,
  type UserRole,
} from "../../../lib/api";

const residences = [
  "Building A",
  "Building B",
  "Building C",
];

type ManagedRole =
  | "STUDENT"
  | "SECURITY";

type CreateForm = {
  fullName: string;
  email: string;
  role: ManagedRole;
  residence: string;
};

const initialForm: CreateForm = {
  fullName: "",
  email: "",
  role: "STUDENT",
  residence: "Building A",
};

export default function AdminUsersPage() {
  const {
    user,
    ready,
  } = useAuthUser();

  const router = useRouter();

  const [users, setUsers] =
    useState<User[]>([]);

  const [form, setForm] =
    useState<CreateForm>(
      initialForm
    );

  const [loading, setLoading] =
    useState(true);

  const [submitting, setSubmitting] =
    useState(false);

  const [busyId, setBusyId] =
    useState<string | null>(null);

  const [search, setSearch] =
    useState("");

  const [message, setMessage] =
    useState("");

  const [error, setError] =
    useState("");

  const loadUsers =
    useCallback(async () => {
      setLoading(true);
      setError("");

      try {
        const response =
          await api(
            "/api/users"
          );

        setUsers(
          Array.isArray(response)
            ? (response as User[])
            : []
        );
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : "Unable to load users."
        );
      } finally {
        setLoading(false);
      }
    }, []);

  useEffect(() => {
    if (!ready) {
      return;
    }

    if (!user) {
      router.replace("/login");
      return;
    }

    if (
      user.role !==
      "ADMIN"
    ) {
      router.replace(
        "/dashboard"
      );
      return;
    }

    void loadUsers();
  }, [
    loadUsers,
    ready,
    router,
    user,
  ]);

  const filteredUsers =
    useMemo(() => {
      const term =
        search
          .trim()
          .toLowerCase();

      if (!term) {
        return users;
      }

      return users.filter(
        (item) =>
          `${item.fullName} ${item.email} ${item.role} ${item.residence || ""}`
            .toLowerCase()
            .includes(term)
      );
    }, [users, search]);

  const studentCount =
    users.filter(
      (item) =>
        item.role ===
        "STUDENT"
    ).length;

  const securityCount =
    users.filter(
      (item) =>
        item.role ===
        "SECURITY"
    ).length;

  async function createUser(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();

    setMessage("");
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

    setSubmitting(true);

    try {
      const created =
        (await api(
          "/api/users",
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
        )) as User;

      setMessage(
        `${created.fullName} was created as ${created.role}. RVAS generated a temporary password and emailed the login credentials to ${created.email}.`
      );

      setForm(
        initialForm
      );

      await loadUsers();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to create the user account."
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function updateUser(
    id: string,
    changes: {
      role?: UserRole;
      residence?: string | null;
    }
  ) {
    setBusyId(id);
    setMessage("");
    setError("");

    try {
      const updated =
        (await api(
          `/api/users/${id}`,
          {
            method: "PUT",
            body: JSON.stringify(
              changes
            ),
          }
        )) as User;

      setUsers(
        (current) =>
          current.map(
            (item) =>
              item.id === id
                ? updated
                : item
          )
      );

      setMessage(
        `${updated.fullName} was updated. Role/residence changes take effect in that user's JWT the next time they log in.`
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to update the user account."
      );
    } finally {
      setBusyId(null);
    }
  }

  async function removeUser(
    target: User
  ) {
    if (
      !window.confirm(
        `Remove ${target.fullName} (${target.email}) from RVAS?`
      )
    ) {
      return;
    }

    setBusyId(target.id);
    setMessage("");
    setError("");

    try {
      await api(
        `/api/users/${target.id}`,
        {
          method: "DELETE",
        }
      );

      setUsers(
        (current) =>
          current.filter(
            (item) =>
              item.id !==
              target.id
          )
      );

      setMessage(
        `${target.fullName} was removed.`
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to remove the user account."
      );
    } finally {
      setBusyId(null);
    }
  }

  if (
    !ready ||
    !user ||
    user.role !==
      "ADMIN"
  ) {
    return (
      <main className="page-shell">
        <section className="card">
          Loading user management...
        </section>
      </main>
    );
  }

  return (
    <main className="page-shell stack">
      <header className="page-header">
        <div>
          <p className="muted">
            Administrator-only account provisioning and role management
          </p>

          <h1 className="title">
            User Management
          </h1>
        </div>
      </header>

      <section className="grid dashboard-grid">
        <article className="card stat-card">
          <p className="stat-label">
            Total users
          </p>
          <p className="stat-value">
            {loading
              ? "..."
              : users.length}
          </p>
        </article>

        <article className="card stat-card">
          <p className="stat-label">
            Students
          </p>
          <p className="stat-value">
            {loading
              ? "..."
              : studentCount}
          </p>
        </article>

        <article className="card stat-card">
          <p className="stat-label">
            Security officers
          </p>
          <p className="stat-value">
            {loading
              ? "..."
              : securityCount}
          </p>
        </article>
      </section>

      {error ? (
        <div
          className="alert alert-error"
          role="alert"
        >
          {error}
        </div>
      ) : null}

      {message ? (
        <div
          className="alert alert-success"
          role="status"
        >
          {message}
        </div>
      ) : null}

      <section className="card">
        <h2>
          Create managed account
        </h2>

        <p className="muted section-copy">
          Public registration always creates a STUDENT account that must verify its email. Managed STUDENT and SECURITY accounts are created here. RVAS generates a strong temporary password and emails the credentials to the new user.
        </p>

        <form
          className="stack"
          onSubmit={createUser}
        >
          <div className="form-grid">
            <label className="label">
              Full name

              <input
                className="input"
                value={form.fullName}
                onChange={(event) =>
                  setForm(
                    (current) => ({
                      ...current,
                      fullName:
                        event.target.value,
                    })
                  )
                }
                minLength={2}
                maxLength={120}
                required
              />
            </label>

            <label className="label">
              Email

              <input
                className="input"
                type="email"
                value={form.email}
                onChange={(event) =>
                  setForm(
                    (current) => ({
                      ...current,
                      email:
                        event.target.value,
                    })
                  )
                }
                maxLength={254}
                required
              />
            </label>

            <label className="label">
              Role

              <select
                className="input"
                value={form.role}
                onChange={(event) =>
                  setForm(
                    (current) => ({
                      ...current,
                      role:
                        event.target
                          .value as ManagedRole,
                    })
                  )
                }
              >
                <option value="STUDENT">
                  STUDENT
                </option>
                <option value="SECURITY">
                  SECURITY
                </option>
              </select>
            </label>

            <label className="label form-grid-full">
              Residence

              <select
                className="input"
                value={form.residence}
                onChange={(event) =>
                  setForm(
                    (current) => ({
                      ...current,
                      residence:
                        event.target.value,
                    })
                  )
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
          </div>

          <div className="row action-row">
            <button
              className="btn"
              type="submit"
              disabled={submitting}
            >
              {submitting
                ? "Creating account..."
                : "Create account"}
            </button>
          </div>
        </form>
      </section>

      <section className="card">
        <div className="section-heading">
          <div>
            <h2>
              Existing users
            </h2>
            <p className="muted">
              Assign roles and residences or remove obsolete accounts.
            </p>
          </div>

          <button
            type="button"
            className="btn secondary small"
            onClick={() =>
              void loadUsers()
            }
            disabled={loading}
          >
            {loading
              ? "Refreshing..."
              : "Refresh"}
          </button>
        </div>

        <label className="label search-field">
          Search users

          <input
            className="input"
            value={search}
            onChange={(event) =>
              setSearch(
                event.target.value
              )
            }
            placeholder="Name, email, role or residence"
          />
        </label>

        <div className="table-scroll user-table-wrap">
          <table className="table user-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Email</th>
                <th>Role</th>
                <th>Residence</th>
                <th>Email verified</th>
                <th>Actions</th>
              </tr>
            </thead>

            <tbody>
              {filteredUsers.length ===
                0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="empty-cell"
                  >
                    {loading
                      ? "Loading users..."
                      : "No users match the search."}
                  </td>
                </tr>
              ) : (
                filteredUsers.map(
                  (item) => {
                    const isSelf =
                      item.id ===
                      user.id;

                    const isAdmin =
                      item.role ===
                      "ADMIN";

                    return (
                      <tr key={item.id}>
                        <td>
                          <strong>
                            {item.fullName}
                          </strong>
                        </td>

                        <td>
                          {item.email}
                        </td>

                        <td>
                          {isAdmin ? (
                            <span className="pill">
                              ADMIN
                            </span>
                          ) : (
                            <select
                              className="input table-select"
                              value={item.role}
                              disabled={
                                busyId ===
                                item.id
                              }
                              onChange={(event) =>
                                void updateUser(
                                  item.id,
                                  {
                                    role:
                                      event.target
                                        .value as ManagedRole,
                                  }
                                )
                              }
                            >
                              <option value="STUDENT">
                                STUDENT
                              </option>
                              <option value="SECURITY">
                                SECURITY
                              </option>
                            </select>
                          )}
                        </td>

                        <td>
                          {isAdmin ? (
                            item.residence ||
                            "System-wide"
                          ) : (
                            <select
                              className="input table-select"
                              value={
                                item.residence ||
                                "Building A"
                              }
                              disabled={
                                busyId ===
                                item.id
                              }
                              onChange={(event) =>
                                void updateUser(
                                  item.id,
                                  {
                                    residence:
                                      event.target.value,
                                  }
                                )
                              }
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
                          )}
                        </td>

                        <td>
                          <span
                            className={`pill ${
                              item.emailVerified
                                ? "status-approved"
                                : "status-pending"
                            }`}
                          >
                            {item.emailVerified
                              ? "VERIFIED"
                              : "PENDING"}
                          </span>
                        </td>

                        <td>
                          {isSelf ? (
                            <span className="muted">
                              Current admin
                            </span>
                          ) : isAdmin ? (
                            <span className="muted">
                              Protected admin
                            </span>
                          ) : (
                            <button
                              type="button"
                              className="btn danger small"
                              disabled={
                                busyId ===
                                item.id
                              }
                              onClick={() =>
                                void removeUser(
                                  item
                                )
                              }
                            >
                              Remove
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  }
                )
              )}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  );
}
