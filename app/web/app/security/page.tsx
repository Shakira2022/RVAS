"use client";

import {
  FormEvent,
  useCallback,
  useEffect,
  useState,
} from "react";
import {
  useRouter,
} from "next/navigation";

import {
  api,
  useAuthUser,
} from "../../lib/api";

type AccessOperation =
  | "validate"
  | "entry"
  | "exit";

interface AccessEvent {
  id: string;
  event_time: string;
  access_code: string;
  event_type: string;
  decision: string;
  reason: string;
  residence?: string | null;
  visitor_name?: string | null;
  performed_by_email?: string | null;
}

interface AccessResponse {
  decision: string;
  reason: string;
  eventType: string;
  eventTime: string;
  visitor?: {
    visitorName?: string;
  } | null;
}

export default function SecurityPage() {
  const {
    user,
    ready,
  } = useAuthUser();

  const router = useRouter();

  const [operation, setOperation] =
    useState<AccessOperation>(
      "entry"
    );

  const [code, setCode] =
    useState("");

  const [residence, setResidence] =
    useState("Building A");

  const [message, setMessage] =
    useState("");

  const [error, setError] =
    useState("");

  const [events, setEvents] =
    useState<AccessEvent[]>([]);

  const [loadingEvents, setLoadingEvents] =
    useState(false);

  const [submitting, setSubmitting] =
    useState(false);

  const loadEvents =
    useCallback(async () => {
      setLoadingEvents(true);
      setError("");

      try {
        const response =
          await api(
            "/api/access/events"
          );

        setEvents(
          Array.isArray(response)
            ? (response as AccessEvent[])
            : []
        );
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : "Could not load access events."
        );
      } finally {
        setLoadingEvents(false);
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
      user.role ===
      "ADMIN"
    ) {
      router.replace(
        "/access-events"
      );
      return;
    }

    if (
      user.role !==
      "SECURITY"
    ) {
      router.replace(
        "/dashboard"
      );
      return;
    }

    if (user.residence) {
      setResidence(
        user.residence
      );
    }

    void loadEvents();
  }, [
    loadEvents,
    ready,
    router,
    user,
  ]);

  async function handleAccess(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();

    if (
      user?.role !==
      "SECURITY"
    ) {
      return;
    }

    setMessage("");
    setError("");
    setSubmitting(true);

    try {
      const endpoint =
        operation ===
        "validate"
          ? "/api/access/validate"
          : operation ===
            "exit"
          ? "/api/access/exit"
          : "/api/access/entry";

      const response =
        (await api(
          endpoint,
          {
            method: "POST",
            body: JSON.stringify({
              accessCode:
                code
                  .trim()
                  .toUpperCase(),
              residence:
                user.residence ||
                residence,
            }),
          }
        )) as AccessResponse;

      setMessage(
        `${response.decision}: ${response.reason}`
      );

      setCode("");

      await loadEvents();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Access validation failed."
      );

      await loadEvents().catch(
        () => {}
      );
    } finally {
      setSubmitting(false);
    }
  }

  if (
    !ready ||
    !user ||
    user.role !==
      "SECURITY"
  ) {
    return (
      <main className="page-shell">
        <section className="card">
          Loading access control...
        </section>
      </main>
    );
  }

  return (
    <main className="page-shell stack">
      <header className="page-header">
        <div>
          <p className="muted">
            Security operations · {user.residence || "Assigned residence"}
          </p>

          <h1 className="title">
            Access Control
          </h1>
        </div>
      </header>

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
          Validate visitor access
        </h2>

        <p className="muted section-copy">
          Use the approved visitor access code to validate access, record entry or record exit. The Access Service records the security officer who performed the action.
        </p>

        <form
          className="stack"
          onSubmit={handleAccess}
        >
          <div className="form-grid">
            <label className="label">
              Operation

              <select
                className="input"
                value={operation}
                onChange={(event) =>
                  setOperation(
                    event.target
                      .value as AccessOperation
                  )
                }
              >
                <option value="validate">
                  Validate only
                </option>
                <option value="entry">
                  Record entry
                </option>
                <option value="exit">
                  Record exit
                </option>
              </select>
            </label>

            <label className="label">
              Residence

              <input
                className="input"
                value={
                  user.residence ||
                  residence
                }
                onChange={(event) =>
                  setResidence(
                    event.target.value
                  )
                }
                readOnly={
                  Boolean(
                    user.residence
                  )
                }
                aria-readonly={
                  Boolean(
                    user.residence
                  )
                }
                required
              />
            </label>

            <label className="label form-grid-full">
              Visitor access code

              <input
                className="input"
                value={code}
                onChange={(event) =>
                  setCode(
                    event.target.value.toUpperCase()
                  )
                }
                placeholder="e.g. VIS-8X2K91"
                autoComplete="off"
                required
              />
            </label>
          </div>

          <div className="row action-row">
            <button
              className="btn"
              type="submit"
              disabled={submitting}
            >
              {submitting
                ? "Processing..."
                : operation ===
                  "validate"
                ? "Validate access"
                : operation ===
                  "exit"
                ? "Validate and record exit"
                : "Validate and record entry"}
            </button>

            <button
              className="btn secondary"
              type="button"
              onClick={() =>
                void loadEvents()
              }
              disabled={loadingEvents}
            >
              {loadingEvents
                ? "Refreshing..."
                : "Refresh events"}
            </button>
          </div>
        </form>
      </section>

      <section className="card">
        <div className="section-heading">
          <h2>
            Recent access events
          </h2>

          <span className="muted">
            {events.length} record(s)
          </span>
        </div>

        <div className="table-scroll">
          <table className="table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Visitor</th>
                <th>Operation</th>
                <th>Code</th>
                <th>Residence</th>
                <th>Decision</th>
                <th>Reason</th>
              </tr>
            </thead>

            <tbody>
              {events.length === 0 ? (
                <tr>
                  <td
                    colSpan={7}
                    className="empty-cell"
                  >
                    {loadingEvents
                      ? "Loading events..."
                      : "No access events found."}
                  </td>
                </tr>
              ) : (
                events.map(
                  (item) => (
                    <tr key={item.id}>
                      <td>
                        {new Date(
                          item.event_time
                        ).toLocaleString()}
                      </td>

                      <td>
                        {item.visitor_name ||
                          "Unknown"}
                      </td>

                      <td>
                        {item.event_type ||
                          "-"}
                      </td>

                      <td>
                        {item.access_code ||
                          "-"}
                      </td>

                      <td>
                        {item.residence ||
                          "-"}
                      </td>

                      <td>
                        <span
                          className={`pill status-${item.decision
                            .toLowerCase()
                            .replaceAll(
                              "_",
                              "-"
                            )}`}
                        >
                          {item.decision}
                        </span>
                      </td>

                      <td>
                        {item.reason ||
                          "-"}
                      </td>
                    </tr>
                  )
                )
              )}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  );
}
