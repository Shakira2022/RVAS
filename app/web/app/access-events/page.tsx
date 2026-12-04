"use client";

import {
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
} from "../../lib/api";

interface AccessEvent {
  id: string;
  event_time: string;
  access_code: string;
  residence?: string | null;
  event_type: string;
  decision: string;
  reason?: string | null;
  visitor_id?: string | null;
  visitor_name?: string | null;
  performed_by?: string | null;
  performed_by_email?: string | null;
  source_ip?: string | null;
}

interface SecurityEvent {
  id: string;
  event_type: string;
  severity: string;
  source_ip?: string | null;
  user_id?: string | null;
  description: string;
  created_at: string;
  metadata?: Record<string, unknown>;
}

export default function AccessEventsPage() {
  const {
    user,
    ready,
  } = useAuthUser();

  const router = useRouter();

  const [events, setEvents] =
    useState<AccessEvent[]>([]);

  const [securityEvents, setSecurityEvents] =
    useState<SecurityEvent[]>([]);

  const [loading, setLoading] =
    useState(true);

  const [error, setError] =
    useState("");

  const loadData =
    useCallback(async () => {
      setLoading(true);
      setError("");

      try {
        const [
          accessResponse,
          securityResponse,
        ] = await Promise.all([
          api(
            "/api/access/events"
          ),
          api(
            "/api/access/suspicious"
          ),
        ]);

        setEvents(
          Array.isArray(
            accessResponse
          )
            ? (accessResponse as AccessEvent[])
            : []
        );

        setSecurityEvents(
          Array.isArray(
            securityResponse
          )
            ? (securityResponse as SecurityEvent[])
            : []
        );
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : "Unable to load access and security logs."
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

    void loadData();
  }, [
    loadData,
    ready,
    router,
    user,
  ]);

  const summary =
    useMemo(
      () => ({
        granted:
          events.filter(
            (item) =>
              item.decision ===
              "GRANTED"
          ).length,
        denied:
          events.filter(
            (item) =>
              item.decision ===
              "DENIED"
          ).length,
        suspicious:
          securityEvents.length,
      }),
      [events, securityEvents]
    );

  if (
    !ready ||
    !user ||
    user.role !==
      "ADMIN"
  ) {
    return (
      <main className="page-shell">
        <section className="card">
          Loading access logs...
        </section>
      </main>
    );
  }

  return (
    <main className="page-shell stack">
      <header className="page-header">
        <div>
          <p className="muted">
            Administrator oversight and SOC preparation
          </p>

          <h1 className="title">
            Access Logs
          </h1>
        </div>

        <button
          type="button"
          className="btn secondary small"
          onClick={() =>
            void loadData()
          }
          disabled={loading}
        >
          {loading
            ? "Refreshing..."
            : "Refresh logs"}
        </button>
      </header>

      {error ? (
        <div
          className="alert alert-error"
          role="alert"
        >
          {error}
        </div>
      ) : null}

      <section className="grid dashboard-grid">
        <article className="card stat-card">
          <p className="stat-label">
            Access events
          </p>
          <p className="stat-value">
            {loading
              ? "..."
              : events.length}
          </p>
        </article>

        <article className="card stat-card">
          <p className="stat-label">
            Granted
          </p>
          <p className="stat-value">
            {loading
              ? "..."
              : summary.granted}
          </p>
        </article>

        <article className="card stat-card">
          <p className="stat-label">
            Denied
          </p>
          <p className="stat-value">
            {loading
              ? "..."
              : summary.denied}
          </p>
        </article>

        <article className="card stat-card">
          <p className="stat-label">
            Security events
          </p>
          <p className="stat-value">
            {loading
              ? "..."
              : summary.suspicious}
          </p>
        </article>
      </section>

      <section className="card">
        <div className="section-heading">
          <div>
            <h2>
              Recorded visitor access
            </h2>
            <p className="muted">
              Shows who performed the gate action, the visitor involved and the decision recorded by the Access Service.
            </p>
          </div>
        </div>

        <div className="table-scroll access-log-table-wrap">
          <table className="table access-log-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Visitor</th>
                <th>Security officer</th>
                <th>Operation</th>
                <th>Residence</th>
                <th>Code</th>
                <th>Decision</th>
                <th>Reason</th>
              </tr>
            </thead>

            <tbody>
              {events.length === 0 ? (
                <tr>
                  <td
                    colSpan={8}
                    className="empty-cell"
                  >
                    {loading
                      ? "Loading access events..."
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
                        {item.performed_by_email ||
                          item.performed_by ||
                          "-"}
                      </td>

                      <td>
                        {item.event_type ||
                          "-"}
                      </td>

                      <td>
                        {item.residence ||
                          "-"}
                      </td>

                      <td>
                        {item.access_code ||
                          "-"}
                      </td>

                      <td>
                        <span
                          className={`pill status-${item.decision.toLowerCase()}`}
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

      <section className="card">
        <div className="section-heading">
          <div>
            <h2>
              Security / suspicious events
            </h2>
            <p className="muted">
              SOC-relevant events such as dependency failures and repeated denied access attempts.
            </p>
          </div>
        </div>

        <div className="table-scroll">
          <table className="table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Event</th>
                <th>Severity</th>
                <th>User</th>
                <th>Source IP</th>
                <th>Description</th>
              </tr>
            </thead>

            <tbody>
              {securityEvents.length ===
                0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="empty-cell"
                  >
                    {loading
                      ? "Loading security events..."
                      : "No suspicious events found."}
                  </td>
                </tr>
              ) : (
                securityEvents.map(
                  (item) => (
                    <tr key={item.id}>
                      <td>
                        {new Date(
                          item.created_at
                        ).toLocaleString()}
                      </td>

                      <td>
                        {item.event_type}
                      </td>

                      <td>
                        <span
                          className={`pill severity-${item.severity.toLowerCase()}`}
                        >
                          {item.severity}
                        </span>
                      </td>

                      <td>
                        {(typeof item.metadata?.actorEmail ===
                          "string"
                          ? item.metadata.actorEmail
                          : null) ||
                          item.user_id ||
                          "System"}
                      </td>

                      <td>
                        {item.source_ip ||
                          "-"}
                      </td>

                      <td>
                        {item.description}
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
