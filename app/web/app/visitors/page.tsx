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
} from "../../lib/api";

type VisitStatus =
  | "PENDING"
  | "APPROVED"
  | "REJECTED"
  | "CANCELLED"
  | "EXPIRED";

type Visit = {
  id: string;
  hostUserId: string;
  hostName?: string | null;
  hostEmail?: string | null;
  visitorName: string;
  visitorPhone?: string | null;
  visitorIdNumber?: string | null;
  residence: string;
  visitDate: string;
  startTime: string;
  endTime: string;
  purpose?: string | null;
  status: VisitStatus;
  accessCode: string;
  approvedBy?: string | null;
  approvedByEmail?: string | null;
  approvedAt?: string | null;
  rejectedBy?: string | null;
  rejectedByEmail?: string | null;
  rejectedAt?: string | null;
  decisionNote?: string | null;
  createdAt?: string;
};

const residences = [
  "Building A",
  "Building B",
  "Building C",
];

function tomorrow() {
  return new Date(
    Date.now() +
      24 * 60 * 60 * 1000
  )
    .toISOString()
    .slice(0, 10);
}

export default function VisitorsPage() {
  const {
    user,
    ready,
  } = useAuthUser();

  const router = useRouter();

  const [visits, setVisits] =
    useState<Visit[]>([]);

  const [loading, setLoading] =
    useState(true);

  const [busyId, setBusyId] =
    useState<string | null>(null);

  const [message, setMessage] =
    useState("");

  const [error, setError] =
    useState("");

  const [form, setForm] =
    useState({
      visitorName: "",
      visitorPhone: "",
      visitorIdNumber: "",
      residence: "Building A",
      visitDate: tomorrow(),
      startTime: "18:00",
      endTime: "21:00",
      purpose: "",
    });

  const loadVisits =
    useCallback(async () => {
      if (!user) {
        return;
      }

      setLoading(true);
      setError("");

      try {
        const path =
          user.role ===
          "STUDENT"
            ? "/api/visitors/my"
            : "/api/visitors";

        const response =
          await api(path);

        setVisits(
          Array.isArray(response)
            ? (response as Visit[])
            : []
        );
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : "Unable to load visitor records."
        );
      } finally {
        setLoading(false);
      }
    }, [user]);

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
        "STUDENT" &&
      user.residence
    ) {
      setForm(
        (current) => ({
          ...current,
          residence:
            user.residence!,
        })
      );
    }

    void loadVisits();
  }, [
    loadVisits,
    ready,
    router,
    user,
  ]);

  const pendingCount =
    useMemo(
      () =>
        visits.filter(
          (visit) =>
            visit.status ===
            "PENDING"
        ).length,
      [visits]
    );

  async function createVisit(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();

    if (
      user?.role !==
      "STUDENT"
    ) {
      return;
    }

    setMessage("");
    setError("");

    try {
      await api(
        "/api/visitors",
        {
          method: "POST",
          body: JSON.stringify({
            ...form,
            visitorPhone:
              form.visitorPhone.trim() ||
              undefined,
            visitorIdNumber:
              form.visitorIdNumber.trim() ||
              undefined,
            purpose:
              form.purpose.trim() ||
              undefined,
          }),
        }
      );

      setMessage(
        "Visitor request created and sent for security approval."
      );

      setForm(
        (current) => ({
          ...current,
          visitorName: "",
          visitorPhone: "",
          visitorIdNumber: "",
          purpose: "",
          visitDate: tomorrow(),
        })
      );

      await loadVisits();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to create visitor request."
      );
    }
  }

  async function approveVisit(
    id: string
  ) {
    if (
      user?.role !==
      "SECURITY"
    ) {
      return;
    }

    setBusyId(id);
    setMessage("");
    setError("");

    try {
      await api(
        `/api/visitors/${id}/approve`,
        {
          method: "POST",
        }
      );

      setMessage(
        "Visitor request approved."
      );

      await loadVisits();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to approve visitor request."
      );
    } finally {
      setBusyId(null);
    }
  }

  async function rejectVisit(
    id: string
  ) {
    if (
      user?.role !==
      "SECURITY"
    ) {
      return;
    }

    const reason =
      window.prompt(
        "Reason for rejection (optional):"
      );

    if (reason === null) {
      return;
    }

    setBusyId(id);
    setMessage("");
    setError("");

    try {
      await api(
        `/api/visitors/${id}/reject`,
        {
          method: "POST",
          body: JSON.stringify({
            reason:
              reason.trim() ||
              undefined,
          }),
        }
      );

      setMessage(
        "Visitor request rejected."
      );

      await loadVisits();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to reject visitor request."
      );
    } finally {
      setBusyId(null);
    }
  }

  async function cancelVisit(
    id: string
  ) {
    if (
      user?.role !==
      "STUDENT"
    ) {
      return;
    }

    if (
      !window.confirm(
        "Cancel this pending visitor request?"
      )
    ) {
      return;
    }

    setBusyId(id);
    setMessage("");
    setError("");

    try {
      await api(
        `/api/visitors/${id}/cancel`,
        {
          method: "POST",
        }
      );

      setMessage(
        "Visitor request cancelled."
      );

      await loadVisits();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to cancel visitor request."
      );
    } finally {
      setBusyId(null);
    }
  }

  if (!ready || !user) {
    return (
      <main className="page-shell">
        <section className="card">
          Loading visitors...
        </section>
      </main>
    );
  }

  const pageTitle =
    user.role === "STUDENT"
      ? "My Visitors"
      : user.role === "SECURITY"
      ? "Visitor Approvals"
      : "Visitor Records";

  const pageDescription =
    user.role === "STUDENT"
      ? "Register visitors and track the status of your own requests."
      : user.role === "SECURITY"
      ? `Review and decide visitor requests for ${
          user.residence ||
          "your assigned residence"
        }.`
      : "Read-only system overview of residence visitor requests and security decisions.";

  return (
    <main className="page-shell stack">
      <header className="page-header">
        <div>
          <p className="muted">
            {pageDescription}
          </p>

          <h1 className="title">
            {pageTitle}
          </h1>
        </div>

        <div className="row">
          <span className="pill">
            {loading
              ? "Loading..."
              : `${visits.length} record(s)`}
          </span>

          {user.role ===
          "SECURITY" ? (
            <span className="pill status-pending">
              {pendingCount} pending
            </span>
          ) : null}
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

      {user.role ===
      "STUDENT" ? (
        <section className="card">
          <h2>
            Register a visitor
          </h2>

          <form
            className="stack"
            onSubmit={createVisit}
          >
            <div className="form-grid">
              <label className="label">
                Visitor name

                <input
                  className="input"
                  value={
                    form.visitorName
                  }
                  onChange={(event) =>
                    setForm(
                      (current) => ({
                        ...current,
                        visitorName:
                          event.target.value,
                      })
                    )
                  }
                  required
                />
              </label>

              <label className="label">
                Phone number

                <input
                  className="input"
                  value={
                    form.visitorPhone
                  }
                  onChange={(event) =>
                    setForm(
                      (current) => ({
                        ...current,
                        visitorPhone:
                          event.target.value,
                      })
                    )
                  }
                />
              </label>

              <label className="label">
                ID number / passport

                <input
                  className="input"
                  value={
                    form.visitorIdNumber
                  }
                  onChange={(event) =>
                    setForm(
                      (current) => ({
                        ...current,
                        visitorIdNumber:
                          event.target.value,
                      })
                    )
                  }
                />
              </label>

              <label className="label">
                Residence

                {user.residence ? (
                  <input
                    className="input"
                    value={user.residence}
                    readOnly
                    aria-readonly="true"
                  />
                ) : (
                  <select
                    className="input"
                    value={
                      form.residence
                    }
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
                )}
              </label>

              <label className="label">
                Visit date

                <input
                  className="input"
                  type="date"
                  value={
                    form.visitDate
                  }
                  onChange={(event) =>
                    setForm(
                      (current) => ({
                        ...current,
                        visitDate:
                          event.target.value,
                      })
                    )
                  }
                  required
                />
              </label>

              <label className="label">
                Start time

                <input
                  className="input"
                  type="time"
                  value={
                    form.startTime
                  }
                  onChange={(event) =>
                    setForm(
                      (current) => ({
                        ...current,
                        startTime:
                          event.target.value,
                      })
                    )
                  }
                  required
                />
              </label>

              <label className="label">
                End time

                <input
                  className="input"
                  type="time"
                  value={
                    form.endTime
                  }
                  onChange={(event) =>
                    setForm(
                      (current) => ({
                        ...current,
                        endTime:
                          event.target.value,
                      })
                    )
                  }
                  required
                />
              </label>

              <label className="label">
                Purpose

                <input
                  className="input"
                  value={form.purpose}
                  onChange={(event) =>
                    setForm(
                      (current) => ({
                        ...current,
                        purpose:
                          event.target.value,
                      })
                    )
                  }
                  placeholder="e.g. Study session"
                />
              </label>
            </div>

            <div className="row action-row">
              <button
                className="btn"
                type="submit"
              >
                Create visit request
              </button>
            </div>
          </form>
        </section>
      ) : null}

      <section className="card">
        <div className="section-heading">
          <h2>
            {user.role ===
            "STUDENT"
              ? "My visitor requests"
              : user.role ===
                "SECURITY"
              ? "Residence visitor requests"
              : "All visitor requests"}
          </h2>

          <button
            type="button"
            className="btn secondary small"
            onClick={() =>
              void loadVisits()
            }
            disabled={loading}
          >
            {loading
              ? "Refreshing..."
              : "Refresh"}
          </button>
        </div>

        <div className="table-scroll">
          <table className="table visitors-table">
            <thead>
              <tr>
                <th>Visitor</th>
                {user.role !==
                "STUDENT" ? (
                  <th>Student</th>
                ) : null}
                <th>Visit time</th>
                <th>Residence</th>
                <th>Status</th>
                <th>Access code</th>
                {user.role ===
                "ADMIN" ? (
                  <th>Decision by</th>
                ) : null}
                <th>Actions</th>
              </tr>
            </thead>

            <tbody>
              {visits.length ===
                0 ? (
                <tr>
                  <td
                    colSpan={
                      user.role ===
                      "STUDENT"
                        ? 6
                        : user.role ===
                          "SECURITY"
                        ? 7
                        : 8
                    }
                    className="empty-cell"
                  >
                    {loading
                      ? "Loading visitor records..."
                      : "No visitor records found."}
                  </td>
                </tr>
              ) : (
                visits.map(
                  (visit) => (
                    <tr key={visit.id}>
                      <td>
                        <strong>
                          {visit.visitorName}
                        </strong>
                        {visit.purpose ? (
                          <div className="muted">
                            {visit.purpose}
                          </div>
                        ) : null}
                      </td>

                      {user.role !==
                      "STUDENT" ? (
                        <td>
                          {visit.hostName ||
                            "Unknown student"}
                        </td>
                      ) : null}

                      <td>
                        {visit.visitDate}
                        <br />
                        {visit.startTime} - {visit.endTime}
                      </td>

                      <td>
                        {visit.residence}
                      </td>

                      <td>
                        <span
                          className={`pill status-${visit.status.toLowerCase()}`}
                        >
                          {visit.status}
                        </span>

                        {visit.decisionNote ? (
                          <div className="muted table-note">
                            {visit.decisionNote}
                          </div>
                        ) : null}
                      </td>

                      <td>
                        {visit.status ===
                        "APPROVED"
                          ? visit.accessCode
                          : "-"}
                      </td>

                      {user.role ===
                      "ADMIN" ? (
                        <td>
                          {visit.approvedByEmail ||
                            visit.rejectedByEmail ||
                            "-"}
                        </td>
                      ) : null}

                      <td>
                        <div className="row table-actions">
                          {user.role ===
                            "SECURITY" &&
                          visit.status ===
                            "PENDING" ? (
                            <>
                              <button
                                type="button"
                                className="btn small"
                                disabled={
                                  busyId ===
                                  visit.id
                                }
                                onClick={() =>
                                  void approveVisit(
                                    visit.id
                                  )
                                }
                              >
                                Approve
                              </button>

                              <button
                                type="button"
                                className="btn danger small"
                                disabled={
                                  busyId ===
                                  visit.id
                                }
                                onClick={() =>
                                  void rejectVisit(
                                    visit.id
                                  )
                                }
                              >
                                Reject
                              </button>
                            </>
                          ) : null}

                          {user.role ===
                            "STUDENT" &&
                          visit.status ===
                            "PENDING" ? (
                            <button
                              type="button"
                              className="btn secondary small"
                              disabled={
                                busyId ===
                                visit.id
                              }
                              onClick={() =>
                                void cancelVisit(
                                  visit.id
                                )
                              }
                            >
                              Cancel
                            </button>
                          ) : null}

                          {user.role ===
                          "ADMIN" ? (
                            <span className="muted">
                              Read only
                            </span>
                          ) : null}

                          {user.role ===
                            "SECURITY" &&
                          visit.status !==
                            "PENDING" ? (
                            <span className="muted">
                              Completed
                            </span>
                          ) : null}

                          {user.role ===
                            "STUDENT" &&
                          visit.status !==
                            "PENDING" ? (
                            <span className="muted">
                              No action
                            </span>
                          ) : null}
                        </div>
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
