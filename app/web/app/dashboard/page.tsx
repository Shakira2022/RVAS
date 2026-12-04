"use client";

import Link from "next/link";
import {
  useEffect,
  useState,
} from "react";
import {
  useRouter,
} from "next/navigation";

import {
  api,
  useAuthUser,
  type User,
} from "../../lib/api";

type Visit = {
  id: string;
  status: string;
  residence: string;
};

type AccessEvent = {
  id: string;
  decision: string;
};

type SecurityEvent = {
  id: string;
  severity: string;
};

type ServiceHealth = {
  name: string;
  ok: boolean;
  status?: number;
  error?: string;
};

type GatewayHealth = {
  service: string;
  status: string;
  services?: ServiceHealth[];
};

type DashboardStats = {
  visitorRecords: number;
  pendingVisitors: number;
  approvedVisitors: number;
  grantedAccess: number;
  deniedAccess: number;
  users: number;
  students: number;
  securityOfficers: number;
  suspiciousEvents: number;
  servicesHealthy: number;
  servicesTotal: number;
};

const initialStats: DashboardStats = {
  visitorRecords: 0,
  pendingVisitors: 0,
  approvedVisitors: 0,
  grantedAccess: 0,
  deniedAccess: 0,
  users: 0,
  students: 0,
  securityOfficers: 0,
  suspiciousEvents: 0,
  servicesHealthy: 0,
  servicesTotal: 0,
};

export default function DashboardPage() {
  const {
    user,
    ready,
  } = useAuthUser();

  const router = useRouter();

  const [stats, setStats] =
    useState<DashboardStats>(
      initialStats
    );

  const [loading, setLoading] =
    useState(true);

  const [error, setError] =
    useState("");

  useEffect(() => {
    if (!ready) {
      return;
    }

    if (!user) {
      router.replace("/login");
      return;
    }

    let cancelled = false;

    async function loadDashboard(
      currentUser: User
    ) {
      setLoading(true);
      setError("");

      try {
        if (
          currentUser.role ===
          "STUDENT"
        ) {
          const visits =
            (await api(
              "/api/visitors/my"
            )) as Visit[];

          if (cancelled) return;

          setStats({
            ...initialStats,
            visitorRecords:
              visits.length,
            pendingVisitors:
              visits.filter(
                (visit) =>
                  visit.status ===
                  "PENDING"
              ).length,
            approvedVisitors:
              visits.filter(
                (visit) =>
                  visit.status ===
                  "APPROVED"
              ).length,
          });

          return;
        }

        if (
          currentUser.role ===
          "SECURITY"
        ) {
          const [
            visits,
            events,
          ] =
            await Promise.all([
              api(
                "/api/visitors"
              ) as Promise<Visit[]>,
              api(
                "/api/access/events"
              ) as Promise<AccessEvent[]>,
            ]);

          if (cancelled) return;

          setStats({
            ...initialStats,
            visitorRecords:
              visits.length,
            pendingVisitors:
              visits.filter(
                (visit) =>
                  visit.status ===
                  "PENDING"
              ).length,
            approvedVisitors:
              visits.filter(
                (visit) =>
                  visit.status ===
                  "APPROVED"
              ).length,
            grantedAccess:
              events.filter(
                (event) =>
                  event.decision ===
                  "GRANTED"
              ).length,
            deniedAccess:
              events.filter(
                (event) =>
                  event.decision ===
                  "DENIED"
              ).length,
          });

          return;
        }

        const [
          users,
          visits,
          events,
          suspicious,
          health,
        ] = await Promise.all([
          api(
            "/api/users"
          ) as Promise<User[]>,
          api(
            "/api/visitors"
          ) as Promise<Visit[]>,
          api(
            "/api/access/events"
          ) as Promise<AccessEvent[]>,
          api(
            "/api/access/suspicious"
          ) as Promise<SecurityEvent[]>,
          api(
            "/health"
          ) as Promise<GatewayHealth>,
        ]);

        if (cancelled) return;

        const services =
          Array.isArray(
            health.services
          )
            ? health.services
            : [];

        setStats({
          ...initialStats,
          users: users.length,
          students:
            users.filter(
              (item) =>
                item.role ===
                "STUDENT"
            ).length,
          securityOfficers:
            users.filter(
              (item) =>
                item.role ===
                "SECURITY"
            ).length,
          visitorRecords:
            visits.length,
          pendingVisitors:
            visits.filter(
              (visit) =>
                visit.status ===
                "PENDING"
            ).length,
          grantedAccess:
            events.filter(
              (event) =>
                event.decision ===
                "GRANTED"
            ).length,
          deniedAccess:
            events.filter(
              (event) =>
                event.decision ===
                "DENIED"
            ).length,
          suspiciousEvents:
            suspicious.length,
          servicesHealthy:
            services.filter(
              (service) =>
                service.ok
            ).length,
          servicesTotal:
            services.length,
        });
      } catch (err) {
        if (cancelled) return;

        setError(
          err instanceof Error
            ? err.message
            : "Unable to load dashboard data."
        );
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    void loadDashboard(user);

    return () => {
      cancelled = true;
    };
  }, [
    ready,
    router,
    user,
  ]);

  if (!ready || !user) {
    return (
      <main className="page-shell">
        <section className="card">
          Loading dashboard...
        </section>
      </main>
    );
  }

  if (user.role === "STUDENT") {
    return (
      <main className="page-shell stack">
        <header className="page-header">
          <div>
            <p className="muted">
              Signed in as {user.email}
            </p>

            <h1 className="title">
              Dashboard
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

        <section className="grid dashboard-grid">
          <article className="card stat-card">
            <p className="stat-label">
              Role
            </p>
            <span className="pill">
              STUDENT
            </span>
          </article>

          <article className="card stat-card">
            <p className="stat-label">
              Visitor records
            </p>
            <p className="stat-value">
              {loading
                ? "..."
                : stats.visitorRecords}
            </p>
          </article>

          <article className="card stat-card">
            <p className="stat-label">
              Pending approval
            </p>
            <p className="stat-value">
              {loading
                ? "..."
                : stats.pendingVisitors}
            </p>
          </article>

          <article className="card stat-card">
            <p className="stat-label">
              Residence
            </p>
            <p>
              {user.residence ||
                "Not set"}
            </p>
          </article>
        </section>

        <section className="card">
          <h2>Quick actions</h2>

          <div className="row action-row">
            <Link
              className="btn"
              href="/visitors"
            >
              Manage my visitors
            </Link>
          </div>
        </section>
      </main>
    );
  }

  if (user.role === "SECURITY") {
    return (
      <main className="page-shell stack">
        <header className="page-header">
          <div>
            <p className="muted">
              Security officer · {user.residence || "All assigned access"}
            </p>

            <h1 className="title">
              Security Dashboard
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

        <section className="grid dashboard-grid">
          <article className="card stat-card">
            <p className="stat-label">
              Pending approvals
            </p>
            <p className="stat-value">
              {loading
                ? "..."
                : stats.pendingVisitors}
            </p>
          </article>

          <article className="card stat-card">
            <p className="stat-label">
              Approved visits
            </p>
            <p className="stat-value">
              {loading
                ? "..."
                : stats.approvedVisitors}
            </p>
          </article>

          <article className="card stat-card">
            <p className="stat-label">
              Access granted
            </p>
            <p className="stat-value">
              {loading
                ? "..."
                : stats.grantedAccess}
            </p>
          </article>

          <article className="card stat-card">
            <p className="stat-label">
              Access denied
            </p>
            <p className="stat-value">
              {loading
                ? "..."
                : stats.deniedAccess}
            </p>
          </article>
        </section>

        <section className="card">
          <h2>Security operations</h2>

          <div className="row action-row">
            <Link
              className="btn"
              href="/visitors"
            >
              Review visitor requests
            </Link>

            <Link
              className="btn secondary"
              href="/security"
            >
              Open access control
            </Link>
          </div>
        </section>
      </main>
    );
  }

  return (
    <main className="page-shell stack">
      <header className="page-header">
        <div>
          <p className="muted">
            System administration and oversight
          </p>

          <h1 className="title">
            Admin Dashboard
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

      <section className="grid dashboard-grid">
        <article className="card stat-card">
          <p className="stat-label">
            Registered users
          </p>
          <p className="stat-value">
            {loading
              ? "..."
              : stats.users}
          </p>
          <p className="muted">
            {stats.students} students · {stats.securityOfficers} security
          </p>
        </article>

        <article className="card stat-card">
          <p className="stat-label">
            Visitor records
          </p>
          <p className="stat-value">
            {loading
              ? "..."
              : stats.visitorRecords}
          </p>
          <p className="muted">
            {stats.pendingVisitors} pending
          </p>
        </article>

        <article className="card stat-card">
          <p className="stat-label">
            Access decisions
          </p>
          <p className="stat-value">
            {loading
              ? "..."
              : stats.grantedAccess +
                stats.deniedAccess}
          </p>
          <p className="muted">
            {stats.grantedAccess} granted · {stats.deniedAccess} denied
          </p>
        </article>

        <article className="card stat-card">
          <p className="stat-label">
            SOC-relevant events
          </p>
          <p className="stat-value">
            {loading
              ? "..."
              : stats.suspiciousEvents}
          </p>
          <p className="muted">
            Suspicious/security events
          </p>
        </article>

        <article className="card stat-card">
          <p className="stat-label">
            Service health
          </p>
          <p className="stat-value">
            {loading
              ? "..."
              : `${stats.servicesHealthy}/${stats.servicesTotal || 3}`}
          </p>
          <p className="muted">
            Backend domain services reporting healthy
          </p>
        </article>
      </section>

      <section className="card">
        <h2>Administration</h2>

        <div className="row action-row">
          <Link
            className="btn"
            href="/admin/users"
          >
            Manage users
          </Link>

          <Link
            className="btn secondary"
            href="/visitors"
          >
            View visitor records
          </Link>

          <Link
            className="btn secondary"
            href="/access-events"
          >
            Review access logs
          </Link>
        </div>
      </section>
    </main>
  );
}
