"use client";

import {
  FormEvent,
  useCallback,
  useEffect,
  useMemo,
  useState,
} from "react";
import { useRouter } from "next/navigation";
import { api, useAuthUser } from "../../lib/api";

type SocEvent = {
  eventId: string;
  timestamp: string;
  serviceName: string;
  eventType: string;
  severity: string;
  userId?: string | null;
  userEmail?: string | null;
  sourceIp?: string | null;
  endpoint: string;
  statusCode: number;
  message: string;
  source?: string | null;
};

type SocAlert = {
  alertId: string;
  timestamp: string;
  ruleName: string;
  severity: string;
  status: string;
  description: string;
  affectedService: string;
  affectedUser?: string | null;
  recommendedAction: string;
  relatedEvents?: string[];
  incidentId?: string | null;
  correlatedAlertIds?: string[];
  resolvedAt?: string | null;
};

type GraphQuery = {
  id: string;
  label: string;
  description: string;
};

type DetectionRule = {
  id: string;
  ruleNumber: number;
  name: string;
  purpose: string;
  inputEvents: string;
  condition: string;
  severity: string;
  generatedAlert: string;
  recommendedResponse: string;
};

type DataRow = Record<string, unknown>;

type GraphNode = {
  label: string;
  id: string;
  properties?: Record<string, unknown>;
};

type GraphRelationship = {
  from: { label: string; id: string };
  type: string;
  to: { label: string; id: string };
};

type RagResult = {
  question: string;
  answer: string;
  retrievalMethod: string;
  queryUsed: string;
  cypher: string;
  parameterizedCypher?: string;
  queryParameters?: Record<string, string | null>;
  investigationTarget?: Record<string, string | null>;
  browserCypher?: string;
  evidence: {
    source?: string;
    rowCount?: number;
    confidence?: string;
    retrievalExplanation?: string;
    retrievedNodes?: GraphNode[];
    retrievedRelationships?: GraphRelationship[];
    structuredEvidence?: Record<string, unknown>;
    sourceDocuments?: {
      name: string;
      retrievedFrom?: string;
    }[];
    retrievedRows?: DataRow[];
  };
};

type QueryResult = {
  query: string;
  cypher: string;
  rows: DataRow[];
  retrievedRelationships?: string[];
};

type SheetState =
  | { kind: "rag" }
  | { kind: "query"; query: GraphQuery }
  | { kind: "detection-rules" }
  | null;

const QUICK_QUESTIONS = [
  "What is the latest alert's rule, severity, and recommended response?",
  "Which controls are linked in Neo4j to the threats behind current alerts?",
  "Which users are associated with high-severity alerts and which services are affected?",
  "Which services are downstream of the API Gateway and would be affected if it failed?",
];

const ANSWER_THINKING_DELAY_MS = 900;
const ANSWER_WORD_DELAY_MS = 35;

function wait(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function formatValue(value: unknown, maxLength = 180): string {
  if (value === null || value === undefined || value === "") {
    return "—";
  }

  let text: string;

  if (Array.isArray(value)) {
    text = value
      .map((item) =>
        typeof item === "object" && item !== null
          ? JSON.stringify(item)
          : String(item)
      )
      .join(", ");
  } else if (typeof value === "object") {
    text = JSON.stringify(value);
  } else {
    text = String(value);
  }

  return text.length > maxLength
    ? `${text.slice(0, maxLength - 1)}…`
    : text;
}

function formatDate(value?: string | null): string {
  if (!value) {
    return "—";
  }

  const parsed = new Date(value);

  return Number.isNaN(parsed.getTime())
    ? value
    : parsed.toLocaleString();
}

function DataSheet({
  rows,
  emptyMessage,
}: {
  rows: DataRow[];
  emptyMessage: string;
}) {
  const columns = useMemo(
    () => (rows.length ? Object.keys(rows[0]) : []),
    [rows]
  );

  if (!rows.length) {
    return <p className="soc-empty-state">{emptyMessage}</p>;
  }

  return (
    <div
      className="soc-result-table-wrap"
      role="region"
      aria-label="Scrollable query results"
      tabIndex={0}
    >
      <table className="table soc-result-table">
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column}>
                {column.replace(/([A-Z])/g, " $1")}
              </th>
            ))}
          </tr>
        </thead>

        <tbody>
          {rows.map((row, index) => (
            <tr
              key={String(
                row.alertId || row.eventId || row.userId || index
              )}
            >
              {columns.map((column) => (
                <td
                  key={column}
                  title={formatValue(row[column], 2000)}
                >
                  {formatValue(row[column])}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function SeverityBadge({
  severity,
}: {
  severity?: string | null;
}) {
  const value = (severity || "UNKNOWN").toUpperCase();

  return (
    <span className={`soc-badge soc-severity-${value.toLowerCase()}`}>
      {value}
    </span>
  );
}

export default function SocPage() {
  const { user, ready } = useAuthUser();
  const router = useRouter();

  const [events, setEvents] = useState<SocEvent[]>([]);
  const [alerts, setAlerts] = useState<SocAlert[]>([]);
  const [eventCount, setEventCount] = useState(0);

  // General search plus Severity and Event Type dropdown filters.
  const [eventSearch, setEventSearch] = useState({
    search: "",
    severity: "",
    eventType: "",
  });

  const [alertSearch, setAlertSearch] = useState({
    search: "",
    severity: "",
    status: "",
    ruleName: "",
  });

  const [alertCount, setAlertCount] = useState(0);
  const [dataSource, setDataSource] = useState("Neo4j");
  const [queries, setQueries] = useState<GraphQuery[]>([]);
  const [detectionRules, setDetectionRules] = useState<DetectionRule[]>([]);
  const [question, setQuestion] = useState(QUICK_QUESTIONS[0]);
  const [answer, setAnswer] = useState<RagResult | null>(null);
  const [displayedAnswer, setDisplayedAnswer] = useState("");
  const [typingAnswer, setTypingAnswer] = useState(false);
  const [showRetrievedRows, setShowRetrievedRows] = useState(false);
  const [showRetrievedRowsJson, setShowRetrievedRowsJson] = useState(false);
  const [queryResult, setQueryResult] = useState<QueryResult | null>(null);
  const [sheet, setSheet] = useState<SheetState>(null);
  const [busy, setBusy] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [sheetError, setSheetError] = useState("");
  const [resolvingAlertId, setResolvingAlertId] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);

  const load = useCallback(async (quiet = false) => {
    if (quiet) {
      setRefreshing(true);
    }

    try {
      const [eventData, alertData, queryData, ruleData] = await Promise.all([
        api("/api/soc/events?limit=all"),
        api("/api/soc/alerts?limit=all"),
        api("/api/soc/graph/queries"),
        api("/api/soc/detection-rules"),
      ]);

      setEvents(eventData.events || []);
      setAlerts(alertData.alerts || []);

      setEventCount(
        Number(eventData.count ?? eventData.events?.length ?? 0)
      );

      setAlertCount(
        Number(alertData.count ?? alertData.alerts?.length ?? 0)
      );

      setQueries(Array.isArray(queryData) ? queryData : []);
      setDetectionRules(Array.isArray(ruleData) ? ruleData : []);

      const sources = [
        eventData.source,
        alertData.source,
      ].filter(Boolean);

      setDataSource(
        sources.length &&
          sources.every((value: string) => value === "neo4j")
          ? "Neo4j graph database"
          : "SOC persisted records (Neo4j with local-log fallback)"
      );

      setLastUpdated(new Date().toISOString());
      setError("");
    } catch (e) {
      setError(
        e instanceof Error
          ? e.message
          : "Could not load SOC data from the database."
      );
    } finally {
      if (quiet) {
        setRefreshing(false);
      }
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

    if (!["SECURITY", "ADMIN"].includes(user.role)) {
      router.replace("/dashboard");
      return;
    }

    void load();
  }, [ready, user, router, load]);

  useEffect(() => {
    if (!sheet) {
      return;
    }

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !busy) {
        setSheet(null);
      }
    };

    window.addEventListener("keydown", onKeyDown);

    return () => {
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [sheet, busy]);

  async function submitQuestion(nextQuestion: string, queryId?: string) {
    const askedQuestion = nextQuestion.trim();
    if (!askedQuestion) return;
    setQuestion(askedQuestion);
    setBusy(true);
    setSheetError("");
    setAnswer(null);
    setDisplayedAnswer("");
    setTypingAnswer(false);
    setShowRetrievedRows(false);
    setShowRetrievedRowsJson(false);

    try {
      const result = await api("/api/soc/rag/ask", {
        method: "POST",
        body: JSON.stringify({ question: askedQuestion, ...(queryId ? { queryId } : {}) }),
      });

      const ragResult = result as RagResult;
      await wait(ANSWER_THINKING_DELAY_MS);
      setAnswer(ragResult);
      setDisplayedAnswer("");
      setTypingAnswer(true);

      const words = ragResult.answer.match(/\S+\s*/g) || [];
      for (const word of words) {
        setDisplayedAnswer((current) => current + word);
        await wait(ANSWER_WORD_DELAY_MS);
      }

      setTypingAnswer(false);
    } catch (err) {
      setSheetError(
        err instanceof Error
          ? err.message
          : "GraphRAG retrieval failed."
      );
    } finally {
      setBusy(false);
    }
  }

  async function askQuestion(e: FormEvent) {
    e.preventDefault();
    await submitQuestion(question);
  }

  function analyzeAlert(alert: SocAlert) {
    const prompt = `Investigate alert ${alert.alertId}. Explain why it was created, what evidence is linked to it, the likely impact, and what response should be considered.`;
    setSheet({ kind: "rag" });
    void submitQuestion(prompt);
  }

  function analyzeEvent(event: SocEvent) {
    const prompt = `Investigate event ${event.eventId}. Explain what happened, why it is security-relevant, which alert or threat it is linked to, and what should be checked next.`;
    setSheet({ kind: "rag" });
    void submitQuestion(prompt);
  }

  function analyzeQuery(query: GraphQuery) {
    const prompt = `Analyze the Neo4j results for the required graph query "${query.id}" (${query.label}). Summarize the main findings, important entities and relationships, and any security or operational action supported by the returned records.`;
    setSheet({ kind: "rag" });
    void submitQuestion(prompt, query.id);
  }

  async function resolveAlert(alert: SocAlert) {
    setResolvingAlertId(alert.alertId);
    setError("");
    try {
      const result = await api(
        `/api/soc/alerts/${encodeURIComponent(alert.alertId)}/resolve`,
        { method: "POST", body: JSON.stringify({}) }
      );
      const updated = result.alert as SocAlert;
      setAlerts((current) =>
        current.map((item) =>
          item.alertId === updated.alertId ? { ...item, ...updated } : item
        )
      );
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not resolve the alert."
      );
    } finally {
      setResolvingAlertId(null);
    }
  }

  async function runQuery(query: GraphQuery) {
    setSheet({ kind: "query", query });
    setQueryResult(null);
    setSheetError("");
    setBusy(true);

    try {
      const result = await api(
        `/api/soc/graph/queries/${query.id}/run`,
        {
          method: "POST",
          body: JSON.stringify({}),
        }
      );

      setQueryResult(result as QueryResult);
    } catch (err) {
      setSheetError(
        err instanceof Error
          ? err.message
          : "Graph query failed."
      );
    } finally {
      setBusy(false);
    }
  }

  function openRagSheet() {
    setSheetError("");
    setSheet({ kind: "rag" });
  }

  function openDetectionRulesSheet() {
    setSheetError("");
    setSheet({ kind: "detection-rules" });
  }

  function clearEventFilters() {
    setEventSearch({
      search: "",
      severity: "",
      eventType: "",
    });
  }

  function clearAlertFilters() {
    setAlertSearch({
      search: "",
      severity: "",
      status: "",
      ruleName: "",
    });
  }

  if (
    !ready ||
    !user ||
    !["SECURITY", "ADMIN"].includes(user.role)
  ) {
    return (
      <main className="page-shell">
        <p>Loading SOC console…</p>
      </main>
    );
  }

  const latestAlert = alerts[0];

  const openAlerts = alerts.filter(
    (alert) =>
      String(alert.status || "").toUpperCase() === "OPEN"
  ).length;

  const isRagSheet = sheet?.kind === "rag";
  const isDetectionRulesSheet = sheet?.kind === "detection-rules";

  // Search across the available fields of each loaded event.
  const filteredEvents = events.filter((event) => {
    const search = eventSearch.search.trim().toLowerCase();

    const searchableText = [
      event.userEmail,
      event.userId,
      event.serviceName,
      event.eventType,
      event.severity,
      event.sourceIp,
      event.endpoint,
      event.statusCode,
      event.message,
      event.eventId,
      event.source,
    ]
      .map((value) => String(value ?? ""))
      .join(" ")
      .toLowerCase();

    const matchesSearch =
      !search || searchableText.includes(search);

    const matchesSeverity =
      !eventSearch.severity ||
      String(event.severity || "").toUpperCase() ===
        eventSearch.severity;

    const matchesEventType =
      !eventSearch.eventType ||
      String(event.eventType || "").toUpperCase() ===
        eventSearch.eventType;

    return (
      matchesSearch &&
      matchesSeverity &&
      matchesEventType
    );
  });

  // Search across the alert record and filter by severity, status or rule.
  const filteredAlerts = alerts.filter((alert) => {
    const search = alertSearch.search.trim().toLowerCase();

    const searchableText = [
      alert.alertId,
      alert.ruleName,
      alert.severity,
      alert.status,
      alert.description,
      alert.affectedService,
      alert.affectedUser,
      alert.recommendedAction,
      alert.incidentId,
      ...(alert.correlatedAlertIds || []),
    ]
      .map((value) => String(value ?? ""))
      .join(" ")
      .toLowerCase();

    const matchesSearch = !search || searchableText.includes(search);
    const matchesSeverity =
      !alertSearch.severity ||
      String(alert.severity || "").toUpperCase() === alertSearch.severity;
    const matchesStatus =
      !alertSearch.status ||
      String(alert.status || "").toUpperCase() === alertSearch.status;
    const matchesRule =
      !alertSearch.ruleName || alert.ruleName === alertSearch.ruleName;

    return matchesSearch && matchesSeverity && matchesStatus && matchesRule;
  });

  return (
    <main
      className="page-shell soc-page"
      style={{ paddingTop: 28, paddingBottom: 48 }}
    >
      <header className="soc-header">
        <div>
          <p className="soc-eyebrow">PROJECT 2 · PHASE 2</p>

          <h1 className="soc-title">
            SOC Monitoring &amp; GraphRAG
          </h1>

          <p className="muted">
            Live operational events, detection alerts, Neo4j evidence
            and database-grounded security answers.
          </p>

          <p className="soc-source-line">
            <span className="soc-live-dot" />
            {" "}Data source: {dataSource}
            {lastUpdated
              ? ` · Updated ${formatDate(lastUpdated)}`
              : ""}
          </p>
        </div>

        <button
          className="btn secondary"
          onClick={() => void load(true)}
          disabled={refreshing || busy}
        >
          {refreshing
            ? "Refreshing…"
            : "Refresh database records"}
        </button>
      </header>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      <section
        className="grid soc-stat-grid"
        aria-label="SOC summary"
      >
        <article className="card stat-card">
          <p className="stat-label">Collected events</p>
          <p className="stat-value">
            {eventCount.toLocaleString()}
          </p>
          <p className="muted">
            Showing the latest {events.length} event records.
          </p>
        </article>

        <article className="card stat-card">
          <p className="stat-label">Alerts in database</p>
          <p className="stat-value">
            {alertCount.toLocaleString()}
          </p>
          <p className="muted">
            {openAlerts} open alert(s) in the current result set.
          </p>
        </article>

        <button
          type="button"
          className="card stat-card soc-stat-card-button"
          onClick={openDetectionRulesSheet}
          aria-label={`View all ${detectionRules.length} detection rules`}
        >
          <p className="stat-label">Detection rules</p>
          <p className="stat-value">
            {detectionRules.length.toLocaleString()}
          </p>
          <p className="muted">
            View all configured rules and their detection conditions.
          </p>
        </button>
      </section>

      <section
        className="card soc-feature-card"
        style={{ marginTop: 18 }}
      >
        <div>
          <p className="soc-eyebrow">
            ASK THE KNOWLEDGE GRAPH
          </p>

          <h2>GraphRAG security assistant</h2>

          <p className="muted">
            Ask about current alerts, related events, users, controls,
            response procedures or service dependencies. 
          </p>
        </div>

        <button className="btn" onClick={openRagSheet}>
          Ask a security question
        </button>
      </section>

      <section
        className="card"
        style={{ marginTop: 18 }}
      >
        <div className="section-heading">
          <div>
            <h2 style={{ marginBottom: 4 }}>
              Required graph queries
            </h2>

            <p className="muted">
              Run any required Cypher query. Results open in a
              scrollable sheet with a data table; the Cypher text
              stays collapsed until requested.
            </p>
          </div>
        </div>

        <div className="grid soc-query-grid">
          {queries.map((query) => (
            <article
              key={query.id}
              className="soc-query-card"
            >
              <h3>{query.label}</h3>

              <p>{query.description}</p>

              <div className="soc-query-actions">
                <button
                  className="btn secondary"
                  disabled={busy}
                  onClick={() => void runQuery(query)}
                >
                  View results
                </button>

                <button
                  className="btn secondary"
                  disabled={busy}
                  onClick={() => analyzeQuery(query)}
                >
                  Analyze with LLM
                </button>
              </div>
            </article>
          ))}
        </div>
      </section>

      <section
        className="card"
        style={{ marginTop: 18 }}
      >
        <div className="section-heading">
          <div>
            <h2 style={{ marginBottom: 4 }}>
              Recent alerts
            </h2>

            <p className="muted">
              Alert records retrieved from the SOC data store/Neo4j
              graph.
            </p>
          </div>

          <span className="soc-count-pill">
            {filteredAlerts.length} of {alerts.length} shown
          </span>
        </div>

        <div
          className="soc-alert-search"
          style={{
            display: "grid",
            gridTemplateColumns:
              "minmax(220px, 2fr) repeat(3, minmax(140px, 1fr)) auto",
            gap: 10,
            padding: "12px 0",
            alignItems: "end",
          }}
        >
          <label>
            Search alerts

            <input
              className="input"
              type="search"
              value={alertSearch.search}
              onChange={(e) =>
                setAlertSearch((current) => ({
                  ...current,
                  search: e.target.value,
                }))
              }
              placeholder="Search alert ID, rule, service..."
              aria-label="Search alerts"
            />
          </label>

          <label>
            Severity

            <select
              className="input"
              value={alertSearch.severity}
              onChange={(e) =>
                setAlertSearch((current) => ({
                  ...current,
                  severity: e.target.value,
                }))
              }
            >
              <option value="">All severities</option>
              <option value="LOW">Low</option>
              <option value="MEDIUM">Medium</option>
              <option value="HIGH">High</option>
              <option value="CRITICAL">Critical</option>
            </select>
          </label>

          <label>
            Status

            <select
              className="input"
              value={alertSearch.status}
              onChange={(e) =>
                setAlertSearch((current) => ({
                  ...current,
                  status: e.target.value,
                }))
              }
            >
              <option value="">All statuses</option>
              {Array.from(
                new Set(
                  alerts
                    .map((alert) => String(alert.status || "").toUpperCase())
                    .filter(Boolean)
                )
              )
                .sort()
                .map((status) => (
                  <option key={status} value={status}>
                    {status}
                  </option>
                ))}
            </select>
          </label>

          <label>
            Rule

            <select
              className="input"
              value={alertSearch.ruleName}
              onChange={(e) =>
                setAlertSearch((current) => ({
                  ...current,
                  ruleName: e.target.value,
                }))
              }
            >
              <option value="">All rules</option>
              {Array.from(
                new Set(alerts.map((alert) => alert.ruleName).filter(Boolean))
              )
                .sort()
                .map((ruleName) => (
                  <option key={ruleName} value={ruleName}>
                    {ruleName}
                  </option>
                ))}
            </select>
          </label>

          <button
            type="button"
            className="btn secondary"
            onClick={clearAlertFilters}
            disabled={
              !alertSearch.search &&
              !alertSearch.severity &&
              !alertSearch.status &&
              !alertSearch.ruleName
            }
          >
            Clear filters
          </button>
        </div>

        {!filteredAlerts.length ? (
          <p className="soc-empty-state">
            No alerts match your search and selected filters, or no
            alert records are currently available.
          </p>
        ) : (
          <div className="table-scroll">
            <table className="table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Rule</th>
                  <th>Severity</th>
                  <th>Service</th>
                  <th>Status</th>
                  <th>Recommended response</th>
                  <th>Actions</th>
                </tr>
              </thead>

              <tbody>
                {filteredAlerts.map((alert) => (
                  <tr key={alert.alertId}>
                    <td>{formatDate(alert.timestamp)}</td>

                    <td>
                      {alert.ruleName || "—"}
                      <small className="soc-cell-subtext">
                        {alert.alertId}
                      </small>
                      {alert.incidentId && (
                        <small className="soc-cell-subtext">
                          Incident: {alert.incidentId}
                        </small>
                      )}
                      {!!alert.correlatedAlertIds?.length && (
                        <small className="soc-cell-subtext">
                          Correlated alerts: {alert.correlatedAlertIds.length}
                        </small>
                      )}
                    </td>

                    <td>
                      <SeverityBadge
                        severity={alert.severity}
                      />
                    </td>

                    <td>{alert.affectedService || "—"}</td>

                    <td>{alert.status || "—"}</td>

                    <td>
                      {alert.recommendedAction ||
                        alert.description ||
                        "—"}
                    </td>

                    <td>
                      <div className="soc-inline-actions">
                        <button type="button" className="btn secondary" onClick={() => analyzeAlert(alert)} disabled={busy}>
                          Analyze alert
                        </button>
                        {String(alert.status || "").toUpperCase() === "OPEN" && (
                          <button type="button" className="btn secondary" onClick={() => void resolveAlert(alert)} disabled={resolvingAlertId === alert.alertId}>
                            {resolvingAlertId === alert.alertId ? "Resolvingâ€¦" : "Resolve"}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {latestAlert && (
          <p className="soc-footnote">
            Latest alert:{" "}
            <strong>{latestAlert.alertId}</strong>
            {" "}· Use the GraphRAG assistant to investigate this
            record and its connected evidence.
          </p>
        )}
      </section>

      {/* SOC EVENTS AND GENERAL SEARCH */}
      <section
        className="card"
        style={{ marginTop: 18 }}
      >
        <div className="section-heading">
          <div>
            <h2 style={{ marginBottom: 4 }}>
              Recent security and operational events
            </h2>

            <p className="muted">
              Search security and operational events using one search
              field, with optional severity and event type filters.
            </p>
          </div>

          <span className="soc-count-pill">
            {filteredEvents.length} of {events.length} shown
          </span>
        </div>

        {/* General search, severity filter and event type filter */}
        <div
          className="soc-event-search"
          style={{
            display: "grid",
            gridTemplateColumns:
              "minmax(220px, 2fr) repeat(2, minmax(150px, 1fr)) auto",
            gap: 10,
            padding: "12px 0",
            alignItems: "end",
          }}
        >
          <label>
            Search events

            <input
              className="input"
              type="search"
              value={eventSearch.search}
              onChange={(e) =>
                setEventSearch((current) => ({
                  ...current,
                  search: e.target.value,
                }))
              }
              placeholder="Search users, email, IP, service..."
              aria-label="Search security and operational events"
            />
          </label>

          <label>
            Severity

            <select
              className="input"
              value={eventSearch.severity}
              onChange={(e) =>
                setEventSearch((current) => ({
                  ...current,
                  severity: e.target.value,
                }))
              }
            >
              <option value="">All severities</option>
              <option value="LOW">Low</option>
              <option value="MEDIUM">Medium</option>
              <option value="HIGH">High</option>
              <option value="CRITICAL">Critical</option>
            </select>
          </label>

          <label>
            Event type

            <select
              className="input"
              value={eventSearch.eventType}
              onChange={(e) =>
                setEventSearch((current) => ({
                  ...current,
                  eventType: e.target.value,
                }))
              }
            >
              <option value="">All event types</option>

              {Array.from(
                new Set(
                  events
                    .map((event) => event.eventType)
                    .filter(Boolean)
                )
              )
                .sort()
                .map((type) => (
                  <option key={type} value={type}>
                    {type}
                  </option>
                ))}
            </select>
          </label>

          <button
            type="button"
            className="btn secondary"
            onClick={clearEventFilters}
            disabled={
              !eventSearch.search &&
              !eventSearch.severity &&
              !eventSearch.eventType
            }
          >
            Clear filters
          </button>
        </div>

        {!filteredEvents.length ? (
          <p className="soc-empty-state">
            No events match your search and selected filters, or no
            event records are available.
          </p>
        ) : (
          <div className="table-scroll">
            <table className="table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Service</th>
                  <th>Event type</th>
                  <th>Severity</th>
                  <th>User</th>
                  <th>Actions</th>
                  <th>Source IP</th>
                  <th>Endpoint</th>
                  <th>Status</th>
                </tr>
              </thead>

              <tbody>
                {filteredEvents.map((event) => (
                  <tr key={event.eventId}>
                    <td>{formatDate(event.timestamp)}</td>

                    <td>{event.serviceName || "—"}</td>

                    <td>
                      {event.eventType || "—"}
                      <small className="soc-cell-subtext">
                        {event.eventId}
                      </small>
                    </td>

                    <td>
                      <SeverityBadge
                        severity={event.severity}
                      />
                    </td>

                    <td>
                      {event.userEmail ||
                        (event.source === "health-monitor"
                          ? "Health monitor"
                          : event.userId || "Not identified")}
                    </td>

                    <td>
                      <div className="soc-inline-actions">
                        <button type="button" className="btn secondary" onClick={() => analyzeEvent(event)} disabled={busy}>
                          Analyze event
                        </button>
                      </div>
                    </td>

                    <td>{event.sourceIp || "—"}</td>

                    <td>{event.endpoint || "—"}</td>

                    <td>{event.statusCode ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="soc-table-footer">
          <span className="muted">
            Refresh to fetch the latest stored events and alerts.
          </span>

          <button
            className="btn secondary"
            onClick={() => void load(true)}
            disabled={refreshing || busy}
          >
            {refreshing
              ? "Refreshing…"
              : "Refresh records"}
          </button>
        </div>
      </section>

      {/* SCROLLABLE GRAPHRAG AND GRAPH QUERY SHEET */}
      {sheet && (
        <div
          className="soc-sheet-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (
              event.target === event.currentTarget &&
              !busy
            ) {
              setSheet(null);
            }
          }}
        >
          <aside
            className="soc-sheet"
            role="dialog"
            aria-modal="true"
            aria-labelledby="soc-sheet-title"
          >
            <header className="soc-sheet-header">
              <div>
                <p className="soc-eyebrow">
                  NEO4J KNOWLEDGE GRAPH
                </p>

                <h2 id="soc-sheet-title">
                  {isRagSheet
                    ? "GraphRAG security assistant"
                    : isDetectionRulesSheet
                      ? "Detection rules"
                      : sheet.kind === "query"
                        ? sheet.query.label
                        : "Graph query results"}
                </h2>

                <p className="muted">
                  {isRagSheet
                    ? "Ask a question and inspect the exact graph evidence used to answer it."
                    : isDetectionRulesSheet
                      ? "All detection rules currently evaluated by the SOC engine, including their triggers and recommended responses."
                      : sheet.kind === "query"
                        ? sheet.query.description
                        : "Database query results"}
                </p>
              </div>

              <button
                type="button"
                className="soc-sheet-close"
                onClick={() => setSheet(null)}
                disabled={busy}
                aria-label="Close panel"
              >
                ×
              </button>
            </header>

            <div className="soc-sheet-body">
              {sheetError && (
                <div
                  className="alert alert-error"
                  role="alert"
                >
                  {sheetError}
                </div>
              )}

              {isDetectionRulesSheet && (
                <>
                  <div className="soc-query-result-summary">
                    <span className="soc-count-pill">
                      {detectionRules.length} configured rule(s)
                    </span>

                    <span className="muted">
                      Source: SOC detection engine
                    </span>
                  </div>

                  <div className="soc-rule-list">
                    {detectionRules.map((rule) => (
                      <article className="soc-rule-card" key={rule.id}>
                        <div className="soc-section-title-row">
                          <div>
                            <p className="soc-rule-number">
                              Rule {rule.ruleNumber}
                            </p>
                            <h3>{rule.name}</h3>
                          </div>

                          <SeverityBadge severity={rule.severity} />
                        </div>

                        <dl className="soc-detail-list">
                          <dt>Purpose</dt>
                          <dd>{rule.purpose}</dd>

                          <dt>Input events</dt>
                          <dd>{rule.inputEvents}</dd>

                          <dt>Detection condition</dt>
                          <dd>{rule.condition}</dd>

                          <dt>Generated alert</dt>
                          <dd>{rule.generatedAlert}</dd>

                          <dt>Recommended response</dt>
                          <dd>{rule.recommendedResponse}</dd>
                        </dl>
                      </article>
                    ))}
                  </div>
                </>
              )}

              {isRagSheet && (
                <>
                  <form
                    onSubmit={askQuestion}
                    className="soc-rag-form"
                  >
                    <label htmlFor="soc-question-sheet">
                      Ask a question about the records in Neo4j
                    </label>

                    <textarea
                      id="soc-question-sheet"
                      className="input"
                      rows={4}
                      value={question}
                      onChange={(event) =>
                        setQuestion(event.target.value)
                      }
                      placeholder="For example: Why was this alert created and what should be done?"
                    />

                    <div className="soc-quick-questions">
                      <span className="muted">
                        Suggested questions
                      </span>

                      {QUICK_QUESTIONS.map((sample) => (
                        <button
                          type="button"
                          key={sample}
                          className="soc-question-chip"
                          onClick={() => setQuestion(sample)}
                        >
                          {sample}
                        </button>
                      ))}
                    </div>

                    <button
                      className="btn"
                      type="submit"
                      disabled={busy || !question.trim()}
                    >
                      {busy
                        ? typingAnswer
                          ? "Writing the grounded answer…"
                          : "Retrieving graph evidence and thinking…"
                        : "Ask using graph evidence"}
                    </button>
                  </form>

                  {busy && (
                    <p
                      className="soc-loading"
                      role="status"
                    >
                      {typingAnswer
                        ? "Writing the answer from the retrieved graph evidence…"
                        : "Querying Neo4j and preparing the answer…"}
                    </p>
                  )}

                  {answer && (
                    <div className="soc-answer-stack">
                      <section className="soc-answer-card">
                        <div className="soc-section-title-row">
                          <h3>Generated answer</h3>

                          <span className="soc-count-pill">
                            {answer.evidence?.rowCount ??
                              answer.evidence?.retrievedRows?.length ??
                              0}{" "}
                            retrieved row(s)
                          </span>
                        </div>

                        <p className="soc-answer-text">
                          {displayedAnswer}
                        </p>
                      </section>

                      <section className="soc-evidence-card">
                        <div className="soc-section-title-row">
                          <h3>Retrieval details</h3>

                          <button
                            type="button"
                            className="btn secondary"
                            onClick={() =>
                              window.open(
                                "http://localhost:7474/browser/",
                                "_blank",
                                "noopener,noreferrer"
                              )
                            }
                          >
                            Open Neo4j Browser
                          </button>
                        </div>

                        <dl className="soc-detail-list">
                          <dt>Data source</dt>
                          <dd>
                            {answer.evidence?.source ||
                              "Neo4j knowledge graph"}
                          </dd>

                          <dt>Selected query</dt>
                          <dd>{answer.queryUsed}</dd>

                          {answer.investigationTarget &&
                            Object.values(answer.investigationTarget).some(Boolean) && (
                              <>
                                <dt>Requested investigation target</dt>
                                <dd>
                                  {Object.entries(answer.investigationTarget)
                                    .filter(([, value]) => value)
                                    .map(([key, value]) => `${key}: ${value}`)
                                    .join(", ")}
                                </dd>
                              </>
                            )}

                          <dt>Retrieval method</dt>
                          <dd>{answer.retrievalMethod}</dd>

                          <dt>Retrieval explanation</dt>
                          <dd>
                            {answer.evidence?.retrievalExplanation ||
                              "Evidence retrieved using the selected Cypher query."}
                          </dd>

                          <dt>Evidence note</dt>
                          <dd>
                            {answer.evidence?.confidence ||
                              "No additional confidence explanation was returned."}
                          </dd>
                        </dl>

                        {answer.evidence?.structuredEvidence && (
                          <>
                            <h3 style={{ marginTop: 18 }}>
                              Retrieved graph evidence summary
                            </h3>
                            <pre className="soc-json-view">
                              {JSON.stringify(
                                answer.evidence.structuredEvidence,
                                null,
                                2
                              )}
                            </pre>
                          </>
                        )}
                      </section>

                      <section className="soc-evidence-card">
                        <h3>
                          Retrieved graph nodes{" "}
                          <span className="soc-count-pill">
                            {answer.evidence?.retrievedNodes?.length ||
                              0}
                          </span>
                        </h3>

                        {answer.evidence?.retrievedNodes?.length ? (
                          <div className="soc-node-grid">
                            {answer.evidence.retrievedNodes
                              .slice(0, 40)
                              .map((node, index) => (
                                <article
                                  className="soc-node-card"
                                  key={`${node.label}:${node.id}:${index}`}
                                >
                                  <span className="soc-node-label">
                                    {node.label}
                                  </span>

                                  <strong>{node.id}</strong>

                                  {Object.entries(
                                    node.properties || {}
                                  )
                                    .filter(
                                      ([, value]) =>
                                        value !== null &&
                                        value !== undefined &&
                                        value !== ""
                                    )
                                    .slice(0, 4)
                                    .map(([key, value]) => (
                                      <small key={key}>
                                        <b>{key}:</b>{" "}
                                        {formatValue(value, 90)}
                                      </small>
                                    ))}
                                </article>
                              ))}
                          </div>
                        ) : (
                          <p className="soc-empty-state">
                            No nodes were returned. Check whether
                            the selected query matched any data.
                          </p>
                        )}

                        {(answer.evidence?.retrievedNodes?.length ||
                          0) > 40 && (
                          <p className="muted">
                            Showing the first 40 nodes. The
                            returned-row count remains available
                            above.
                          </p>
                        )}
                      </section>

                      <section className="soc-evidence-card">
                        <h3>
                          Retrieved relationships{" "}
                          <span className="soc-count-pill">
                            {answer.evidence?.retrievedRelationships
                              ?.length || 0}
                          </span>
                        </h3>

                        {answer.evidence?.retrievedRelationships
                          ?.length ? (
                          <div className="soc-relationship-list">
                            {answer.evidence.retrievedRelationships
                              .slice(0, 60)
                              .map((rel, index) => (
                                <div
                                  className="soc-relationship-row"
                                  key={`${rel.from.label}:${rel.from.id}:${rel.type}:${rel.to.label}:${rel.to.id}:${index}`}
                                >
                                  <span>
                                    <small>
                                      {rel.from.label}
                                    </small>
                                    <strong>{rel.from.id}</strong>
                                  </span>

                                  <span className="soc-rel-type">
                                    {rel.type}
                                  </span>

                                  <span>
                                    <small>{rel.to.label}</small>
                                    <strong>{rel.to.id}</strong>
                                  </span>
                                </div>
                              ))}
                          </div>
                        ) : (
                          <p className="soc-empty-state">
                            No relationship details were
                            reconstructed from the returned query
                            rows.
                          </p>
                        )}

                        {(answer.evidence?.retrievedRelationships
                          ?.length || 0) > 60 && (
                          <p className="muted">
                            Showing the first 60 relationships.
                          </p>
                        )}
                      </section>

                      <section className="soc-evidence-card">
                        <h3>
                          Source documents and procedures
                        </h3>

                        {answer.evidence?.sourceDocuments?.length ? (
                          <ul className="soc-source-docs">
                            {answer.evidence.sourceDocuments.map(
                              (doc) => (
                                <li key={doc.name}>
                                  <strong>{doc.name}</strong>
                                  <small>
                                    {doc.retrievedFrom ||
                                      "Retrieved through a graph relationship"}
                                  </small>
                                </li>
                              )
                            )}
                          </ul>
                        ) : (
                          <p className="soc-empty-state">
                            No source documents were connected to
                            this retrieval result.
                          </p>
                        )}
                      </section>

                      <section className="soc-evidence-card">
                        <div className="soc-section-title-row">
                          <h3>Evidence rows</h3>

                          <button
                            type="button"
                            className="btn secondary"
                            onClick={() =>
                              setShowRetrievedRows((visible) => !visible)
                            }
                          >
                            {showRetrievedRows
                              ? "Hide retrieved rows"
                              : "Show retrieved rows"}
                          </button>
                        </div>

                        {showRetrievedRows && (
                          <>
                            <div
                              className="soc-section-title-row"
                              style={{ marginTop: 12, marginBottom: 12 }}
                            >
                              <span className="muted">
                                Display format
                              </span>

                              <button
                                type="button"
                                className="btn secondary"
                                onClick={() =>
                                  setShowRetrievedRowsJson((json) => !json)
                                }
                              >
                                {showRetrievedRowsJson
                                  ? "View as table"
                                  : "View as JSON"}
                              </button>
                            </div>

                            {showRetrievedRowsJson ? (
                              <pre className="soc-json-view">
                                {JSON.stringify(
                                  answer.evidence?.retrievedRows || [],
                                  null,
                                  2
                                )}
                              </pre>
                            ) : (
                              <DataSheet
                                rows={
                                  answer.evidence?.retrievedRows || []
                                }
                                emptyMessage="No matching rows were returned by Neo4j."
                              />
                            )}
                          </>
                        )}
                      </section>

                      <details className="soc-cypher-details">
                        <summary>
                          View Cypher used for retrieval
                        </summary>
                        <p className="muted">
                          This copyable query contains the requested alert or event ID.
                        </p>
                        <pre>{answer.cypher}</pre>
                        {answer.parameterizedCypher && (
                          <details>
                            <summary>View parameterized execution query</summary>
                            <pre>{answer.parameterizedCypher}</pre>
                          </details>
                        )}
                        {answer.queryParameters && (
                          <>
                            <p className="muted">
                              Parameters bound for this investigation:
                            </p>
                            <pre>{JSON.stringify(answer.queryParameters, null, 2)}</pre>
                          </>
                        )}
                      </details>

                      {answer.browserCypher && (
                        <details className="soc-cypher-details">
                          <summary>
                            View Cypher for Neo4j Browser graph
                          </summary>
                          <p className="muted">
                            Copy this query into Neo4j Browser to view the
                            exact returned paths as a native Neo4j graph.
                          </p>
                          <pre>{answer.browserCypher}</pre>
                        </details>
                      )}
                    </div>
                  )}
                </>
              )}

              {sheet.kind === "query" && (
                <>
                  {busy && (
                    <p
                      className="soc-loading"
                      role="status"
                    >
                      Running the selected graph query…
                    </p>
                  )}

                  {queryResult && !busy && (
                    <>
                      <div className="soc-query-result-summary">
                        <span className="soc-count-pill">
                          {queryResult.rows?.length || 0} row(s)
                          returned
                        </span>

                        <span className="muted">
                          Source: Neo4j
                        </span>
                      </div>

                      {queryResult.retrievedRelationships?.length ? (
                        <section className="soc-evidence-card">
                          <h3>Retrieved graph evidence</h3>
                          <pre className="soc-json-view">
                            {JSON.stringify(
                              {
                                dependencyPath:
                                  queryResult.rows?.[0]?.dependencyPath || [],
                                dependencyPaths: (queryResult.rows || [])
                                  .map((row) => row.dependencyPath)
                                  .filter(Array.isArray),
                                retrievedRelationships:
                                  queryResult.retrievedRelationships,
                              },
                              null,
                              2
                            )}
                          </pre>
                        </section>
                      ) : null}

                      <DataSheet
                        rows={queryResult.rows || []}
                        emptyMessage="The query ran successfully but returned no matching rows in Neo4j."
                      />

                      <details className="soc-cypher-details">
                        <summary>View Cypher query</summary>
                        <pre>{queryResult.cypher}</pre>
                      </details>
                    </>
                  )}
                </>
              )}
            </div>

            <footer className="soc-sheet-footer">
              <span className="muted">
                Escape or use Close to return to the SOC console.
              </span>

              <button
                className="btn secondary"
                onClick={() => setSheet(null)}
                disabled={busy}
              >
                Close
              </button>
            </footer>
          </aside>
        </div>
      )}
    </main>
  );
}
