'use strict';

function findQuery(queryCatalog, id) {
  return queryCatalog.find((query) => query.id === id) || null;
}

/** Map plain-language questions to a narrow, predefined Cypher retrieval. */
function selectGraphQuery(question, queryCatalog) {
  const q = String(question || '').toLowerCase();
  if (/\bevent\s+evt-[a-z0-9-]+|investigate (the )?event/.test(q)) {
    return findQuery(queryCatalog, 'event-investigation')
      || findQuery(queryCatalog, 'alert-investigation')
      || findQuery(queryCatalog, 'alerts-by-service');
  }
  if (/\balert\s+alert-[a-z0-9-]+|investigate (the )?alert/.test(q)) {
    return findQuery(queryCatalog, 'alert-investigation')
      || findQuery(queryCatalog, 'alerts-by-service');
  }
  if (/dependenc|depends on|dependency path|downstream|impact|if .*fail|service fail/.test(q)) {
    return findQuery(queryCatalog, 'dependency-impact') || findQuery(queryCatalog, 'alerts-by-service');
  }
  if (/control|mitigat|protect|prevent|security measure|response procedure/.test(q)) {
    return findQuery(queryCatalog, 'controls-for-alerts') || findQuery(queryCatalog, 'alerts-by-service');
  }
  if (/\busers?\b|failed login|login attempts|who .*linked|which user/.test(q)) {
    return findQuery(queryCatalog, 'high-alert-users') || findQuery(queryCatalog, 'alerts-by-service');
  }
  if (/threats?.*(service|services)|service.*threat|which threats/.test(q)) {
    return findQuery(queryCatalog, 'threats-by-service') || findQuery(queryCatalog, 'alerts-by-service');
  }
  if (/\bevent\b|failed login|unauthorised access|service failure/.test(q)) {
    return findQuery(queryCatalog, 'event-investigation')
      || findQuery(queryCatalog, 'alert-investigation')
      || findQuery(queryCatalog, 'alerts-by-service');
  }
  if (/why|created|what happened|alert|incident|what should|respond|recommended action/.test(q)) {
    return findQuery(queryCatalog, 'alert-investigation')
      || findQuery(queryCatalog, 'alerts-by-service');
  }
  return findQuery(queryCatalog, 'alert-investigation')
    || findQuery(queryCatalog, 'alerts-by-service')
    || null;
}

function buildGraphEvidence(selected, rows) {
  const nodes = new Map();
  const relationships = new Map();
  const sourceDocuments = new Map();
  const addNode = (label, idValue, properties = {}) => {
    if (idValue === null || idValue === undefined || idValue === '') return;
    const key = `${label}:${String(idValue)}`;
    const existing = nodes.get(key);
    nodes.set(key, { label, id: String(idValue), properties: { ...(existing?.properties || {}), ...properties } });
  };
  const addRelationship = (fromLabel, fromId, type, toLabel, toId) => {
    if (!fromId || !toId) return;
    const key = `${fromLabel}:${fromId}-${type}->${toLabel}:${toId}`;
    relationships.set(key, { from: { label: fromLabel, id: String(fromId) }, type, to: { label: toLabel, id: String(toId) } });
  };

  for (const row of rows) {
    const alertId = row.alertId;
    if (row.eventId) {
      addNode('Event', row.eventId, {
        timestamp: row.timestamp, eventType: row.eventType, severity: row.severity,
        statusCode: row.statusCode, userId: row.userId, sourceIp: row.sourceIp,
        endpoint: row.endpoint, message: row.message,
      });
      if (row.service) {
        addNode('Service', row.service);
        addRelationship('Event', row.eventId, 'GENERATED_BY', 'Service', row.service);
      }
      if (row.endpoint) {
        addNode('Endpoint', row.endpoint, { path: row.endpoint });
        addRelationship('Event', row.eventId, 'TARGETED', 'Endpoint', row.endpoint);
      }
    }
    if (alertId) addNode('Alert', alertId, {
      timestamp: row.timestamp, ruleName: row.ruleName, severity: row.severity,
      status: row.status, description: row.description, recommendedAction: row.recommendedAction,
    });
    if (row.service) {
      addNode('Service', row.service);
      addRelationship('Alert', alertId, 'AFFECTS', 'Service', row.service);
    }
    if (row.threat) {
      addNode('Threat', row.threat);
      addRelationship('Alert', alertId, 'INDICATES', 'Threat', row.threat);
      if (row.eventId) addRelationship('Event', row.eventId, 'INDICATES', 'Threat', row.threat);
    }
    if (row.eventId && alertId) addRelationship('Event', row.eventId, 'CREATED_ALERT', 'Alert', alertId);
    if (row.userId) {
      addNode('User', row.userId);
      addRelationship('User', row.userId, 'ASSOCIATED_WITH', 'Alert', alertId);
    }

    const detailedEvents = Array.isArray(row.relatedEventRecords) ? row.relatedEventRecords : [];
    const detailedById = new Map(detailedEvents.filter((event) => event?.eventId).map((event) => [String(event.eventId), event]));
    const eventIds = Array.isArray(row.eventIds) ? row.eventIds : [];
    for (const eventId of eventIds) {
      addNode('Event', eventId, detailedById.get(String(eventId)) || {});
      addRelationship('Event', eventId, 'CREATED_ALERT', 'Alert', alertId);
      const event = detailedById.get(String(eventId));
      if (event?.userId) {
        addNode('User', event.userId);
        addRelationship('User', event.userId, 'TRIGGERED', 'Event', eventId);
      }
      if (event?.serviceName) {
        addNode('Service', event.serviceName);
        addRelationship('Event', eventId, 'GENERATED_BY', 'Service', event.serviceName);
      }
      if (event?.endpoint) {
        addNode('Endpoint', event.endpoint, { path: event.endpoint });
        addRelationship('Event', eventId, 'TARGETED', 'Endpoint', event.endpoint);
      }
    }
    for (const control of (Array.isArray(row.controls) ? row.controls : [])) {
      addNode('Control', control);
      addRelationship('Control', control, 'MITIGATES', 'Threat', row.threat);
    }
    for (const document of (Array.isArray(row.documents) ? row.documents : [])) {
      addNode('Document', document);
      addRelationship('Document', document, 'SUPPORTS_RESPONSE_TO', 'Threat', row.threat);
      sourceDocuments.set(document, { name: document, retrievedFrom: 'Neo4j graph relationship to the retrieved threat' });
    }
    const path = Array.isArray(row.dependencyPath) ? row.dependencyPath : [];
    for (let index = 0; index < path.length; index += 1) {
      addNode('Service', path[index]);
      if (index + 1 < path.length) addRelationship('Service', path[index], 'DEPENDS_ON', 'Service', path[index + 1]);
    }
  }

  const relationshipTypes = [...new Set([...relationships.values()].map((relationship) => relationship.type))];
  const dependencyPaths = [...new Map(rows
    .filter((row) => Array.isArray(row.dependencyPath) && row.dependencyPath.length > 1)
    .map((row) => [JSON.stringify(row.dependencyPath), row.dependencyPath.map(String)])
  ).values()];
  const firstAlert = rows.find((row) => row.alertId);
  const firstEvent = rows.find((row) => row.eventId);
  const structuredEvidence = { retrievedRelationships: relationshipTypes };
  if (dependencyPaths.length) {
    structuredEvidence.dependencyPath = dependencyPaths[0];
    if (dependencyPaths.length > 1) structuredEvidence.dependencyPaths = dependencyPaths;
  }
  if (firstEvent && selected.id === 'event-investigation') {
    Object.assign(structuredEvidence, {
      eventId: firstEvent.eventId,
      eventType: firstEvent.eventType,
      severity: firstEvent.severity,
      service: firstEvent.service,
      endpoint: firstEvent.endpoint,
      statusCode: firstEvent.statusCode,
      alertId: firstEvent.alertId,
      threat: firstEvent.threat,
      controls: Array.isArray(firstEvent.controls) ? firstEvent.controls : [],
    });
  } else if (firstAlert) {
    Object.assign(structuredEvidence, {
      alertId: firstAlert.alertId,
      rule: firstAlert.ruleName,
      description: firstAlert.description,
      severity: firstAlert.severity,
      service: firstAlert.service,
      threat: firstAlert.threat,
      events: Array.isArray(firstAlert.eventIds) ? firstAlert.eventIds : [],
      endpoints: [...new Set(rows.map((row) => row.endpoint).filter(Boolean))],
      controls: Array.isArray(firstAlert.controls) ? firstAlert.controls : [],
      procedures: Array.isArray(firstAlert.documents) ? firstAlert.documents : [],
    });
  } else if (firstEvent) {
    Object.assign(structuredEvidence, {
      eventId: firstEvent.eventId,
      eventType: firstEvent.eventType,
      severity: firstEvent.severity,
      service: firstEvent.service,
      endpoint: firstEvent.endpoint,
      statusCode: firstEvent.statusCode,
      alertId: firstEvent.alertId,
      threat: firstEvent.threat,
      controls: Array.isArray(firstEvent.controls) ? firstEvent.controls : [],
    });
  }

  return {
    retrievedNodes: [...nodes.values()],
    retrievedRelationships: [...relationships.values()],
    structuredEvidence,
    sourceDocuments: [...sourceDocuments.values()],
    rowCount: rows.length,
    source: 'Neo4j knowledge graph',
    confidence: rows.length
      ? 'Evidence was returned by the selected Cypher query. The answer below is constructed from those database rows; no unsupported LLM completion is used.'
      : 'No matching graph records were retrieved, so the system cannot support an evidence-based answer for this question.',
    retrievalExplanation: `Question mapped to the predefined query “${selected.label}”. Nodes, relationships and source documents shown below are derived from the returned Neo4j records.`,
  };
}

function answerFromGraph(question, rows) {
  const q = String(question || '').toLowerCase();
  if (!Array.isArray(rows) || rows.length === 0) {
    return 'No matching evidence or records were returned by Neo4j for this question. The system has not invented an answer. Try asking about the latest alert, controls linked to threats, users associated with high-severity alerts, or service dependency paths.';
  }

  const isExplicitAlertQuestion = /\balert\s+alert-[a-z0-9-]+|investigate (the )?alert/.test(q);
  const isExplicitEventQuestion = /\bevent\s+(?:evt-|[a-z0-9][a-z0-9-]*\s)|investigate (the )?event/.test(q);
  const isDependencyQuestion = !isExplicitAlertQuestion && !isExplicitEventQuestion
    && /service-dependency-impact|dependency impact|dependenc|depends on|dependency path|downstream|if .*fail|service fail/.test(q);

  if (!isDependencyQuestion && /threats-by-service|threats linked to services|analyze the neo4j results/.test(q) && /threat/.test(q)) {
    const mappings = [...new Set(rows
      .map((row) => row.threat && row.service ? `${row.threat} → ${row.service}` : '')
      .filter(Boolean))];
    const threats = [...new Set(rows.map((row) => row.threat).filter(Boolean))];
    const services = [...new Set(rows.map((row) => row.service).filter(Boolean))];
    const alertIds = [...new Set(rows.map((row) => row.alertId).filter(Boolean))];
    const eventIds = [...new Set(rows.flatMap((row) => Array.isArray(row.eventIds) ? row.eventIds : []).filter(Boolean))];
    const controlsByThreat = new Map();
    const documents = [...new Set(rows.flatMap((row) => Array.isArray(row.documents) ? row.documents : []).filter(Boolean))];
    for (const row of rows) {
      if (!row.threat) continue;
      if (!controlsByThreat.has(row.threat)) controlsByThreat.set(row.threat, new Set());
      for (const control of (Array.isArray(row.controls) ? row.controls : [])) {
        if (control) controlsByThreat.get(row.threat).add(control);
      }
    }
    const controlSummary = [...controlsByThreat.entries()]
      .map(([threat, controls]) => `${threat}: ${[...controls].join(', ') || 'no controls returned'}`)
      .join('; ');
    const lines = [
      `Neo4j returned ${rows.length} rows representing ${mappings.length} unique threat-to-service relationship(s).`,
      `Threats identified: ${threats.join(', ') || 'none named'}. Affected services: ${services.join(', ') || 'none named'}.`,
      mappings.length ? `Observed relationships: ${mappings.join('; ')}.` : 'No threat-to-service relationship was present in the returned rows.',
      `Traceability: the relationships are connected through ${alertIds.length} alert(s) and ${eventIds.length} related event(s) in the graph. Review the alert IDs and event IDs in the evidence rows to identify the individual incidents behind each mapping.`,
      `Mitigation evidence: ${controlSummary || 'no Control–MITIGATES–Threat rows were returned for these relationships.'}`,
    ];
    if (documents.length) lines.push(`Supporting response material linked in Neo4j: ${documents.join(', ')}.`);
    lines.push('Recommended checks: prioritise services linked to high-severity or repeated alerts, review the triggering events and affected endpoints, and apply the controls linked to each threat. This result shows graph relationships; it does not by itself prove that every listed service is currently failing.');
    return lines.join('\n\n');
  }

  if (isDependencyQuestion) {
    const pathArrays = rows
      .map((row) => Array.isArray(row.dependencyPath) ? row.dependencyPath.filter(Boolean).map(String) : [])
      .filter((path) => path.length > 1);
    const pathKeys = new Set();
    const paths = pathArrays.filter((path) => {
      const key = path.join(' -> ');
      if (pathKeys.has(key)) return false;
      pathKeys.add(key);
      return true;
    });
    if (!paths.length) return 'Neo4j returned no dependency paths for this question. The graph may not contain the service dependency relationships needed to assess impact.';

    const sourceService = paths[0][0];
    const directServices = [...new Set(paths.map((path) => path[1]).filter(Boolean))];
    const indirectServices = [...new Set(paths.flatMap((path) => path.slice(2)).filter(Boolean))];
    const renderedPaths = paths.map((path) => path.join(' -> '));
    return [
      `What the graph shows:\nNeo4j returned ${rows.length} evidence row(s) containing ${paths.length} unique dependency path(s) from ${sourceService}. Directly dependent services are ${directServices.join(', ') || 'not named'}. Services appearing further along a path, and therefore potentially indirectly affected, are ${indirectServices.join(', ') || 'not named'}.`,
      `Likely operational impact:\nIf ${sourceService} becomes unavailable or cannot route requests, its direct dependants may fail to receive requests or may return errors. Indirect dependants may then experience secondary failures, increased latency, incomplete workflows, or unavailable functionality. The returned paths support dependency impact, but they do not prove that an outage is currently happening.`,
      `Likely cause:\nThe likely operational cause would be a loss of ${sourceService} health, routing, connectivity, or capacity. The dependency rows alone cannot distinguish a process failure, configuration change, network problem, deployment issue, or overload, so this remains a hypothesis until service logs and health checks confirm it.`,
      `What the graph does not prove:\nThese rows do not by themselves prove a vulnerability, compromise, data loss, root cause, or security incident. They show how the services are connected in Neo4j.`,
      `What to check next:\n1. Check ${sourceService} health, error rates, logs, recent deployments and configuration changes.\n2. Check connectivity and health for each direct dependent service.\n3. Review downstream request failures, latency and queue/backlog signals to find secondary impact.\n4. Correlate any matching alerts and events before deciding whether to contain, fail over or escalate.`,
      `Evidence paths returned by Neo4j: ${renderedPaths.join('; ')}.`,
    ].join('\n\n');
  }

  if (isDependencyQuestion) {
    const paths = [...new Set(rows
      .map((row) => Array.isArray(row.dependencyPath) ? row.dependencyPath.join(' → ') : '')
      .filter(Boolean))];
    return paths.length
      ? `Neo4j contains these service dependency paths: ${paths.join('; ')}. These paths show the relationships modelled between the API Gateway and the listed services. A failure can affect operations along related dependency paths; confirm each affected component's current health before deciding the incident scope.`
      : 'Neo4j returned no dependency paths for the API Gateway. The graph may not contain the service dependency relationships needed to assess impact.';
  }

  if (/\bevent\b|failed login|unauthorised access|service failure/.test(q)) {
    const event = rows.find((row) => row.eventId);
    if (!event) return 'Neo4j returned no matching event record for this question.';
    const alertIds = [...new Set(rows.map((row) => row.alertId).filter(Boolean))];
    const threats = [...new Set(rows.map((row) => row.threat).filter(Boolean))];
    const controls = [...new Set(rows.flatMap((row) => Array.isArray(row.controls) ? row.controls : []).filter(Boolean))];
    const facts = `Event ${event.eventId} is a ${event.severity || 'unrecorded-severity'} ${event.eventType || 'operational'} event on ${event.service || 'an unknown service'}${event.endpoint ? ` at ${event.endpoint}` : ''}${event.statusCode ? `, returning HTTP ${event.statusCode}` : ''}. ${event.message ? `The recorded message was: ${event.message}` : 'No event message was stored in the retrieved row.'}`;
    const relevance = [
      event.statusCode && Number(event.statusCode) >= 400
        ? `The HTTP ${event.statusCode} result shows that the request was rejected or failed, so this is security-relevant as a possible access, authentication, or service-health signal.`
        : event.statusCode && Number(event.statusCode) >= 200 && Number(event.statusCode) < 300 && !alertIds.length && !threats.length
          ? `The HTTP ${event.statusCode} result shows that the request completed successfully. The retrieved row does not establish a specific security finding because no linked alert or threat was returned.`
        : `The event is security-relevant because it was collected as ${event.eventType || 'a monitored operational event'} and is traceable in the graph.`,
      event.userId || event.sourceIp
        ? `Actor/source context: ${event.userId || 'user not recorded'}${event.sourceIp ? ` from ${event.sourceIp}` : ''}.`
        : 'No user or source IP was recorded for this event.',
    ].join(' ');
    const likelyCause = event.statusCode && Number(event.statusCode) === 401
      ? 'A likely cause is rejected authentication, such as an incorrect, expired or invalid credential. The row does not prove whether this was user error, a misconfigured client or an attack.'
      : event.statusCode && Number(event.statusCode) === 403
        ? 'A likely cause is an authorization or policy decision that denied the request. The row does not prove whether the denial was expected or malicious.'
        : event.eventType && /failed.?login|authentication/i.test(event.eventType)
          ? 'A likely cause is an unsuccessful authentication attempt; repeated occurrences could indicate password guessing or credential misuse, but this single row does not prove attacker intent.'
          : event.eventType && /failure|error/i.test(event.eventType)
            ? 'A likely cause is an application, dependency or configuration failure. Confirm the root cause in service logs because this event row alone is not enough to distinguish them.'
            : 'The graph identifies the event and its recorded context, but it does not provide enough evidence to establish a single root cause.';
    const links = `Neo4j links this event to ${alertIds.length ? `alert(s) ${alertIds.join(', ')}` : 'no alert returned in this retrieval'}${threats.length ? ` and threat(s) ${threats.join(', ')}` : ''}.`;
    const response = controls.length
      ? `Relevant controls returned by Neo4j are ${controls.join(', ')}.`
      : 'No mitigation controls were returned for this event; review the linked alert and threat relationships in the evidence panel.';
    return [
      `What happened:\n${facts}`,
      `Likely cause:\n${likelyCause}`,
      `Why it matters:\n${relevance} ${links}`,
      `What to check next:\n1. Review the surrounding events and the linked alert history for repetition or escalation.\n2. Verify the user, source IP, endpoint and permission decision against application and access logs.\n3. Apply the relevant response controls. ${response}\n4. Escalate or contain the activity if the same actor continues or the activity is not authorised.`,
      'This interpretation is limited to the records retrieved from Neo4j; it does not claim that containment or remediation has already been performed.',
    ].join('\n\n');
  }

  if (/control|mitigat|protect|prevent|security measure|response procedure/.test(q)) {
    const controlsByThreat = new Map();
    for (const row of rows) {
      const threat = row.threat || 'Threat not named';
      const controls = Array.isArray(row.controls) ? row.controls.filter(Boolean) : [];
      if (!controlsByThreat.has(threat)) controlsByThreat.set(threat, new Set());
      for (const control of controls) controlsByThreat.get(threat).add(control);
    }
    const controlGroups = [...controlsByThreat.entries()]
      .filter(([, controls]) => controls.size)
      .map(([threat, controls]) => `${threat}: ${[...controls].join(', ')}`);
    const services = [...new Set(rows.flatMap((row) => [row.service, ...(Array.isArray(row.services) ? row.services : [])]).filter(Boolean))];
    const documents = [...new Set(rows.flatMap((row) => Array.isArray(row.documents) ? row.documents : []).filter(Boolean))];
    if (!controlGroups.length) return 'The graph query did not return any Control–MITIGATES–Threat evidence for this question. Check whether controls are linked to the relevant threat in Neo4j.';
    return `Neo4j records these control-to-threat relationships: ${controlGroups.join('; ')}.${services.length ? ` Related service(s): ${services.join(', ')}.` : ''}${documents.length ? ` Supporting procedure/document(s): ${documents.join(', ')}.` : ''} Apply the controls relevant to the threat being investigated; the graph may list mitigation knowledge even when no live alert exists.`;
  }

  if (/\busers?\b|failed login|login attempts|who .*linked|which user/.test(q)) {
    const records = rows.filter((row) => row.userId || row.alertId);
    if (!records.length) return 'The graph did not return a user associated with a high-severity alert. This is a statement about the records retrieved, not proof that no user was involved.';
    const summary = records.slice(0, 8).map((row) => `${row.userId || 'User not linked'} — ${row.alertId || 'alert not identified'}${row.ruleName ? ` (${row.ruleName})` : ''}${row.service ? `, service: ${row.service}` : ''}`).join('; ');
    return `Neo4j returned ${records.length} user/alert record(s). Retrieved associations: ${summary}. Review the linked event IDs in the evidence panel to trace these records back to the source events.`;
  }

  if (/threats?.*(service|services)|service.*threat|which threats/.test(q)) {
    const matches = [...new Set(rows.map((row) => `${row.threat || 'Threat not linked'} → ${row.service || 'service not linked'}`).filter(Boolean))];
    return matches.length ? `The graph links these threats to services through alerts: ${matches.join('; ')}. See the evidence panel for the alert IDs, associated events and controls returned by Neo4j.` : 'No threat-to-service evidence was returned by Neo4j for this question.';
  }

  if (/why|created|what happened|alert|incident|what should|respond|recommended action/.test(q)) {
    const alert = rows.find((row) => row.alertId || row.description || row.recommendedAction);
    if (!alert) return 'The graph returned records, but none contained an alert description or recommended response. The evidence panel shows the records that were retrieved.';
    const sentences = [];
    const rule = alert.ruleName || 'The configured detection rule';
    const description = alert.description || 'The graph returned an alert but did not store a description.';
    const relatedEvents = Array.isArray(alert.relatedEventRecords) ? alert.relatedEventRecords : [];
    const firstEvent = relatedEvents.find((event) => event && (event.eventId || event.message || event.statusCode)) || null;
    const likelyCause = /failed login|credential|password/i.test(rule) || /failed login|credential|password/i.test(description)
      ? 'The likely cause is repeated unsuccessful authentication activity. It may be user error, a client/configuration problem or credential attack; the returned records do not prove which explanation is correct.'
      : /unauthori|denied|access/i.test(rule) || /unauthori|denied|access/i.test(description)
        ? 'The likely cause is repeated access decisions rejecting a request or identity. Confirm whether the requests were expected before treating them as malicious.'
        : /service failure|server error|availability/i.test(rule) || /server error|service failure|availability/i.test(description)
          ? 'The likely cause is a service, dependency or deployment problem producing repeated failures. The alert records do not by themselves identify the failing component or root cause.'
          : /rate|scan|bulk/i.test(rule)
            ? 'The likely cause is an unusual volume or pattern of requests. It could be automation, a legitimate batch operation or abuse; inspect the source and surrounding events to distinguish them.'
            : 'The rule description explains why the detector raised the alert, but the returned rows do not establish a single root cause. Confirm the cause in the linked events and service logs.';
    sentences.push(`Why the alert was created:\n${rule} raised alert ${alert.alertId || '(ID not stored)'}. Reason recorded in Neo4j: ${description}`);
    sentences.push(`Severity: ${alert.severity || 'not recorded'}; status: ${alert.status || 'not recorded'}. Affected service: ${alert.service || 'not linked in the graph'}.`);
    sentences.push(`Likely cause and impact:\n${likelyCause} This alert matters because it records a detected condition on ${alert.service || 'a monitored service'}${firstEvent?.endpoint ? ` at ${firstEvent.endpoint}` : ''}; the likely impact is continued rejected access, degraded service or unauthorised activity depending on the rule and what the linked records confirm.`);
    if (alert.threat) sentences.push(`The alert is linked to the ${alert.threat} threat.`);
    if (alert.recommendedAction) sentences.push(`Recommended response: ${alert.recommendedAction}`);
    const controls = [...new Set(Array.isArray(alert.controls) ? alert.controls.filter(Boolean) : [])];
    if (controls.length) sentences.push(`Relevant controls recorded in Neo4j: ${controls.join(', ')}.`);
    const documents = [...new Set(Array.isArray(alert.documents) ? alert.documents.filter(Boolean) : [])];
    if (documents.length) sentences.push(`Supporting procedure/document: ${documents.join(', ')}.`);
    const eventIds = [...new Set(Array.isArray(alert.eventIds) ? alert.eventIds.filter(Boolean) : [])];
    if (eventIds.length) sentences.push(`Traceability: the alert is linked to ${eventIds.length} event record(s), shown in the evidence panel.`);
    sentences.push('What to check next:\n1. Review every linked event, including timestamp, source, user, endpoint and status, for repetition or escalation.\n2. Check the affected service logs, authentication/authorization decisions and recent configuration or deployment changes.\n3. Compare the activity with the linked threat and controls, then apply the recorded response recommendation if the evidence confirms the condition.\n4. Escalate or contain only after confirming the scope and legitimacy of the activity.');
    return sentences.join('\n\n');
  }

  const alertRows = rows.filter((row) => row.alertId);
  if (alertRows.length) {
    const first = alertRows[0];
    return `Neo4j returned ${rows.length} relevant record(s). The latest relevant record shown is ${first.alertId || 'an alert'}${first.ruleName ? ` (${first.ruleName})` : ''}${first.service ? ` affecting ${first.service}` : ''}. Inspect the structured graph evidence below for supporting nodes and relationships.`;
  }
  return `Neo4j returned ${rows.length} record(s), but the available fields do not support a more specific summary. Inspect the retrieved rows, nodes and relationships below.`;
}

module.exports = { selectGraphQuery, buildGraphEvidence, answerFromGraph };
