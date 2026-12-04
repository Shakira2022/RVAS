'use strict';

// One-time migration for the synthetic event identities created by the older
// populate-demo script. It keeps the event IDs and timestamps unchanged,
// replaces only demo-user identities with users from authsvc.users, backs up
// the JSONL files, and updates the matching Neo4j nodes/relationships.
const fs = require('node:fs');
const path = require('node:path');
const neo4j = require('neo4j-driver');
const { Client } = require('pg');
const dotenv = require('dotenv');

dotenv.config({ path: path.resolve(process.cwd(), '.env') });
dotenv.config({ path: path.resolve(process.cwd(), '../.env') });

const logDir = process.env.SOC_LOG_DIR || path.join(process.cwd(), 'data');
const eventLog = path.join(logDir, 'soc-events.jsonl');
const alertLog = path.join(logDir, 'soc-alerts.jsonl');
const dbUrl = process.env.SUPABASE_DB_URL;

function readJsonLines(file) {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').flatMap((line) => {
    const clean = line.replace(/\u0000/g, '').trim();
    if (!clean) return [];
    try { return [JSON.parse(clean)]; } catch { return []; }
  });
}

function writeJsonLinesWithBackup(file, values) {
  if (!fs.existsSync(file)) return;
  fs.copyFileSync(file, `${file}.before-real-user-migration`);
  fs.writeFileSync(file, values.map((value) => JSON.stringify(value)).join('\n') + (values.length ? '\n' : ''), 'utf8');
}

function demoUserNumber(value) {
  const match = String(value || '').match(/^demo-user-(\d+)$/i)
    || String(value || '').match(/^demo-user-(\d+)@example\.test$/i);
  return match ? Number(match[1]) : null;
}

function isUnknownDemoIdentity(userId, userEmail) {
  return String(userId || '').startsWith('demo-user-')
    || String(userEmail || '').toLowerCase() === 'unknown@example.test';
}

async function main() {
  if (!dbUrl) throw new Error('SUPABASE_DB_URL is required to map demo identities to real users.');
  const client = new Client({ connectionString: dbUrl, ssl: { rejectUnauthorized: false } });
  await client.connect();
  let graphDriver;
  try {
    const result = await client.query(`
      SELECT id, email
      FROM authsvc.users
      WHERE email IS NOT NULL
      ORDER BY created_at ASC, id ASC
    `);
    const realUsers = result.rows.filter((row) => row.id && row.email);
    if (!realUsers.length) throw new Error('No real users were returned from authsvc.users.');

    const replacementFor = (userId, userEmail) => {
      const number = demoUserNumber(userId) ?? demoUserNumber(userEmail);
      if (Number.isInteger(number)) return realUsers[(number - 1) % realUsers.length];
      if (isUnknownDemoIdentity(userId, userEmail)) return realUsers[0];
      return null;
    };

    const events = readJsonLines(eventLog);
    let migratedEvents = 0;
    const eventReplacements = [];
    const migratedEventRecords = events.map((event) => {
      const replacement = replacementFor(event.userId, event.userEmail);
      if (!replacement) return event;
      migratedEvents += 1;
      eventReplacements.push({ eventId: event.eventId, oldUserId: event.userId, user: replacement });
      return { ...event, userId: replacement.id, userEmail: replacement.email };
    });

    const alerts = readJsonLines(alertLog);
    let migratedAlerts = 0;
    const alertReplacements = [];
    const migratedAlertRecords = alerts.map((alert) => {
      const replacement = replacementFor(alert.affectedUser, alert.affectedUser);
      if (!replacement) return alert;
      migratedAlerts += 1;
      alertReplacements.push({ alertId: alert.alertId, user: replacement });
      return { ...alert, affectedUser: replacement.id };
    });

    writeJsonLinesWithBackup(eventLog, migratedEventRecords);
    writeJsonLinesWithBackup(alertLog, migratedAlertRecords);

    if (process.env.NEO4J_URI && process.env.NEO4J_USERNAME && process.env.NEO4J_PASSWORD) {
      graphDriver = neo4j.driver(
        process.env.NEO4J_URI,
        neo4j.auth.basic(process.env.NEO4J_USERNAME, process.env.NEO4J_PASSWORD),
      );
      const session = graphDriver.session();
      try {
        for (const replacement of eventReplacements) {
          await session.run(`
            MATCH (e:Event {eventId: $eventId})
            SET e.userId = $newUserId, e.userEmail = $newEmail
            WITH e
            OPTIONAL MATCH (old:User {userId: $oldUserId})-[oldTrigger:TRIGGERED]->(e)
            DELETE oldTrigger
            MERGE (u:User {userId: $newUserId})
            SET u.email = $newEmail
            MERGE (u)-[:TRIGGERED]->(e)
          `, {
            eventId: replacement.eventId,
            oldUserId: replacement.oldUserId,
            newUserId: replacement.user.id,
            newEmail: replacement.user.email,
          });
        }
        for (const replacement of alertReplacements) {
          await session.run(`
            MATCH (a:Alert {alertId: $alertId})
            SET a.affectedUser = $userId
            WITH a
            OPTIONAL MATCH (old:User)-[oldAssociation:ASSOCIATED_WITH]->(a)
            DELETE oldAssociation
            MERGE (u:User {userId: $userId})
            SET u.email = $email
            MERGE (u)-[:ASSOCIATED_WITH]->(a)
          `, { alertId: replacement.alertId, userId: replacement.user.id, email: replacement.user.email });
        }
      } finally {
        await session.close();
      }
    }

    console.log(JSON.stringify({
      source: 'authsvc.users',
      realUsers: realUsers.length,
      migratedEvents,
      migratedAlerts,
      eventBackup: `${eventLog}.before-real-user-migration`,
      alertBackup: `${alertLog}.before-real-user-migration`,
      graphUpdated: Boolean(graphDriver),
    }, null, 2));
  } finally {
    await client.end();
    if (graphDriver) await graphDriver.close();
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
