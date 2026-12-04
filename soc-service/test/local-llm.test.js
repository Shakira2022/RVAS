'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { generateAnswerWithLocalLlm, localLlmConfig } = require('../src/local-llm');

const config = {
  enabled: true,
  baseUrl: 'http://localhost:11434',
  model: 'test-model:3b',
  timeoutMs: 1000,
};

 test('local LLM receives only the retrieved graph rows and returns its answer', async () => {
  let request;
  const result = await generateAnswerWithLocalLlm({
    question: 'Why was this alert created?',
    rows: [{ alertId: 'alert-1', description: 'Three failures were recorded.' }],
    fallbackAnswer: 'Template answer',
    config,
    fetchImpl: async (url, options) => {
      request = { url, options, body: JSON.parse(options.body) };
      return { ok: true, json: async () => ({ message: { content: 'The graph records alert-1 because three failures were recorded.' } }) };
    },
  });
  assert.equal(request.url, 'http://localhost:11434/api/chat');
  assert.equal(request.body.model, 'test-model:3b');
  assert.equal(request.body.stream, false);
  assert.match(request.body.messages[0].content, /Do not invent/);
  assert.match(request.body.messages[1].content, /alert-1/);
  assert.equal(result.answerSource, 'local-llm');
  assert.match(result.answer, /alert-1/);
});

test('local LLM receives targeted instructions for dependency questions', async () => {
  let request;
  await generateAnswerWithLocalLlm({
    question: 'What is the likely impact if the API Gateway fails?',
    rows: [{ dependencyPath: ['api-gateway', 'access-service'] }],
    fallbackAnswer: 'Template answer',
    config,
    fetchImpl: async (url, options) => {
      request = JSON.parse(options.body);
      return { ok: true, json: async () => ({ message: { content: 'Dependency impact answer.' } }) };
    },
  });
  assert.equal(JSON.parse(request.messages[1].content).answerCategory, 'service-dependency-impact');
  assert.match(request.messages[0].content, /Do not call the issue a vulnerability/i);
  assert.match(JSON.parse(request.messages[1].content).instruction, /direct versus indirect dependencies/i);
});

test('local LLM receives targeted instructions for event investigations', async () => {
  let request;
  await generateAnswerWithLocalLlm({
    question: 'Investigate event evt-401 and explain what happened and what should be checked next.',
    rows: [{ eventId: 'evt-401', statusCode: 401 }],
    fallbackAnswer: 'Template answer',
    config,
    fetchImpl: async (url, options) => {
      request = JSON.parse(options.body);
      return { ok: true, json: async () => ({ message: { content: 'Event investigation answer.' } }) };
    },
  });
  assert.equal(JSON.parse(request.messages[1].content).answerCategory, 'event-investigation');
  assert.match(JSON.parse(request.messages[1].content).instruction, /exact requested event/i);
  assert.match(request.messages[0].content, /event ID or alert ID is only an identifier/i);
  assert.match(JSON.parse(request.messages[1].content).instruction, /2xx HTTP status means the request completed successfully/i);
});

test('local LLM failures return an explicitly labelled template fallback', async () => {
  const result = await generateAnswerWithLocalLlm({
    question: 'Why was this alert created?',
    rows: [{ alertId: 'alert-1' }],
    fallbackAnswer: 'Evidence-based template answer',
    config,
    fetchImpl: async () => { throw new Error('connection refused'); },
  });
  assert.equal(result.answer, 'Evidence-based template answer');
  assert.equal(result.answerSource, 'template-fallback');
  assert.match(result.note, /connection refused/);
});

test('local LLM is not called when Neo4j returned no evidence', async () => {
  let called = false;
  const result = await generateAnswerWithLocalLlm({
    question: 'What happened?', rows: [], fallbackAnswer: 'No graph evidence.', config,
    fetchImpl: async () => { called = true; throw new Error('must not call'); },
  });
  assert.equal(called, false);
  assert.equal(result.answer, 'No graph evidence.');
  assert.equal(result.answerSource, 'template-fallback');
});

test('local LLM can be disabled explicitly', async () => {
  let called = false;
  const result = await generateAnswerWithLocalLlm({
    question: 'What happened?', rows: [{ alertId: 'alert-1' }], fallbackAnswer: 'Template answer',
    config: { ...config, enabled: false },
    fetchImpl: async () => { called = true; throw new Error('must not call'); },
  });
  assert.equal(called, false);
  assert.equal(result.answerSource, 'template-fallback');
});

test('Ollama configuration has local Docker Desktop defaults and allows overrides', () => {
  const defaults = localLlmConfig({});
  assert.equal(defaults.baseUrl, 'http://host.docker.internal:11434');
  assert.equal(defaults.model, 'llama3.2:3b');
  const configured = localLlmConfig({ OLLAMA_BASE_URL: 'http://ollama:11434/', OLLAMA_MODEL: 'phi3:mini', OLLAMA_TIMEOUT_MS: '45000', OLLAMA_ENABLED: 'false' });
  assert.equal(configured.baseUrl, 'http://ollama:11434');
  assert.equal(configured.model, 'phi3:mini');
  assert.equal(configured.timeoutMs, 45000);
  assert.equal(configured.enabled, false);
});
