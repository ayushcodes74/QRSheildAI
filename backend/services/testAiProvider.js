const assert = require('assert').strict;
const axios = require('axios');
const openRouter = require('./openRouter');

const EXPECTED_SCHEMA_KEYS = [
  'riskScore',
  'confidence',
  'threatLevel',
  'threatCategory',
  'threatsDetected',
  'reasoning',
  'recommendation',
  'technicalIndicators'
];

const CEREBRAS_ENDPOINT = 'https://api.cerebras.ai/v1/chat/completions';
const OPENROUTER_ENDPOINT = 'https://openrouter.ai/api/v1/chat/completions';

function assertHasSchemaKeys(result, context) {
  assert.ok(result && typeof result === 'object', `${context}: result should be an object`);
  for (const key of EXPECTED_SCHEMA_KEYS) {
    assert.ok(Object.prototype.hasOwnProperty.call(result, key), `${context}: missing schema key "${key}"`);
  }
}

function makeCompletionResponse(payloadObj) {
  return {
    data: {
      choices: [
        {
          message: {
            content: JSON.stringify(payloadObj)
          }
        }
      ]
    }
  };
}

function makeEnvSnapshot() {
  return {
    CEREBRAS_API_KEY: process.env.CEREBRAS_API_KEY,
    CEREBRAS_MODEL: process.env.CEREBRAS_MODEL,
    OPENROUTER_API_KEY: process.env.OPENROUTER_API_KEY,
    OPENROUTER_MODEL: process.env.OPENROUTER_MODEL
  };
}

function restoreEnv(snapshot) {
  for (const [key, value] of Object.entries(snapshot)) {
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
}

async function runTestCase(name, fn) {
  const originalPost = axios.post;
  const envSnapshot = makeEnvSnapshot();

  try {
    await fn();
    console.log(`\x1b[32m✔ PASS: ${name}\x1b[0m`);
    return true;
  } catch (err) {
    console.error(`\x1b[31m✘ FAIL: ${name}\x1b[0m`);
    console.error(err);
    return false;
  } finally {
    axios.post = originalPost;
    restoreEnv(envSnapshot);
  }
}

async function main() {
  console.log('Starting AI Provider priority & fallback tests...\n');

  const sampleAiResult = {
    riskScore: 12,
    confidence: 96,
    threatLevel: 'Safe',
    threatCategory: 'Safe',
    threatsDetected: [],
    reasoning: 'Verified legitimate target.',
    recommendation: 'Proceed',
    technicalIndicators: ['HTTPS Secure']
  };

  const results = [];

  // Test 1: Cerebras primary when both keys are set (and deduplicated model order, no OpenRouter headers)
  results.push(await runTestCase('Cerebras is primary when both keys are set', async () => {
    process.env.CEREBRAS_API_KEY = 'test-cerebras-key';
    process.env.CEREBRAS_MODEL = ' gpt-oss-120b ';
    process.env.OPENROUTER_API_KEY = 'test-openrouter-key';
    process.env.OPENROUTER_MODEL = 'deepseek/deepseek-chat';

    const calls = [];
    axios.post = async (url, body, config) => {
      calls.push({ url, body, config });
      return makeCompletionResponse(sampleAiResult);
    };

    const result = await openRouter.analyzePayload('https://google.com');

    assert.equal(calls.length, 1, 'Only primary Cerebras call should be made on success');
    assert.equal(calls[0].url, CEREBRAS_ENDPOINT);
    assert.equal(calls[0].body.model, 'gpt-oss-120b');
    assert.equal(calls[0].config.timeout, 6000);
    assert.equal(calls[0].config.headers.Authorization, 'Bearer test-cerebras-key');
    assert.equal(calls[0].config.headers['Content-Type'], 'application/json');
    assert.equal(calls[0].config.headers['HTTP-Referer'], undefined, 'Cerebras must not receive HTTP-Referer');
    assert.equal(calls[0].config.headers['X-Title'], undefined, 'Cerebras must not receive X-Title');
    assertHasSchemaKeys(result, 'Cerebras primary response');
  }));

  // Test 2: OpenRouter fallback when all Cerebras models fail or return invalid JSON
  results.push(await runTestCase('OpenRouter is secondary fallback when Cerebras models fail', async () => {
    process.env.CEREBRAS_API_KEY = 'test-cerebras-key';
    process.env.CEREBRAS_MODEL = 'custom-cerebras-model';
    process.env.OPENROUTER_API_KEY = 'test-openrouter-key';
    process.env.OPENROUTER_MODEL = 'deepseek/deepseek-chat';

    const calls = [];
    axios.post = async (url, body, config) => {
      calls.push({ url, body, config });
      if (url === CEREBRAS_ENDPOINT) {
        if (calls.length === 1) {
          throw new Error('Simulated Cerebras network timeout');
        }
        return { data: { choices: [{ message: { content: 'not valid json' } }] } };
      }
      return makeCompletionResponse({
        ...sampleAiResult,
        riskScore: 45,
        threatLevel: 'Medium Risk',
        recommendation: 'Proceed Carefully'
      });
    };

    const result = await openRouter.analyzePayload('https://example.org');

    const cerebrasCalls = calls.filter((c) => c.url === CEREBRAS_ENDPOINT);
    const openRouterCalls = calls.filter((c) => c.url === OPENROUTER_ENDPOINT);

    assert.deepEqual(
      cerebrasCalls.map((c) => c.body.model),
      ['custom-cerebras-model', 'gpt-oss-120b', 'qwen-3.8-27b'],
      'All deduplicated Cerebras models should be tried in order before fallback'
    );
    assert.equal(openRouterCalls.length, 1, 'OpenRouter should be called once after Cerebras exhaustion');
    assert.equal(openRouterCalls[0].body.model, 'deepseek/deepseek-chat');
    assert.equal(openRouterCalls[0].config.headers['HTTP-Referer'], 'http://localhost:5000');
    assert.equal(openRouterCalls[0].config.headers['X-Title'], 'QR Shield AI');
    assert.equal(result.riskScore, 45);
    assertHasSchemaKeys(result, 'OpenRouter fallback response');
  }));

  // Test 3: OpenRouter used directly when CEREBRAS_API_KEY is unset
  results.push(await runTestCase('OpenRouter is used directly when CEREBRAS_API_KEY is unset', async () => {
    delete process.env.CEREBRAS_API_KEY;
    process.env.OPENROUTER_API_KEY = 'test-openrouter-key';
    delete process.env.OPENROUTER_MODEL;

    const calls = [];
    axios.post = async (url, body, config) => {
      calls.push({ url, body, config });
      return makeCompletionResponse(sampleAiResult);
    };

    const result = await openRouter.analyzePayload('https://wikipedia.org');

    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, OPENROUTER_ENDPOINT);
    assert.equal(calls[0].body.model, 'deepseek/deepseek-chat');
    assertHasSchemaKeys(result, 'OpenRouter direct response');
  }));

  // Test 4: Local mock fallback when both providers fail
  results.push(await runTestCase('Local getMockAIResponse returned when both providers fail', async () => {
    process.env.CEREBRAS_API_KEY = 'test-cerebras-key';
    delete process.env.CEREBRAS_MODEL;
    process.env.OPENROUTER_API_KEY = 'test-openrouter-key';
    delete process.env.OPENROUTER_MODEL;

    const calls = [];
    axios.post = async (url, body) => {
      calls.push({ url, model: body.model });
      throw new Error('Upstream unavailable');
    };

    const payload = 'http://phishing-login.xyz/verify';
    const result = await openRouter.analyzePayload(payload);
    const expectedMock = openRouter.getMockAIResponse(payload);

    assert.equal(
      calls.filter((c) => c.url === CEREBRAS_ENDPOINT).length,
      2,
      'Should attempt both default Cerebras models'
    );
    assert.equal(
      calls.filter((c) => c.url === OPENROUTER_ENDPOINT).length,
      4,
      'Should attempt all four default OpenRouter models'
    );
    assert.deepEqual(result, expectedMock);
    assertHasSchemaKeys(result, 'Mock fallback after provider failure');
  }));

  // Test 5: Local mock fallback when both keys are unset
  results.push(await runTestCase('Local getMockAIResponse returned without HTTP calls when both keys are unset', async () => {
    delete process.env.CEREBRAS_API_KEY;
    delete process.env.OPENROUTER_API_KEY;

    let callCount = 0;
    axios.post = async () => {
      callCount += 1;
      throw new Error('axios.post should not be called when no keys are configured');
    };

    const payload = 'upi://pay?pa=fakecashback@ybl&pn=Reward';
    const result = await openRouter.analyzePayload(payload);
    const expectedMock = openRouter.getMockAIResponse(payload);

    assert.equal(callCount, 0);
    assert.deepEqual(result, expectedMock);
    assertHasSchemaKeys(result, 'Mock fallback with no API keys');
  }));

  const passed = results.filter(Boolean).length;
  console.log(`\nPassed ${passed}/${results.length} AI provider tests.`);

  if (passed !== results.length) {
    process.exit(1);
  }
}

main();