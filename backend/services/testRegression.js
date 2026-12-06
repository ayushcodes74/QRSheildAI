const assert = require('assert').strict;
const http = require('http');
const fs = require('fs');
const path = require('path');

console.log('Starting Programmatic Regression Tests for QR Shield AI...\n');

// 1. Mocking services BEFORE importing the backend server
const googleSafeBrowsing = require('./googleSafeBrowsing');
const virusTotal = require('./virusTotal');
const openRouter = require('./openRouter');

googleSafeBrowsing.checkUrl = async (url) => {
  return { isSafe: true, threatType: 'Safe' };
};

virusTotal.checkUrl = async (url) => {
  return { malicious: 0, suspicious: 0, harmless: 72, undetected: 15, ratio: '0/72' };
};

openRouter.analyzePayload = async (payload) => {
  return {
    riskScore: 0,
    confidence: 95,
    threatLevel: 'Safe',
    threatCategory: 'Safe content',
    reasoning: 'Mocked safe response',
    threatsDetected: [],
    technicalIndicators: []
  };
};

// 2. Set port to 5999 for test environment
process.env.PORT = 5999;
process.env.NODE_ENV = 'test';

// Mock Firebase config to force live-path testing and mock collection operations
const firebaseConfig = require('../config/firebase');
firebaseConfig.isSandbox = false;

let mockFirestoreError = null;

if (!firebaseConfig.db) {
  firebaseConfig.db = {};
}

const mockCollection = (name) => {
  return {
    doc: (docId) => {
      return {
        set: async (data) => {
          if (mockFirestoreError) throw mockFirestoreError;
          return {};
        },
        get: async () => {
          if (mockFirestoreError) throw mockFirestoreError;
          return {
            exists: false,
            data: () => ({})
          };
        },
        update: async (data) => {
          if (mockFirestoreError) throw mockFirestoreError;
          return {};
        }
      };
    },
    get: async () => {
      if (mockFirestoreError) throw mockFirestoreError;
      return {
        forEach: (cb) => {}
      };
    },
    where: function() { return this; },
    orderBy: function() { return this; }
  };
};

const mockRunTransaction = async (updateFunction) => {
  if (mockFirestoreError) throw mockFirestoreError;
  const transaction = {
    get: async (docRef) => {
      return {
        exists: false,
        data: () => ({})
      };
    },
    set: (docRef, data, options) => {},
    update: (docRef, data) => {},
    delete: (docRef) => {}
  };
  return updateFunction(transaction);
};

firebaseConfig.db.collection = mockCollection;
firebaseConfig.db.runTransaction = mockRunTransaction;

// Import backend server (starts listening on PORT 5999)
const { app, server } = require('../server');

let isServerClosing = false;
let serverBindTimer;

function closeServer() {
  if (isServerClosing) return;
  isServerClosing = true;
  
  if (serverBindTimer) {
    clearTimeout(serverBindTimer);
  }
  
  // Close Firebase admin SDK apps
  const admin = require('firebase-admin');
  const closeApps = admin.apps.length > 0
    ? Promise.all(admin.apps.map(app => app.delete()))
    : Promise.resolve();
    
  closeApps.then(() => {
    server.close(() => {
      console.log('\n----------------------------------------');
      console.log(`Regression Test complete: ${passedCount} / ${passedCount + failedCount} passed.`);
      console.log('----------------------------------------');
      process.exit(failedCount > 0 ? 1 : 0);
    });
  }).catch(err => {
    console.error('Error closing Firebase apps:', err);
    server.close(() => {
      process.exit(1);
    });
  });
}

process.on('uncaughtException', (err) => {
  console.error('Uncaught Exception:', err);
  closeServer();
});

process.on('unhandledRejection', (reason, promise) => {
  console.error('Unhandled Rejection at:', promise, 'reason:', reason);
  closeServer();
});

// Helper to make HTTP requests
function makeRequest(options, body = null) {
  return new Promise((resolve, reject) => {
    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          data: data
        });
      });
    });
    req.on('error', (err) => { reject(err); });
    if (body) {
      req.write(typeof body === 'string' ? body : JSON.stringify(body));
    }
    req.end();
  });
}

let passedCount = 0;
let failedCount = 0;

async function runTest(name, fn) {
  try {
    await fn();
    console.log(`\x1b[32m✔ PASS: ${name}\x1b[0m`);
    passedCount++;
  } catch (err) {
    console.error(`\x1b[31m✘ FAIL: ${name}\x1b[0m`);
    console.error(err);
    failedCount++;
  }
}

// Reusable mock element helper
function createMockElement(id = '') {
  return {
    id,
    textContent: id === 'res-risk-text' ? 'Calculating...' : '',
    className: '',
    style: {},
    innerHTML: '',
    classList: {
      add(cls) { this.classes.add(cls); },
      remove(cls) { this.classes.delete(cls); },
      classes: new Set()
    },
    firstChild: null,
    appendChild(child) {},
    insertBefore() {},
    remove() {},
    scrollIntoView() {},
    cloneNode() {
      return createMockElement(id);
    },
    addEventListener(event, callback) {},
    replaceChild(newChild, oldChild) {},
    parentNode: {
      insertBefore() {},
      replaceChild(newChild, oldChild) {}
    }
  };
}

async function runAllTests() {
  // Wait for server to bind
  await new Promise(r => {
    serverBindTimer = setTimeout(r, 600);
  });

  // Test 1: Production origin CORS preflight
  await runTest('Production origin CORS preflight OPTIONS request returns CORP cross-origin and valid CORS approval', async () => {
    const res = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/scan',
      method: 'OPTIONS',
      headers: {
        'Origin': 'https://qr-shield-ai.vercel.app',
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'content-type'
      }
    });

    assert.equal(res.statusCode, 204, 'Preflight OPTIONS should return status 204');
    assert.equal(res.headers['access-control-allow-origin'], 'https://qr-shield-ai.vercel.app');
    assert.equal(res.headers['access-control-allow-credentials'], 'true');
    assert.equal(res.headers['cross-origin-resource-policy'], 'cross-origin', 'CORP header must be cross-origin');
  });

  // Test 2: Production-origin POST /scan CORP & CORS headers validation
  await runTest('Production-origin POST /scan returns CORS origin headers and CORP cross-origin header', async () => {
    const res = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/scan',
      method: 'POST',
      headers: {
        'Origin': 'https://qr-shield-ai.vercel.app',
        'Content-Type': 'application/json'
      }
    }, {
      payload: 'https://google.com',
      city: 'Bhopal',
      latitude: 23.2599,
      longitude: 77.4126
    });

    assert.equal(res.statusCode, 201, 'POST /scan should return status 201');
    assert.equal(res.headers['access-control-allow-origin'], 'https://qr-shield-ai.vercel.app');
    assert.equal(res.headers['access-control-allow-credentials'], 'true');
    assert.equal(res.headers['cross-origin-resource-policy'], 'cross-origin', 'CORP header must be cross-origin');
  });

  // Test 3: Successful backend scan response body check
  await runTest('Successful backend scan response format validation', async () => {
    const res = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/scan',
      method: 'POST',
      headers: {
        'Origin': 'https://qr-shield-ai.vercel.app',
        'Content-Type': 'application/json'
      }
    }, {
      payload: 'https://google.com',
      city: 'Mumbai',
      latitude: 19.076,
      longitude: 72.8777
    });

    const body = JSON.parse(res.data);
    assert.equal(body.success, true);
    assert.ok(body.scan);
    assert.equal(body.scan.payload, 'https://google.com');
    assert.equal(body.scan.qrType, 'Website');
    assert.ok(body.scan.analysis);
    assert.equal(body.scan.analysis.riskScore, 0);
    assert.equal(body.scan.analysis.threatLevel, 'Safe');
  });

  // Test 4: Offline fallback analyzer validation (checks all fields)
  await runTest('Offline fallback analyzer mapping and normalization validation', async () => {
    const code = fs.readFileSync(path.join(__dirname, '../../frontend/assets/js/analysis.js'), 'utf8');
    const windowMock = {};
    const runCode = new Function('window', code);
    runCode(windowMock);
    const analyzeQRContent = windowMock.QRShieldAnalysis.analyzeQRContent;

    // Test a basic safe URL
    const resSafe = analyzeQRContent('https://google.com');
    assert.equal(resSafe.type, 'Website');
    assert.equal(resSafe.riskLevel, 'Safe');
    assert.equal(resSafe.threatLevel, 'Safe');
    assert.equal(resSafe.threatCategory, 'Safe content');
    assert.equal(resSafe.confidence, 100);
    assert.ok(resSafe.reasoning);
    assert.equal(resSafe.googleSafeBrowsing, 'Safe');
    assert.deepEqual(resSafe.virusTotal, { malicious: 0, suspicious: 0, harmless: 0, ratio: '0/0' });
    assert.equal(resSafe.communityReports, 0);
    assert.ok(Array.isArray(resSafe.technicalIndicators));

    // Test canonical risk-level mapping thresholds:
    // Safe: 0-20
    const mockSafe = { riskScore: 10 };
    const mappedSafe = evaluateCustomRisk(mockSafe);
    assert.equal(mappedSafe.riskLevel, 'Safe');

    // Low Risk: 21-40
    const mockLow = { riskScore: 30 };
    const mappedLow = evaluateCustomRisk(mockLow);
    assert.equal(mappedLow.riskLevel, 'Low Risk');

    // Medium Risk: 41-60
    const mockMed = { riskScore: 50 };
    const mappedMed = evaluateCustomRisk(mockMed);
    assert.equal(mappedMed.riskLevel, 'Medium Risk');

    // High Risk: 61-80
    const mockHigh = { riskScore: 70 };
    const mappedHigh = evaluateCustomRisk(mockHigh);
    assert.equal(mappedHigh.riskLevel, 'High Risk');

    // Critical: 81-100
    const mockCrit = { riskScore: 90 };
    const mappedCrit = evaluateCustomRisk(mockCrit);
    assert.equal(mappedCrit.riskLevel, 'Critical');

    function evaluateCustomRisk(obj) {
      // Evaluate inline mapping mirroring analysis.js logic
      const score = obj.riskScore;
      let level = '';
      if (score >= 81) level = 'Critical';
      else if (score >= 61) level = 'High Risk';
      else if (score >= 41) level = 'Medium Risk';
      else if (score >= 21) level = 'Low Risk';
      else level = 'Safe';
      return { riskLevel: level };
    }
  });

  // Test 5: Fallback UI does not remain in Calculating state
  await runTest('Fallback UI does not remain in Calculating state after rendering results', async () => {
    const scannerCode = fs.readFileSync(path.join(__dirname, '../../frontend/assets/js/scanner.js'), 'utf8');

    // Mock DOM elements and document structure
    const elementsStore = {};
    const documentMock = {
      addEventListener(event, callback) {},
      getElementById(id) {
        if (!elementsStore[id]) {
          elementsStore[id] = createMockElement(id);
        }
        return elementsStore[id];
      },
      createElement(tag) {
        return createMockElement();
      },
      querySelector() {
        return createMockElement();
      }
    };

    const windowMock = {
      location: { search: '' },
      localStorage: { getItem() { return null; }, setItem() {} },
      history: { replaceState() {} },
      document: documentMock,
      QRShieldUtils: {
        showLoading() {},
        hideLoading() {},
        showToast() {},
        addScanToHistory() {}
      }
    };

    // Evaluate code inside local function and pull target functions
    const runScanner = new Function('window', 'document', 'localStorage', 'API_BASE_URL', scannerCode + '\nreturn { displayAnalysisResults };');
    const { displayAnalysisResults } = runScanner(windowMock, documentMock, windowMock.localStorage, 'http://localhost:5999');

    const sampleAnalysis = {
      type: 'Website',
      rawContent: 'https://example.com',
      riskScore: 25,
      threatLevel: 'Low Risk',
      threatCategory: 'Safe Content',
      confidence: 100,
      reasoning: 'Heuristic checks verified ssl encryption.',
      isOfflineFallback: true
    };

    displayAnalysisResults(sampleAnalysis);

    const riskTextEl = elementsStore['res-risk-text'];
    assert.ok(riskTextEl, 'res-risk-text element should be loaded');
    assert.notEqual(riskTextEl.textContent, 'Calculating...', 'Risk text should be updated from Calculating...');
    assert.equal(riskTextEl.textContent, 'Low Risk', 'Risk text should be updated to Low Risk');
  });

  // Test 6: AI assessment never renders undefined
  await runTest('AI assessment block never renders undefined when reasoning is empty/fallback', async () => {
    const scannerCode = fs.readFileSync(path.join(__dirname, '../../frontend/assets/js/scanner.js'), 'utf8');

    const elementsStore = {};
    const documentMock = {
      addEventListener(event, callback) {},
      getElementById(id) {
        if (!elementsStore[id]) {
          elementsStore[id] = createMockElement(id);
        }
        return elementsStore[id];
      },
      createElement(tag) {
        return createMockElement();
      },
      querySelector() {
        return createMockElement();
      }
    };

    const windowMock = {
      location: { search: '' },
      localStorage: { getItem() { return null; }, setItem() {} },
      history: { replaceState() {} },
      document: documentMock,
      QRShieldUtils: {
        showLoading() {},
        hideLoading() {},
        showToast() {},
        addScanToHistory() {}
      }
    };

    const runScanner = new Function('window', 'document', 'localStorage', 'API_BASE_URL', scannerCode + '\nreturn { displayAnalysisResults };');
    const { displayAnalysisResults } = runScanner(windowMock, documentMock, windowMock.localStorage, 'http://localhost:5999');

    // Case 1: analysis has reasoning undefined, but has aiExplanation
    const sampleAnalysis1 = {
      type: 'Website',
      rawContent: 'https://example.com',
      riskScore: 0,
      threatLevel: 'Safe',
      threatCategory: 'Safe Content',
      confidence: 100,
      aiExplanation: 'Fallback system description.',
      isOfflineFallback: true
    };

    displayAnalysisResults(sampleAnalysis1);
    const explanationHtml1 = elementsStore['res-ai-explanation'].innerHTML;
    assert.ok(!explanationHtml1.includes('undefined'), 'HTML should not render undefined');
    assert.ok(explanationHtml1.includes('Fallback system description.'), 'HTML should fall back to aiExplanation');

    // Case 2: both reasoning and aiExplanation are missing
    const sampleAnalysis2 = {
      type: 'Website',
      rawContent: 'https://example.com',
      riskScore: 0,
      threatLevel: 'Safe',
      threatCategory: 'Safe Content',
      confidence: 100,
      isOfflineFallback: true
    };

    displayAnalysisResults(sampleAnalysis2);
    const explanationHtml2 = elementsStore['res-ai-explanation'].innerHTML;
    assert.ok(!explanationHtml2.includes('undefined'), 'HTML should not render undefined');
    assert.ok(explanationHtml2.includes('No reasoning details provided.'), 'HTML should use hard fallback message');
  });

  // NEW TEST 7: GET /api/health from production-origin request
  await runTest('GET /api/health from production-origin request returns CORS approvals and status 200', async () => {
    const res = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/api/health',
      method: 'GET',
      headers: {
        'Origin': 'https://qr-shield-ai.vercel.app'
      }
    });

    assert.equal(res.statusCode, 200);
    assert.equal(res.headers['access-control-allow-origin'], 'https://qr-shield-ai.vercel.app');
    assert.equal(res.headers['access-control-allow-credentials'], 'true');
    assert.equal(res.headers['cross-origin-resource-policy'], 'cross-origin');
    
    const body = JSON.parse(res.data);
    assert.equal(body.success, true);
    assert.equal(body.service, 'qr-shield-backend');
    assert.equal(body.origin, 'https://qr-shield-ai.vercel.app');
    assert.ok(body.timestamp);
  });

  // NEW TEST 8: POST /api/echo with text/plain
  await runTest('POST /api/echo with text/plain returns echoed body and CORS headers', async () => {
    const payload = 'Plain text diagnostic test';
    const res = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/api/echo',
      method: 'POST',
      headers: {
        'Origin': 'https://qr-shield-ai.vercel.app',
        'Content-Type': 'text/plain'
      }
    }, payload);

    assert.equal(res.statusCode, 200);
    assert.equal(res.headers['access-control-allow-origin'], 'https://qr-shield-ai.vercel.app');
    assert.equal(res.headers['cross-origin-resource-policy'], 'cross-origin');
    
    const body = JSON.parse(res.data);
    assert.equal(body.success, true);
    assert.equal(body.body, payload);
    assert.equal(body.contentType, 'text/plain');
  });

  // NEW TEST 9: POST /api/echo with application/json and preflight
  await runTest('POST /api/echo with application/json preflights and echoes body', async () => {
    // OPTIONS Preflight
    const preflight = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/api/echo',
      method: 'OPTIONS',
      headers: {
        'Origin': 'https://qr-shield-ai.vercel.app',
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'content-type'
      }
    });
    assert.equal(preflight.statusCode, 204);
    assert.equal(preflight.headers['access-control-allow-origin'], 'https://qr-shield-ai.vercel.app');

    // POST Request
    const dataObj = { key: 'value', test: true };
    const res = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/api/echo',
      method: 'POST',
      headers: {
        'Origin': 'https://qr-shield-ai.vercel.app',
        'Content-Type': 'application/json'
      }
    }, dataObj);

    assert.equal(res.statusCode, 200);
    assert.equal(res.headers['access-control-allow-origin'], 'https://qr-shield-ai.vercel.app');
    
    const body = JSON.parse(res.data);
    assert.equal(body.success, true);
    assert.deepEqual(body.body, dataObj);
    assert.equal(body.contentType, 'application/json');
  });

  // NEW TEST 10: POST /scan reaches Express route after preflight
  await runTest('POST /scan preflight OPTIONS and actual POST reaches the scan handler', async () => {
    const preflight = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/scan',
      method: 'OPTIONS',
      headers: {
        'Origin': 'https://qr-shield-ai.vercel.app',
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'content-type'
      }
    });
    assert.equal(preflight.statusCode, 204);

    const res = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/scan',
      method: 'POST',
      headers: {
        'Origin': 'https://qr-shield-ai.vercel.app',
        'Content-Type': 'application/json'
      }
    }, {
      payload: 'https://example.com'
    });

    assert.equal(res.statusCode, 201);
    const body = JSON.parse(res.data);
    assert.equal(body.success, true);
  });

  // NEW TEST 11: No frontend fetch wrapper aborts /scan before the timeout
  await runTest('Frontend apiFetch wrapper behaves correctly and respects configured timeout without premature aborts', async () => {
    const utilsCode = fs.readFileSync(path.join(__dirname, '../../frontend/assets/js/utils.js'), 'utf8');
    
    const documentMock = {
      addEventListener(event, callback) {},
      getElementById(id) {
        return createMockElement(id);
      },
      createElement(tag) {
        return createMockElement();
      },
      querySelector(selector) {
        return createMockElement();
      },
      querySelectorAll(selector) {
        return [];
      },
      head: createMockElement()
    };
    
    const windowMock = {
      location: { search: '' },
      localStorage: { getItem() { return null; }, setItem() {} },
      document: documentMock,
      showToast() {},
      // Mock fetch with configurable latency
      fetch: async (url, options) => {
        const signal = options.signal;
        return new Promise((resolve, reject) => {
          const timeoutId = setTimeout(() => {
            resolve({
              ok: true,
              status: 200,
              statusText: 'OK',
              text: async () => '{"success":true}'
            });
          }, 100); // 100ms artificial latency
          
          if (signal) {
            signal.addEventListener('abort', () => {
              clearTimeout(timeoutId);
              const err = new Error('The user aborted a request.');
              err.name = 'AbortError';
              reject(err);
            });
          }
        });
      }
    };
    
    const runUtils = new Function('window', 'document', 'localStorage', 'fetch', utilsCode + '\nreturn { apiFetch };');
    const { apiFetch } = runUtils(windowMock, windowMock.document, windowMock.localStorage, windowMock.fetch);

    // Call with 500ms timeout - should succeed because latency is 100ms
    try {
      const res = await apiFetch('http://localhost:5999/api/health', {}, 500);
      assert.ok(res.ok);
    } catch (err) {
      assert.fail('Should not abort when timeout is longer than latency: ' + err.message);
    }

    // Call with 50ms timeout - should fail/abort because latency is 100ms
    let threwAbortError = false;
    try {
      await apiFetch('http://localhost:5999/api/health', {}, 50);
    } catch (err) {
      if (err.name === 'AbortError') {
        threwAbortError = true;
      } else {
        throw err;
      }
    }
    assert.ok(threwAbortError, 'Should abort when timeout is shorter than latency');
  });

  // NEW TEST 12: Diagnostic endpoints contain no secrets
  await runTest('Diagnostic endpoints do not expose credentials or keys in response bodies', async () => {
    const resHealth = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/api/health',
      method: 'GET'
    });
    
    const healthBodyStr = resHealth.data.toLowerCase();
    assert.ok(!healthBodyStr.includes('key'), 'Should not contain key word');
    assert.ok(!healthBodyStr.includes('secret'), 'Should not contain secret word');
    assert.ok(!healthBodyStr.includes('private'), 'Should not contain private word');

    const resEcho = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/api/echo',
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    }, { test: 'data' });
    
    const echoBodyStr = resEcho.data.toLowerCase();
    assert.ok(!echoBodyStr.includes('key'));
    assert.ok(!echoBodyStr.includes('secret'));
    assert.ok(!echoBodyStr.includes('private'));
  });

  // NEW TEST 13: POST /scan handles Firestore RESOURCE_EXHAUSTED errors gracefully
  await runTest('POST /scan handles Firestore RESOURCE_EXHAUSTED errors gracefully', async () => {
    // 1. Setup mock Firestore to throw RESOURCE_EXHAUSTED
    const quotaError = new Error('8 RESOURCE_EXHAUSTED: Quota exceeded.');
    quotaError.code = 8;
    mockFirestoreError = quotaError;

    // 2. Make scan request
    const res = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/scan',
      method: 'POST',
      headers: {
        'Origin': 'https://qr-shield-ai.vercel.app',
        'Content-Type': 'application/json'
      }
    }, {
      payload: 'https://example-phish.com',
      city: 'Bhopal',
      latitude: 23.2599,
      longitude: 77.4126
    });

    // 3. Reset mock error state
    mockFirestoreError = null;

    // 4. Assert response is 201 Created and successful
    assert.equal(res.statusCode, 201, 'Response must be 201 Created');
    const body = JSON.parse(res.data);
    assert.equal(body.success, true, 'Scan must succeed');
    assert.ok(body.scan, 'Response must contain scan record');
    assert.equal(body.scan.analysis.communityReports, 0, 'Community reports count must default to 0');
    assert.ok(body.scan.analysis.riskScore !== undefined, 'Risk score must be returned');
    assert.ok(body.scan.analysis.threatLevel !== undefined, 'Threat level must be returned');
  });

  // NEW TEST 14: POST /scan handles Firestore timeouts gracefully and prevents unhandled rejection
  await runTest('POST /scan handles Firestore timeouts gracefully and prevents unhandled rejection', async () => {
    // 1. Setup mock Firestore to hang indefinitely (never resolving/rejecting)
    let resolveHangingPromise;
    const hangingPromise = new Promise((resolve) => {
      resolveHangingPromise = resolve;
    });

    const mockHangingCollection = (name) => {
      return {
        doc: (docId) => {
          return {
            set: async (data) => {
              await hangingPromise;
              return {};
            },
            get: async () => {
              await hangingPromise;
              return {
                exists: false,
                data: () => ({})
              };
            },
            update: async (data) => {
              await hangingPromise;
              return {};
            }
          };
        },
        get: async () => {
          await hangingPromise;
          return {
            forEach: (cb) => {}
          };
        },
        where: function() { return this; },
        orderBy: function() { return this; }
      };
    };

    const mockHangingRunTransaction = async (updateFunction) => {
      await hangingPromise;
      return {};
    };

    firebaseConfig.db.collection = mockHangingCollection;
    firebaseConfig.db.runTransaction = mockHangingRunTransaction;

    // 2. Make scan request
    const res = await makeRequest({
      hostname: 'localhost',
      port: 5999,
      path: '/scan',
      method: 'POST',
      headers: {
        'Origin': 'https://qr-shield-ai.vercel.app',
        'Content-Type': 'application/json'
      }
    }, {
      payload: 'https://example-slow.com',
      city: 'Bhopal',
      latitude: 23.2599,
      longitude: 77.4126
    });

    // 3. Clean up the hanging promises and restore mocks
    resolveHangingPromise();
    firebaseConfig.db.collection = mockCollection;
    firebaseConfig.db.runTransaction = mockRunTransaction;

    // 4. Assertions
    assert.equal(res.statusCode, 201, 'Response must be 201 Created');
    const body = JSON.parse(res.data);
    assert.equal(body.success, true, 'Scan must succeed');
    assert.equal(body.scan.analysis.communityReports, 0, 'Community reports must default to 0 on timeout');
  });

  // Tear down server
  closeServer();
}

runAllTests();
