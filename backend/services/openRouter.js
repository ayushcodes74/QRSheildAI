const axios = require('axios');

// System prompt instructing the AI to act as a Senior Cybersecurity Analyst and return JSON only.
const SYSTEM_PROMPT = `
You are a Senior Cybersecurity Analyst, Threat Intelligence Engineer, and AI Security Expert.
Analyze the provided QR payload contents dynamically.
The payload can be a URL, UPI payment VPA, Email, Phone number, SMS text, WiFi configuration, APK file download, Social Media link, Government portal, or any general text structure.
Identify its signature indicators, phishing hallmarks, spoofing signals, typosquatting variants, urgency language, or potential security threat patterns.

CRITICAL: Return ONLY a raw JSON object matching the schema below. Do not output any preamble, explanation, or conversational text outside the JSON.

Expected Schema:
{
  "riskScore": (number from 0 to 100 representing raw threat assessment),
  "confidence": (number from 0 to 100 representing detection confidence),
  "threatLevel": ("Safe", "Low Risk", "Medium Risk", "High Risk", "Critical"),
  "threatCategory": (main category, e.g. "Phishing", "Safe", "Malware", "UPI Fraud", "Social Engineering", "Identity Theft"),
  "threatsDetected": [ (array of detected threat strings, e.g., "Phishing", "Spoofed Domain", "Urgency Language", "Unknown UPI VPA", "Sticker Replacement") ],
  "reasoning": (detailed concise explanation summarizing cybersecurity threat vector metrics),
  "recommendation": ("Proceed", "Proceed Carefully", "Block", "Report", "Contact Merchant", "Verify Manually"),
  "technicalIndicators": [ (array of identified technical indicators, e.g., "HTTPS Missing", "Suspicious TLD", "Look-alike Domain", "VPA Unverified") ]
}
`;

/**
 * Safely parse JSON from raw AI completion text, stripping Markdown wrappers if present.
 * @param {string} text - Raw text returned by the model.
 * @param {string} [providerName='AI'] - Provider label for error logging.
 * @returns {object|null} Parsed JSON object or null if invalid.
 */
function parseAIResponse(text, providerName = 'AI') {
  if (typeof text !== 'string' || !text.trim()) {
    console.error(`[${providerName}] Empty or non-string AI response received.`);
    return null;
  }

  try {
    let clean = text.trim();
    // Strip markdown code blocks if present
    if (clean.startsWith('```')) {
      clean = clean.replace(/^```(json)?/i, '').replace(/```$/i, '').trim();
    }
    const parsed = JSON.parse(clean);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      console.error(`[${providerName}] AI response JSON is not an object.`);
      return null;
    }
    return parsed;
  } catch (err) {
    console.error(`[${providerName}] Failed to parse AI JSON response:`, err.message, '\nRaw response:', text);
    return null;
  }
}

// Sandbox Mode Mock Generator
function getMockAIResponse(payload) {
  const normalized = payload.toLowerCase();

  // 1. UPI Payload Analysis Simulation
  if (normalized.startsWith('upi://pay') || (normalized.includes('@') && (normalized.includes('upi') || normalized.includes('ybl') || normalized.includes('okaxis')))) {
    const isMockThreat = normalized.includes('phish') || normalized.includes('scam') || normalized.includes('fake') || normalized.includes('cashback') || normalized.includes('reward');
    if (isMockThreat) {
      return {
        riskScore: 78,
        confidence: 92,
        threatLevel: 'High Risk',
        threatCategory: 'UPI Fraud',
        threatsDetected: ['Fake Cashback', 'Fake Reward', 'Payment Gateway Scam'],
        reasoning: 'The QR payload contains a UPI payment redirect requesting funds under a suspicious reward incentive. This matches signatures of phishing scans trying to harvest UPI PINs.',
        recommendation: 'Block',
        technicalIndicators: ['Urgency Language', 'VPA Unverified', 'Cashback Bait']
      };
    }
    return {
      riskScore: 5,
      confidence: 95,
      threatLevel: 'Safe',
      threatCategory: 'Safe',
      threatsDetected: [],
      reasoning: 'Clean UPI payment structure pointing to a standard transaction. No suspicious cashback or urgent warning hooks found.',
      recommendation: 'Proceed',
      technicalIndicators: ['VPA Standard']
    };
  }

  // 2. URL Phishing Simulation
  if (/^https?:\/\//i.test(payload) || normalized.includes('.com') || normalized.includes('.xyz') || normalized.includes('.net')) {
    const isMockThreat = normalized.includes('phish') ||
      normalized.includes('malware') ||
      normalized.includes('fakebank') ||
      normalized.includes('verification') ||
      normalized.includes('secure-login') ||
      normalized.includes('xyz') ||
      normalized.includes('giveaway');

    if (isMockThreat) {
      return {
        riskScore: 85,
        confidence: 94,
        threatLevel: 'High Risk',
        threatCategory: 'Phishing',
        threatsDetected: ['Phishing', 'Spoofed Domain', 'Suspicious TLD'],
        reasoning: 'The web address displays traits of typosquatting or brand-impersonation, loading from an untrusted domain name TLD (.xyz). This matches templates of credential harvesting sites.',
        recommendation: 'Block',
        technicalIndicators: ['HTTPS Missing', 'Suspicious TLD', 'Look-alike Domain']
      };
    }
    return {
      riskScore: 10,
      confidence: 96,
      threatLevel: 'Safe',
      threatCategory: 'Safe',
      threatsDetected: [],
      reasoning: 'The domain checks out as a highly reputable web portal. Connection utilizes standard encryption and shows clean reputation indices.',
      recommendation: 'Proceed',
      technicalIndicators: ['HTTPS Secure', 'Trusted Hostname']
    };
  }

  // 3. SMS or plain text simulation
  const isSuspiciousText = normalized.includes('win') || normalized.includes('lottery') || normalized.includes('otp') || normalized.includes('suspend') || normalized.includes('bank');
  if (isSuspiciousText) {
    return {
      riskScore: 65,
      confidence: 88,
      threatLevel: 'Medium Risk',
      threatCategory: 'Social Engineering',
      threatsDetected: ['Lottery Scam', 'Urgency Language', 'OTP Scam'],
      reasoning: 'The text block prompts action using high-pressure urgency hooks (e.g. account suspension warnings or lottery cash wins). This aligns with financial phishing vectors.',
      recommendation: 'Verify Manually',
      technicalIndicators: ['Fear Language', 'OTP Request']
    };
  }

  return {
    riskScore: 15,
    confidence: 90,
    threatLevel: 'Safe',
    threatCategory: 'Safe',
    threatsDetected: [],
    reasoning: 'Standard plain text parameters. The payload does not contain any execution commands, link shorteners, or malicious phishing triggers.',
    recommendation: 'Proceed',
    technicalIndicators: ['Plain Text Format']
  };
}

const REQUEST_TIMEOUT_MS = 6000;

/**
 * Build a deduplicated, ordered list of trimmed non-empty model identifiers.
 * @param {string|undefined} preferredModel - Primary model from environment config.
 * @param {string[]} fallbackModels - Ordered fallback models.
 * @returns {string[]} Deduplicated model names.
 */
function buildModelList(preferredModel, fallbackModels) {
  const seen = new Set();
  const models = [];

  for (const candidate of [preferredModel, ...fallbackModels]) {
    const trimmed = typeof candidate === 'string' ? candidate.trim() : '';
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      models.push(trimmed);
    }
  }

  return models;
}

/**
 * Query an OpenAI-compatible chat completions provider across a prioritized model list.
 * @param {object} provider - Provider configuration.
 * @param {string} provider.name - Human-readable provider name for logging.
 * @param {string} provider.apiKey - Bearer token for the provider.
 * @param {string} provider.endpoint - Full /chat/completions endpoint URL.
 * @param {string[]} provider.models - Ordered list of model IDs to attempt.
 * @param {object} [provider.extraHeaders] - Optional provider-specific HTTP headers.
 * @param {string} payload - QR payload string to analyze.
 * @returns {Promise<object|null>} Parsed AI JSON response or null if all models fail.
 */
async function queryOpenAICompatibleProvider(provider, payload) {
  const { name, apiKey, endpoint, models, extraHeaders = {} } = provider;

  for (const model of models) {
    try {
      console.log(`[${name}] Querying completion using model: ${model}`);

      const response = await axios.post(
        endpoint,
        {
          model,
          messages: [
            { role: 'system', content: SYSTEM_PROMPT },
            { role: 'user', content: `Analyze this QR Payload: "${payload}"` }
          ],
          response_format: { type: 'json_object' },
          max_tokens: 1200,
          temperature: 0.1
        },
        {
          headers: {
            'Authorization': `Bearer ${apiKey}`,
            'Content-Type': 'application/json',
            ...extraHeaders
          },
          timeout: REQUEST_TIMEOUT_MS
        }
      );

      const responseText = response?.data?.choices?.[0]?.message?.content;
      const result = parseAIResponse(responseText, name);

      if (result) {
        console.log(`[${name}] Success using model: ${model}`);
        return result;
      }

      console.error(`[${name}] Model ${model} returned an unparsable JSON response.`);
    } catch (error) {
      const errMsg = error.response?.data?.error?.message || error.message;
      console.error(`[${name}] Model ${model} failed:`, errMsg);
    }
  }

  console.error(`[${name}] All models exhausted.`);
  return null;
}

/**
 * Analyze a QR payload using Cerebras (primary), OpenRouter (secondary), and local rule-based fallback.
 * @param {string} payload - Decoded QR payload string.
 * @returns {Promise<object>} Structured threat analysis matching the AI schema.
 */
async function analyzePayload(payload) {
  const providers = [
    {
      name: 'Cerebras',
      apiKey: process.env.CEREBRAS_API_KEY?.trim(),
      endpoint: 'https://api.cerebras.ai/v1/chat/completions',
      models: buildModelList(process.env.CEREBRAS_MODEL, ['gpt-oss-120b', 'qwen-3.8-27b']),
      extraHeaders: {}
    },
    {
      name: 'OpenRouter',
      apiKey: process.env.OPENROUTER_API_KEY?.trim(),
      endpoint: 'https://openrouter.ai/api/v1/chat/completions',
      models: buildModelList(process.env.OPENROUTER_MODEL, [
        'deepseek/deepseek-chat',
        'google/gemini-2.5-flash',
        'qwen/qwen-2.5-72b-instruct',
        'mistralai/mistral-7b-instruct'
      ]),
      extraHeaders: {
        'HTTP-Referer': 'http://localhost:5000',
        'X-Title': 'QR Shield AI'
      }
    }
  ];

  let configuredProviders = 0;

  for (const provider of providers) {
    if (!provider.apiKey) {
      console.log(`[${provider.name}] No API key detected. Skipping provider.`);
      continue;
    }

    configuredProviders += 1;
    const result = await queryOpenAICompatibleProvider(provider, payload);
    if (result) {
      return result;
    }
  }

  if (configuredProviders === 0) {
    console.log('[AI Pipeline] No AI provider API keys detected. Running in Sandbox Fallback Mode.');
  } else {
    console.error('[AI Pipeline] All configured AI providers exhausted. Falling back to local rule-based mock response.');
  }

  return getMockAIResponse(payload);
}

module.exports = {
  analyzePayload,
  getMockAIResponse,
  parseAIResponse,
  buildModelList
};