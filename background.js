// background.js - SecureRisk with Python ML Backend

const API_BASE_URL = 'http://localhost:8000';
const API_KEY = 'SecureRiskAPIKey2026';

// ============================================
// FEATURE EXTRACTION
// ============================================

const SUSPICIOUS_KEYWORDS = [
  'login', 'update', 'verify', 'secure', 'bank', 'account', 
  'confirm', 'password', 'credential', 'authenticate', 'security',
  'signin', 'limited', 'suspended', 'unusual'
];

const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'top', 'xyz', 'club', 'online',
  'site', 'work', 'click', 'link', 'download'
]);

const BRAND_NAMES = [
  'paypal', 'apple', 'microsoft', 'amazon', 'google', 'facebook',
  'netflix', 'chase', 'wellsfargo', 'bankofamerica', 'citi', 'amex'
];

function extractUrlFeatures(url) {
  const u = url.toLowerCase().trim();
  let parsed;
  
  try {
    parsed = new URL(u);
  } catch (e) {
    return { features: new Array(22).fill(0), names: [], rawFeatures: {} };
  }
  
  const hostname = parsed.hostname || '';
  const domainParts = hostname.split('.');
  const tld = domainParts[domainParts.length - 1] || '';
  const domain = domainParts.length > 2 ? domainParts[domainParts.length - 2] : domainParts[0];
  const subdomain = domainParts.length > 2 ? 
    domainParts.slice(0, domainParts.length - 2).join('.') : '';
  
  const features = {};
  
  features['domain_length'] = hostname.length;
  features['query_length'] = parsed.search.length;
  
  features['count_dots'] = (u.match(/\./g) || []).length;
  features['count_hyphens'] = (u.match(/-/g) || []).length;
  features['count_at'] = (u.match(/@/g) || []).length;
  features['count_question'] = (u.match(/\?/g) || []).length;
  features['count_and'] = (u.match(/&/g) || []).length;
  features['count_equal'] = (u.match(/=/g) || []).length;
  features['count_underscore'] = (u.match(/_/g) || []).length;
  features['count_digits'] = (u.match(/\d/g) || []).length;
  features['has_www'] = hostname.startsWith('www.') ? 1 : 0;
  features['subdomain_count'] = subdomain ? subdomain.split('.').length : 0;
  features['has_ip'] = /^\d+\.\d+\.\d+\.\d+$/.test(hostname) ? 1 : 0;
  
  features['is_https'] = u.startsWith('https') ? 1 : 0;
  try {
    features['has_port'] = parsed.port ? 1 : 0;
  } catch (e) {
    features['has_port'] = 0;
  }
  
  features['suspicious_keyword_count'] = SUSPICIOUS_KEYWORDS.filter(k => u.includes(k)).length;
  features['suspicious_tld'] = SUSPICIOUS_TLDS.has(tld) ? 1 : 0;
  
  features['brand_in_subdomain'] = 0;
  for (const brand of BRAND_NAMES) {
    if (subdomain.includes(brand) && domain !== brand) {
      features['brand_in_subdomain'] = 1;
      break;
    }
  }
  
  const charCounts = {};
  for (const c of domain) {
    charCounts[c] = (charCounts[c] || 0) + 1;
  }
  const domainLen = domain.length || 1;
  let entropy = 0;
  for (const count of Object.values(charCounts)) {
    const p = count / domainLen;
    entropy -= p * Math.log2(p);
  }
  features['domain_entropy'] = entropy;
  
  features['digit_ratio'] = (u.match(/\d/g) || []).length / Math.max(domain.length, 1);
  
  const pathParts = parsed.pathname.split('/').filter(p => p);
  features['path_depth'] = pathParts.length;
  features['has_file_ext'] = pathParts.length > 0 && pathParts[pathParts.length - 1].includes('.') ? 1 : 0;
  
  const orderedNames = Object.keys(features).sort();
  return {
    features: orderedNames.map(name => features[name]),
    names: orderedNames,
    rawFeatures: features
  };
}

// ============================================
// LOAD METADATA
// ============================================

let urlScaler = null;
let contentScaler = null;

async function initModels() {
  try {
    console.log('=== SECURERISK LOADING ===');
    const metaResponse = await fetch(chrome.runtime.getURL('model_metadata.json'));
    if (!metaResponse.ok) {
      throw new Error('Metadata not found: ' + metaResponse.status);
    }
    const meta = await metaResponse.json();
    urlScaler = meta.url.scaler;
    contentScaler = meta.content.scaler;
    console.log('Scalers loaded === SECURERISK READY ===');
  } catch (err) {
    console.error('=== SECURERISK LOAD FAILED ===', err);
    chrome.action.setBadgeText({ text: 'ERR' });
    chrome.action.setBadgeBackgroundColor({ color: '#999' });
  }
}

// ============================================
// API PREDICTION
// ============================================

async function predictPhishing(url, contentFeatures) {
  const urlData = extractUrlFeatures(url);

  const urlFeatureDict = {};
  const urlFeatureNames = [
    "brand_in_subdomain", "count_and", "count_at",
    "count_digits", "count_dots", "count_equal",
    "count_hyphens", "count_question","count_underscore",
    "digit_ratio", "domain_entropy", "domain_length", "has_file_ext",
    "has_ip", "has_port", "is_https","has_www", "path_depth",
    "query_length", "subdomain_count", "suspicious_keyword_count",
    "suspicious_tld"
  ];
  
  urlFeatureNames.forEach((name) => {
    urlFeatureDict[name] = urlData.rawFeatures[name] || 0;
  });
  
  let contentFeatureDict = null;
  if (contentFeatures) {
    const contentNames = [
      "scripts", "iframes", "forms", "inputs", "password_inputs",
      "hidden_inputs", "links", "external_links", "imgs",
      "has_form_action", "meta_refresh", "suspicious_form"
    ];
    contentFeatureDict = {};
    contentNames.forEach((name, i) => {
      contentFeatureDict[name] = contentFeatures[i] || 0;
    });
  }
  
  try {
    const response = await fetch(`${API_BASE_URL}/predict`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${API_KEY}`
      },
      body: JSON.stringify({
        url: url,
        url_features: urlFeatureDict,
        content_features: contentFeatureDict
      })
    });
    
    if (!response.ok) {
      throw new Error(`API error: ${response.status}`);
    }
    
    const result = await response.json();
    
    return {
      finalScore: result.phishing_score,
      urlScore: result.url_contribution,
      contentScore: result.content_contribution || 0.5,
      reasons: result.reasons || [],
      riskLevel: result.risk_level || 'unknown',
      confidence: result.confidence || 0.0
    };
    
  } catch (err) {
    console.error('API prediction failed, dropping to fallback heuristics:', err.message);
    return heuristicPredict(url, urlData.rawFeatures);
  }
}

function heuristicPredict(url, rawFeatures) {
  let score = 0.0;
  score += (rawFeatures.suspicious_tld || 0) * 0.3;
  score += Math.min((rawFeatures.suspicious_keyword_count || 0) * 0.1, 0.3);
  score += (rawFeatures.brand_in_subdomain || 0) * 0.2;
  score += (rawFeatures.has_ip || 0) * 0.15;
  score += (1 - (rawFeatures.is_https || 1)) * 0.1;
  score += Math.min((rawFeatures.domain_entropy || 0) / 10, 0.1);
  return {
    finalScore: Math.min(score, 1.0),
    urlScore: Math.min(score, 1.0),
    contentScore: 0.5,
    reasons: generatePhishingReasons(url, rawFeatures, Math.min(score, 1.0)),
    riskLevel: score > 0.6 ? 'high' : score > 0.3 ? 'medium' : 'low',
    confidence: 0.5
  };
}

function generatePhishingReasons(url, rawFeatures, score) {
  const reasons = [];
  const u = url.toLowerCase();
  
  if (score < 0.3) {
    const positive = [];
    if (rawFeatures.is_https === 1) positive.push('HTTPS');
    if (rawFeatures.suspicious_tld === 0) positive.push('common TLD');
    if (rawFeatures.suspicious_keyword_count === 0) positive.push('no suspicious keywords');
    if (positive.length > 0) {
      reasons.push('Positive indicators: ' + positive.join(', '));
    }
    return reasons;
  }
  
  if (rawFeatures.suspicious_tld === 1) reasons.push('Uses suspicious top-level domain');
  if (rawFeatures.suspicious_keyword_count > 0) {
    const found = SUSPICIOUS_KEYWORDS.filter(k => u.includes(k));
    reasons.push('Contains suspicious keywords: ' + found.join(', '));
  }
  if (rawFeatures.brand_in_subdomain === 1) reasons.push('Brand name appears in subdomain');
  if (rawFeatures.has_ip === 1) reasons.push('Uses IP address instead of domain name');
  if (rawFeatures.is_https === 0) reasons.push('Not using HTTPS encryption');
  if (rawFeatures.count_hyphens > 3) reasons.push('Excessive hyphens in URL');
  if (rawFeatures.domain_entropy > 2.5) reasons.push('Domain has high entropy');
  
  if (reasons.length === 0 && score > 0.7) reasons.push('Multiple suspicious patterns detected');
  return reasons.slice(0, 5);
}

// ============================================
// NAVIGATION
// ============================================

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  if (!details.url.startsWith('http')) return;
  
  try {
    const result = await predictPhishing(details.url, null);
    
    await chrome.storage.session.set({
      ['result_' + details.tabId]: {
        url: details.url,
        score: result.finalScore,
        reasons: result.reasons,
        timestamp: Date.now()
      }
    });
    
    updateBadge(details.tabId, result.finalScore);
    
    if (result.finalScore > 0.85) {
      // Small timeout buffer ensures content.js listeners are awake before calling injection
      setTimeout(() => {
        chrome.tabs.sendMessage(details.tabId, {
          action: 'PHISHING_WARNING',
          score: result.finalScore,
          url: details.url
        }).catch(() => {});
      }, 350);
    }
  } catch (err) {
    console.error('Navigation mapping tracking failed:', err.message);
  }
}, { url: [{ schemes: ['http', 'https'] }] });

// ============================================
// PIPELINE STREAM LOGGING ENGINE (THE LOOP)
// ============================================

function saveVisitedSiteToLoop(url, backendResult, urlFeatures, contentFeatures) {
  chrome.storage.local.get({ auto_visited_logs: [] }, (result) => {
    let logs = result.auto_visited_logs;
    
    // CRITICAL DEDUPLICATION DEBOUNCER: Drop operation if an identical URL was tracked < 2.5 seconds ago
    const timestampThresholdMs = 2500;
    const currentTimestamp = Date.now();
    
    const isDuplicateMatch = logs.some(entry => 
      entry.url === url && 
      (currentTimestamp - new Date(entry.timestamp).getTime()) < timestampThresholdMs
    );
    
    if (isDuplicateMatch) {
      console.warn("SecureRisk Pipeline: Suppressed duplicated telemetry capture attempt for target domain:", url);
      return; 
    }

    const newLogEntry = {
      id: 'auto_' + currentTimestamp + '_' + Math.random().toString(36).substr(2, 5),
      timestamp: new Date().toISOString(),
      url: url,
      predicted_score: backendResult.finalScore, 
      predicted_risk: backendResult.riskLevel,    
      confidence: backendResult.confidence,
      features: {
        url_features: urlFeatures,
        content_features: contentFeatures
      },
      admin_verification: 'pending' 
    };

    if (logs.length >= 2000) {
      logs.shift(); 
    }
    
    logs.push(newLogEntry);
    chrome.storage.local.set({ auto_visited_logs: logs });
  });
}

// ============================================
// MESSAGE HANDLER
// ============================================

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  
  if (msg.action === 'GET_DOM_FEATURES') {
    const urlData = extractUrlFeatures(msg.url);
    
    predictPhishing(msg.url, msg.features).then(result => {
      chrome.storage.session.set({
        ['result_' + sender.tab.id]: {
          url: msg.url,
          score: result.finalScore,
          reasons: result.reasons,
          timestamp: Date.now()
        }
      });
      
      updateBadge(sender.tab.id, result.finalScore);
      sendResponse(result);
      
      saveVisitedSiteToLoop(msg.url, result, urlData.rawFeatures, msg.features);
    }).catch(err => {
      console.error('DOM feature prediction sequence tracking error:', err);
      sendResponse({ error: err.message, finalScore: 0.5 });
    });
    
    return true; 
  }
  
  if (msg.action === 'GET_CURRENT_SCORE') {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      if (tabs[0]) {
        const data = await chrome.storage.session.get('result_' + tabs[0].id);
        const result = data['result_' + tabs[0].id];
        sendResponse(result || { score: 0, url: tabs[0].url });
      } else {
        sendResponse({ score: 0, url: '' });
      }
    });
    return true;
  }
  
  if (msg.action === 'SUBMIT_FEEDBACK') {
    chrome.storage.local.get({ feedback_history: [] }, (data) => {
      let history = data.feedback_history;
      
      // DEDUPLICATION DEBOUNCER: Drop duplicate popup evaluation entries
      const isDupFeedback = history.some(f => f.url === msg.data.url && Math.abs(f.timestamp - msg.data.timestamp) < 2500);
      if (isDupFeedback) return;

      history.push(msg.data);
      if (history.length > 1000) history.shift();
      chrome.storage.local.set({ feedback_history: history }, () => {
        sendResponse({ success: true });
      });
    });
    return true;
  }
  
  if (msg.action === 'SUBMIT_PHISHING_REPORT') {
    chrome.storage.local.get({ phishing_reports: [] }, (data) => {
      let reports = data.phishing_reports;
      
      const isDupReport = reports.some(r => r.url === msg.data.url && Math.abs(r.timestamp - msg.data.timestamp) < 2500);
      if (isDupReport) return;

      reports.push(msg.data);
      if (reports.length > 500) reports.shift();
      chrome.storage.local.set({ phishing_reports: reports }, () => {
        sendResponse({ success: true });
      });
    });
    return true;
  }
});

// ============================================
// BADGE
// ============================================

function updateBadge(tabId, score) {
  let color, text;
  if (score < 0.3) {
    color = '#00C851'; text = '✓';
  } else if (score < 0.7) {
    color = '#ffbb33'; text = '?';
  } else {
    color = '#ff4444'; text = '!';
  }
  
  chrome.action.setBadgeBackgroundColor({ color: color, tabId: tabId });
  chrome.action.setBadgeText({ text: text, tabId: tabId });
}

// ============================================
// INIT
// ============================================

initModels();