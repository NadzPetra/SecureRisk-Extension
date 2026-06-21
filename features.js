// features.js - EXACT replica of Python feature extraction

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

function calculateEntropy(domain) {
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
  return parseFloat(entropy.toFixed(4));
}

function extractUrlFeaturesMap(url) {
  const u = url.toLowerCase().trim();
  let parsed;
  
  try {
    parsed = new URL(u);
  } catch (e) {
    return null;
  }
  
  const hostname = parsed.hostname || '';
  const domainParts = hostname.split('.');
  const tld = domainParts[domainParts.length - 1] || '';
  const domain = domainParts.length > 2 ? domainParts[domainParts.length - 2] : domainParts[0];
  const subdomain = domainParts.length > 2 ? 
    domainParts.slice(0, domainParts.length - 2).join('.') : '';
  
  const features = {};
  
  // Length features
  features['domain_length'] = hostname.length;
  features['query_length'] = parsed.search.length;
  
  // Character counts
  features['count_dots'] = (u.match(/\./g) || []).length;
  features['count_hyphens'] = (u.match(/-/g) || []).length;
  features['count_at'] = (u.match(/@/g) || []).length;
  features['count_question'] = (u.match(/\?/g) || []).length;
  features['count_and'] = (u.match(/&/g) || []).length;
  features['count_equal'] = (u.match(/=/g) || []).length;
  features['count_underscore'] = (u.match(/_/g) || []).length;
  features['count_digits'] = (u.match(/\d/g) || []).length;
  
  // Domain structure
  features['subdomain_count'] = subdomain ? subdomain.split('.').length : 0;
  features['has_www'] = subdomain.includes('www') ? 1 : 0;
  features['has_ip'] = /^\d+\.\d+\.\d+\.\d+$/.test(hostname) ? 1 : 0;
  
  // Protocol
  features['is_https'] = u.startsWith('https') ? 1 : 0;
  try {
    features['has_port'] = parsed.port ? 1 : 0;
  } catch (e) {
    features['has_port'] = 0;
  }
  
  // Suspicious indicators
  features['suspicious_keyword_count'] = SUSPICIOUS_KEYWORDS.filter(k => u.includes(k)).length;
  features['suspicious_tld'] = SUSPICIOUS_TLDS.has(tld) ? 1 : 0;
  
  // Brand hijacking
  features['brand_in_subdomain'] = 0;
  for (const brand of BRAND_NAMES) {
    if (subdomain.includes(brand) && domain !== brand) {
      features['brand_in_subdomain'] = 1;
      break;
    }
  }
  
  // Entropy
  features['domain_entropy'] = calculateEntropy(domain);
  features['digit_ratio'] = parseFloat(((u.match(/\d/g) || []).length / Math.max(domain.length, 1)).toFixed(4));
  
  // Path
  const pathParts = parsed.pathname.split('/').filter(p => p);
  features['path_depth'] = pathParts.length;
  features['has_file_ext'] = pathParts.length > 0 && pathParts[pathParts.length - 1].includes('.') ? 1 : 0;
  
  // Sort keys alphabetically
  const orderedFeatures = {};
  Object.keys(features).sort().forEach(key => {
    orderedFeatures[key] = features[key];
  });
  
  return orderedFeatures;
}

function extractDomFeaturesMap() {
  const scripts = document.querySelectorAll('script').length;
  const iframes = document.querySelectorAll('iframe').length;
  const forms = document.querySelectorAll('form');
  const inputs = document.querySelectorAll('input');
  const links = document.querySelectorAll('a[href]');
  const imgs = document.querySelectorAll('img').length;
  
  const passwordInputs = document.querySelectorAll('input[type="password"]').length;
  const hiddenInputs = document.querySelectorAll('input[type="hidden"]').length;
  
  const currentDomain = window.location.hostname;
  let externalLinks = 0;
  for (const a of links) {
    try {
      const href = new URL(a.href);
      if (href.hostname !== currentDomain) externalLinks++;
    } catch (e) {}
  }
  
  let hasFormAction = 0;
  let suspiciousForm = 0;
  for (const form of forms) {
    const action = form.getAttribute('action') || '';
    if (action && !action.startsWith('/') && !action.startsWith('#')) {
      hasFormAction = 1;
      try {
        const actionUrl = new URL(action);
        if (actionUrl.hostname !== currentDomain) suspiciousForm = 1;
      } catch (e) {}
    }
  }
  
  const metaRefresh = document.querySelectorAll('meta[http-equiv="refresh"]').length;
  
  return {
    scripts: scripts,
    iframes: iframes,
    forms: forms.length,
    inputs: inputs.length,
    password_inputs: passwordInputs,
    hidden_inputs: hiddenInputs,
    links: links.length,
    external_links: externalLinks,
    imgs: imgs,
    has_form_action: hasFormAction,
    meta_refresh: metaRefresh,
    suspicious_form: suspiciousForm
  };
}