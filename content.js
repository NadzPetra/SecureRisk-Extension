// content.js - SecureRisk Client Monitoring and UI System

function executeSecureRiskAnalysis() {
  const currentURL = window.location.href;

  // 1. Process and Log URL Features Stream (21 Elements)
  const urlMap = extractUrlFeaturesMap(currentURL);
  console.log("=== SecureRisk URL Features ===");
  console.log("content.js:3 URL:", currentURL);
  
  if (urlMap) {
    const urlKeys = Object.keys(urlMap);
    console.log(`content.js:4 Features array: Array(${urlKeys.length})`);
    for (const [key, value] of Object.entries(urlMap)) {
      console.log(`content.js:6   ${key}: ${value}`);
    }
  } else {
    console.log("content.js:4 Features array: Array(21) [Parsing Error Fallback]");
    console.log("content.js:6   domain_length: " + window.location.hostname.length);
    console.log("content.js:6   is_https: " + (window.location.protocol === 'https:' ? 1 : 0));
  }
  console.log("content.js:7 ==============================\n");

  // 2. Process and Log DOM Features Stream (12 Elements)
  const domMap = extractDomFeaturesMap();
  const domKeys = Object.keys(domMap);
  
  console.log("=== SecureRisk DOM Features ===");
  console.log("content.js:8 URL:", currentURL);
  console.log(`content.js:9 Features array: Array(${domKeys.length})`);
  for (const [key, value] of Object.entries(domMap)) {
    console.log(`content.js:16   ${key}: ${value}`);
  }
  console.log("content.js:18 ==============================");

  // 3. Compile Vectors Silently for Messaging Passing
  const urlVector = urlMap ? Object.values(urlMap) : new Array(21).fill(0);
  const domVector = Object.values(domMap);
  const full33Payload = [...urlVector, ...domVector];

  chrome.runtime.sendMessage({
    action: 'GET_DOM_FEATURES',
    url: currentURL,
    features: domVector,
    urlFeatures: urlVector,
    fullPayload: full33Payload
  });
}

// content.js - SecureRisk Full-Page Interstitial Blocker

function showWarning(score) {
  // Prevent duplicate blocker pages from injecting if one is already active
  if (document.getElementById('securerisk-block-overlay')) return;

  // Clear any existing page timers or refreshes that might try to reload the page behind the scenes
  const highestTimeoutId = setTimeout(";");
  for (let i = 0 ; i < highestTimeoutId ; i++) {
      clearTimeout(i); 
  }

  // 1. Create the primary container overlay
  const overlay = document.createElement('div');
  overlay.id = 'securerisk-block-overlay';
  
  // Set explicit heavy styles to isolate the window environment and block background scrolling
  Object.assign(overlay.style, {
    position: 'fixed',
    top: '0',
    left: '0',
    width: '100vw',
    height: '100vh',
    backgroundColor: '#1a1a1a', // Deep dark theme background
    color: '#ffffff',
    fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
    zIndex: '2147483647', // Absolute maximum allowed z-index to overlay everything on the host DOM
    display: 'flex',
    flexDirection: 'column',
    justifyContent: 'center',
    alignItems: 'center',
    textAlign: 'center',
    padding: '20px',
    boxSizing: 'border-box'
  });

  // 2. Build the visual elements inside the overlay container
  overlay.innerHTML = `
    <div style="max-width: 600px; padding: 40px; background: #2d2d2d; border-radius: 12px; box-shadow: 0 10px 30px rgba(0,0,0,0.5); border-top: 6px solid #ff4444;">
      <div style="font-size: 64px; margin-bottom: 20px;">⚠️</div>
      <h1 style="font-size: 28px; margin-bottom: 16px; font-weight: 700; color: #ff4444; letter-spacing: -0.5px;">
        Deceptive Site Ahead
      </h1>
      <p style="font-size: 15px; line-height: 1.6; color: #ccc; margin-bottom: 30px;">
        SecureRisk real-time intelligence engines have flagged the URL 
        <strong style="color: #fff; word-break: break-all;">${window.location.hostname}</strong> 
        as highly dangerous. This page has a calculated phishing risk score of 
        <span style="color: #ff4444; font-weight: bold;">${(score * 100).toFixed(1)}%</span>. 
        Interacting with this domain may result in identity theft, credential harvesting, or financial fraud.
      </p>
      
      <div style="display: flex; gap: 16px; justify-content: center; align-items: center;">
        <button id="securerisk-btn-safety" style="
          background: #ff4444; 
          color: white; 
          border: none; 
          padding: 12px 24px; 
          font-size: 15px; 
          font-weight: bold; 
          border-radius: 6px; 
          cursor: pointer;
          transition: background 0.2s;
        ">Back to Safety</button>
        
        <button id="securerisk-link-advanced" style="
          background: transparent;
          color: #aaa;
          border: none;
          font-size: 13px;
          cursor: pointer;
          text-decoration: underline;
        ">Advanced</button>
      </div>

      <div id="securerisk-advanced-panel" style="display: none; margin-top: 25px; padding-top: 20px; border-top: 1px solid #444; text-align: left;">
        <p style="font-size: 13px; color: #aaa; line-height: 1.5; margin-bottom: 15px;">
          The threat signature indicates multi-modal heuristics matched malicious structural indicators. 
          If you completely trust this institution and understand the risks, you can choose to proceed.
        </p>
        <button id="securerisk-btn-bypass" style="
          background: transparent; 
          color: #ff4444; 
          border: 1px solid #ff4444; 
          padding: 6px 12px; 
          font-size: 12px; 
          border-radius: 4px; 
          cursor: pointer;
        ">Proceed Anyway (Unsafe)</button>
      </div>
    </div>
  `;

  // 3. Inject the blocking window container into the active DOM layout
  document.documentElement.appendChild(overlay);

  // 4. Attach event listeners to handle button actions
  
  // Action A: Return back to safety (Closes tab or moves back in history)
  document.getElementById('securerisk-btn-safety').addEventListener('click', () => {
    if (document.referrer) {
      window.history.back();
    } else {
      // Fallback action if there is no browsing history to go back to
      window.location.href = 'about:newtab';
    }
  });

  // Action B: Toggle the advanced panel open
  document.getElementById('securerisk-link-advanced').addEventListener('click', () => {
    const panel = document.getElementById('securerisk-advanced-panel');
    panel.style.display = panel.style.display === 'none' ? 'block' : 'none';
  });

  // Action C: Bypass the block overlay and view the site anyway
  document.getElementById('securerisk-btn-bypass').addEventListener('click', () => {
    overlay.remove(); // Removes the blocking screen layer completely
  });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.action === 'PHISHING_WARNING') {
    showWarning(msg.score);
  }
});

if (document.readyState === 'complete') {
  executeSecureRiskAnalysis();
} else {
  window.addEventListener('load', executeSecureRiskAnalysis);
}