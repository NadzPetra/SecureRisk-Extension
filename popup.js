// popup.js - SecureRisk Popup

document.addEventListener('DOMContentLoaded', async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  
  chrome.runtime.sendMessage({ action: 'GET_CURRENT_SCORE' }, (result) => {
    renderPopup(result || { score: 0, url: tab.url });
  });
});

function renderPopup(data) {
  const score = data.score || 0;
  const url = data.url || 'Unknown';
  const percentage = (score * 100).toFixed(1);
  const reasons = data.reasons || [];
  
  let statusClass, statusBg, statusText, fillColor;
  
  if (score < 0.3) {
    statusClass = 'safe';
    statusBg = 'safe-bg';
    statusText = 'Safe';
    fillColor = '#00C851';
  } else if (score < 0.7) {
    statusClass = 'suspicious';
    statusBg = 'suspicious-bg';
    statusText = 'Suspicious';
    fillColor = '#ff9800';
  } else {
    statusClass = 'dangerous';
    statusBg = 'dangerous-bg';
    statusText = 'Dangerous';
    fillColor = '#ff4444';
  }
  
  const feedbackKey = 'fb_' + btoa(url).replace(/[^a-zA-Z0-9]/g, '').substring(0, 20);
  
  chrome.storage.local.get([feedbackKey], (storage) => {
    const existingFeedback = storage[feedbackKey];
    
    const feedbackHtml = existingFeedback ? 
      '<div class="feedback-status">You marked this as ' + existingFeedback.toUpperCase() + '</div>' :
      '<div class="feedback-buttons">' +
        '<button class="feedback-btn" id="btn-correct">Yes</button>' +
        '<button class="feedback-btn" id="btn-wrong">No</button>' +
      '</div>';
    
    // Generate reasons HTML
    let reasonsHtml = '';
    if (reasons.length > 0 && score > 0.3) {
      reasonsHtml = '<div class="reasons-section">' +
        '<div class="reasons-title">Why this score?</div>' +
        '<ul class="reasons-list">' +
        reasons.map(reason => '<li>' + escapeHtml(reason) + '</li>').join('') +
        '</ul></div>';
    }
    
    document.getElementById('app').innerHTML = 
      '<div class="header">' +
        '<svg class="shield" viewBox="0 0 24 24" fill="' + fillColor + '" width="32" height="32">' +
          '<path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z"/>' +
        '</svg>' +
        '<h1>SecureRisk</h1>' +
      '</div>' +
      
      '<div class="url-box">' + escapeHtml(url) + '</div>' +
      
      '<div class="score-container">' +
        '<div>Phishing Risk Score</div>' +
        '<div class="score-value ' + statusClass + '">' + percentage + '%</div>' +
        '<span class="score-label ' + statusBg + '">' + statusText + '</span>' +
        '<div class="progress-bar">' +
          '<div class="progress-fill" style="width: ' + percentage + '%; background: ' + fillColor + ';"></div>' +
        '</div>' +
      '</div>' +
      
      reasonsHtml +
      
      '<div class="feedback-section">' +
        '<div class="feedback-title">Was this detection accurate?</div>' +
        '<div id="feedback-area">' + feedbackHtml + '</div>' +
      '</div>' +
      
      '<div class="report-section">' +
        '<div class="feedback-title" style="color: #c62828;">Report New Phishing Site</div>' +
        '<input type="text" class="report-input" id="report-url" placeholder="https://suspicious-site.com">' +
        '<textarea class="report-textarea" id="report-notes" placeholder="Why is this phishing? (optional)"></textarea>' +
        '<button class="btn btn-report" id="btn-report">Report Phishing Site</button>' +
        '<div id="report-status"></div>' +
      '</div>' +
      
      '<button class="btn btn-admin" id="btn-admin">Open Admin Dashboard</button>';
    
    // Store for handlers
    window.currentUrl = url;
    window.currentScore = score;
    window.feedbackKey = feedbackKey;
    
    // Attach event listeners
    attachEventListeners();
  });
}

function attachEventListeners() {
  const btnCorrect = document.getElementById('btn-correct');
  const btnWrong = document.getElementById('btn-wrong');
  const btnReport = document.getElementById('btn-report');
  const btnAdmin = document.getElementById('btn-admin');
  
  if (btnCorrect) {
    btnCorrect.addEventListener('click', () => submitFeedback('correct'));
  }
  
  if (btnWrong) {
    btnWrong.addEventListener('click', () => submitFeedback('wrong'));
  }
  
  if (btnReport) {
    btnReport.addEventListener('click', submitReport);
  }
  
  if (btnAdmin) {
    btnAdmin.addEventListener('click', openAdmin);
  }
}

function submitFeedback(type) {
  const url = window.currentUrl;
  const score = window.currentScore;
  const key = window.feedbackKey;
  
  const feedbackData = {
    url: url,
    score: score,
    feedback: type,
    timestamp: Date.now(),
    userLabel: type === 'correct' ? 
      (score > 0.5 ? 'phishing' : 'legitimate') : 
      (score > 0.5 ? 'legitimate' : 'phishing')
  };
  
  chrome.storage.local.set({ [key]: type });
  
  chrome.storage.local.get('feedback_history', (data) => {
    const history = Array.isArray(data.feedback_history) ? data.feedback_history : [];
    history.push(feedbackData);
    
    if (history.length > 1000) history.shift();
    
    chrome.storage.local.set({ feedback_history: history }, () => {
      document.getElementById('feedback-area').innerHTML = 
        '<div class="feedback-status">You marked this as ' + type.toUpperCase() + '. Thank you!</div>';
      
      chrome.runtime.sendMessage({
        action: 'SUBMIT_FEEDBACK',
        data: feedbackData
      });
    });
  });
}

/*function submitReport() {
  const urlInput = document.getElementById('report-url');
  const notesInput = document.getElementById('report-notes');
  const statusDiv = document.getElementById('report-status');
  
  let url = urlInput.value.trim();
  const notes = notesInput.value.trim();
  
  if (!url) {
    statusDiv.innerHTML = '<span style="color: #ff4444;">Please enter a URL</span>';
    return;
  }
  
  if (!url.startsWith('http://') && !url.startsWith('https://')) {
    url = 'https://' + url;
  }
  
  try {
    new URL(url);
  } catch (e) {
    statusDiv.innerHTML = '<span style="color: #ff4444;">Invalid URL</span>';
    return;
  }
  
  const btn = document.getElementById('btn-report');
  btn.disabled = true;
  btn.textContent = 'Submitting...';
  
  const reportData = {
    type: 'user_report',
    url: url,
    notes: notes,
    timestamp: Date.now(),
    status: 'pending_review'
  };
  
  chrome.storage.local.get('phishing_reports', (data) => {
    const reports = Array.isArray(data.phishing_reports) ? data.phishing_reports : [];
    reports.push(reportData);
    
    if (reports.length > 500) reports.shift();
    
    chrome.storage.local.set({ phishing_reports: reports }, () => {
      btn.disabled = false;
      btn.textContent = 'Report Phishing Site';
      statusDiv.innerHTML = '<span style="color: #00C851;">Report submitted! Thank you.</span>';
      urlInput.value = '';
      notesInput.value = '';
    });
  });
}*/

function openAdmin() {
  chrome.tabs.create({ url: chrome.runtime.getURL('admin.html') });
}

function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text || '';
  return div.innerHTML;
}