// admin.js - SecureRisk Admin Dashboard (CSP-Safe & Manifest V3 Compliant)

let allFeedback = [];
let allReports = [];

// Track initialization states to prevent duplicate listener attachments
let isGlobalExportBound = false;

// Check authentication on page load
function checkAuthentication() {
  const isLoggedIn = localStorage.getItem('secureRisk_authenticated');
  if (isLoggedIn !== 'true') {
    window.location.href = 'login.html';
    return false;
  }
  return true;
}

// Handle logout
function handleLogout() {
  if (confirm('Are you sure you want to logout?')) {
    localStorage.removeItem('secureRisk_authenticated');
    localStorage.removeItem('secureRisk_login_time');
    window.location.href = 'login.html';
  }
}

// Load data on startup
document.addEventListener('DOMContentLoaded', () => {
  if (!checkAuthentication()) return;
  setupEventListeners();
  
  // Load data sources cleanly exactly once at boot up
  loadData();
  loadAutomatedLoopData();

  // Secure Manifest V3 Content Security Policy Bindings
  const navBtn = document.getElementById('btn-nav-auto-loop');
  if (navBtn) {
    navBtn.addEventListener('click', (event) => {
      openTab(event, 'tab-auto-loop');
    });
  }


  // === SECURE LOGOUT BINDING ===
  const logoutBtn = document.getElementById('btn-logout'); // Make sure this matches your HTML ID
  if (logoutBtn) {
    logoutBtn.addEventListener('click', handleLogout);
    console.log("SecureRisk System: Logout event listener attached successfully.");
  }
    
  const bulkLegitBtn = document.getElementById('btn-bulk-legit');
  if (bulkLegitBtn) {
    bulkLegitBtn.addEventListener('click', () => bulkVerify('legitimate'));
  }
    
  const bulkPhishBtn = document.getElementById('btn-bulk-phish');
  if (bulkPhishBtn) {
    bulkPhishBtn.addEventListener('click', () => bulkVerify('phishing'));
  }
    
  const clearAutoBtn = document.getElementById('btn-clear-auto');
  if (clearAutoBtn) {
    clearAutoBtn.addEventListener('click', clearAutoLogs);
  }

  // FIXED: Bind the export and data wipe elements to prevent dead buttons
  const systemExportBtn = document.getElementById('btn-export-all');
  if (systemExportBtn && !isGlobalExportBound) {
    systemExportBtn.addEventListener('click', exportAllData);
  }
  
  const systemWipeBtn = document.getElementById('btn-clear-all');
  if (systemWipeBtn) {
    systemWipeBtn.addEventListener('click', clearAllData);
  }
    
  const masterCheckbox = document.getElementById('select-all-auto');
  if (masterCheckbox) {
    masterCheckbox.addEventListener('change', (event) => {
      const checkboxes = document.querySelectorAll('.auto-checkbox');
      checkboxes.forEach(cb => cb.checked = event.target.checked);
    });
  }

  // Secure Event Delegation for Dynamic Table Row Buttons
  const autoLoopTableBody = document.getElementById('auto-loop-table-body');
  if (autoLoopTableBody) {
    autoLoopTableBody.addEventListener('click', (event) => {
      const target = event.target;
      const logId = target.getAttribute('data-id');
      
      if (!logId) return; // Exit if a functional action button wasn't clicked
      
      if (target.classList.contains('action-verify')) {
        const actionLabel = target.getAttribute('data-action'); // 'legitimate' or 'phishing'
        verifySingleLog(logId, actionLabel);
      } 
      else if (target.classList.contains('action-drop')) {
        deleteAutoLog(logId);
      }
    });
  }
});

function setupEventListeners() {
  document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', (e) => {
      const tabName = e.target.dataset.tab;
      showTab(tabName);
      
      // Update active navigation state styling
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      e.target.classList.add('active');

      // FIXED: Call targeted UI rendering routines without stacking background metrics arrays
      if (tabName === 'feedback') {
        renderFeedback();
      } else if (tabName === 'auto-loop') {
        loadAutomatedLoopData(); 
      } else if (tabName === 'reports') {
        renderReports();
      } else if (tabName === 'analytics') {
        renderAnalytics();
      }
    });
  });
}

function loadData() {
  chrome.storage.local.get(['feedback_history', 'phishing_reports', 'pending_reports'], (data) => {
    // FIXED: Clear internal array caches before allocating memory variables to stop compounding doubling
    allFeedback = [];
    allReports = [];

    allFeedback = Array.isArray(data.feedback_history) ? data.feedback_history : [];
    const phishingReports = Array.isArray(data.phishing_reports) ? data.phishing_reports : [];
    const pendingReports = Array.isArray(data.pending_reports) ? data.pending_reports : [];
    allReports = [...phishingReports, ...pendingReports];
    
    updateStats();
    renderFeedback();
    renderReports();
    renderAnalytics();
  });
}

function loadAutomatedLoopData() {
  chrome.storage.local.get({ auto_visited_logs: [] }, (result) => {
    const logs = result.auto_visited_logs;
    const tableBody = document.getElementById('auto-loop-table-body');
    
    if (!tableBody) return;
    tableBody.innerHTML = ''; 
    
    if (logs.length === 0) {
      tableBody.innerHTML = `<tr><td colspan="5" style="text-align:center; color:#888;">No automated web streams captured yet. Start browsing to populate the loop automatically.</td></tr>`;
      return;
    }
    
    // Render rows in reverse chronological order (newest first)
    logs.slice().reverse().forEach(log => {
      let badgeColor = log.predicted_score < 0.3 ? '#00C851' : (log.predicted_score < 0.7 ? '#ffbb33' : '#ff4444');
      const dateStr = new Date(log.timestamp).toLocaleString();
      
      const row = document.createElement('tr');
      row.id = `row-${log.id}`;
      row.innerHTML = `
        <td><input type="checkbox" class="auto-checkbox" value="${log.id}"></td>
        <td><small>${dateStr}</small></td>
        <td><div style="max-width:350px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${escapeHtml(log.url)}">${escapeHtml(log.url)}</div></td>
        <td><span style="background:${badgeColor}; color:white; padding:3px 8px; border-radius:4px; font-size:11px; font-weight:bold;">${log.predicted_risk.toUpperCase()} (${(log.predicted_score).toFixed(2)})</span></td>
        <td>
          <button class="btn-sm btn-success action-verify" data-id="${log.id}" data-action="legitimate">✓ Legitimate</button>
          <button class="btn-sm btn-danger action-verify" data-id="${log.id}" data-action="phishing">⚠️ Phishing</button>
          <button class="btn-sm btn-secondary action-drop" data-id="${log.id}">✕ Drop</button>
        </td>
      `;
      tableBody.appendChild(row);
    });
  });
}

function toggleSelectAllAuto(master) {
  const checkboxes = document.querySelectorAll('.auto-checkbox');
  checkboxes.forEach(cb => cb.checked = master.checked);
}

// Action: Process a manual data label confirmation
function verifySingleLog(logId, groundTruthLabel) {
  chrome.storage.local.get({ auto_visited_logs: [], all_verified_training_data: [] }, (result) => {
    let logs = result.auto_visited_logs;
    let verifiedPool = result.all_verified_training_data;
    
    const targetIndex = logs.findIndex(l => l.id === logId);
    if (targetIndex > -1) {
      let targetLog = logs[targetIndex];
      
      targetLog.ground_truth = groundTruthLabel;
      targetLog.admin_verification = 'verified';
      
      verifiedPool.push(targetLog);
      logs.splice(targetIndex, 1); 
      
      chrome.storage.local.set({ 
        auto_visited_logs: logs, 
        all_verified_training_data: verifiedPool 
      }, () => {
        loadAutomatedLoopData(); 
        loadData(); // Re-render application stats metrics panel cleanly
      });
    }
  });
}

// Action: Batch process multiple selected records simultaneously
function bulkVerify(groundTruthLabel) {
  const selectedCheckboxes = document.querySelectorAll('.auto-checkbox:checked');
  if (selectedCheckboxes.length === 0) {
    alert('Please select at least one row to execute bulk labeling.');
    return;
  }
    
  const idsToProcess = Array.from(selectedCheckboxes).map(cb => cb.value);
    
  chrome.storage.local.get({ auto_visited_logs: [], all_verified_training_data: [] }, (result) => {
    let logs = result.auto_visited_logs;
    let verifiedPool = result.all_verified_training_data;
        
    idsToProcess.forEach(id => {
      const index = logs.findIndex(l => l.id === id);
      if (index > -1) {
        let targetLog = logs[index];
        targetLog.ground_truth = groundTruthLabel;
        targetLog.admin_verification = 'verified';
                
        verifiedPool.push(targetLog);
      }
    });
        
    let updatedLogs = logs.filter(l => !idsToProcess.includes(l.id));
        
    chrome.storage.local.set({
      auto_visited_logs: updatedLogs,
      all_verified_training_data: verifiedPool
    }, () => {
      const masterCheck = document.getElementById('select-all-auto');
      if (masterCheck) masterCheck.checked = false;
      loadAutomatedLoopData();
      loadData();
      alert(`Successfully labeled ${idsToProcess.length} elements as ${groundTruthLabel.toUpperCase()}.`);
    });
  });
}

function deleteAutoLog(logId) {
  chrome.storage.local.get({ auto_visited_logs: [] }, (result) => {
    let logs = result.auto_visited_logs.filter(l => l.id !== logId);
    chrome.storage.local.set({ auto_visited_logs: logs }, () => { loadAutomatedLoopData(); });
  });
}

function clearAutoLogs() {
  if (confirm("Are you sure you want to completely flush the unverified automated feedback stream pool?")) {
    chrome.storage.local.set({ auto_visited_logs: [] }, () => { loadAutomatedLoopData(); });
  }
}

function updateStats() {
  const totalFeedback = allFeedback.length;
  const correctCount = totalFeedback > 0 ? allFeedback.filter(f => f.feedback === 'correct').length : 0;
  const accuracy = totalFeedback > 0 ? ((correctCount / totalFeedback) * 100).toFixed(1) : 0;
  
  document.getElementById('stat-accuracy').textContent = accuracy + '%';
  document.getElementById('accuracy-bar').style.width = accuracy + '%';
  
  document.getElementById('stat-feedback').textContent = totalFeedback;
  document.getElementById('stat-reports').textContent = allReports.length;
  document.getElementById('stat-pending').textContent = 
    allReports.filter(r => r.status === 'pending_review' || !r.status).length;
}

function showTab(tabName) {
  const feedbackTab = document.getElementById('tab-feedback');
  const reportsTab = document.getElementById('tab-reports');
  const analyticsTab = document.getElementById('tab-analytics');
  const autoLoopTab = document.getElementById('tab-auto-loop');

  if (feedbackTab) feedbackTab.style.display = 'none';
  if (reportsTab) reportsTab.style.display = 'none';
  if (analyticsTab) analyticsTab.style.display = 'none';
  if (autoLoopTab) autoLoopTab.style.display = 'none';
  
  const targetTab = document.getElementById('tab-' + tabName);
  if (targetTab) targetTab.style.display = 'block';
}

function renderFeedback() {
  const filterElement = document.getElementById('feedback-filter');
  const typeElement = document.getElementById('feedback-type');
  
  const filter = filterElement ? filterElement.value.toLowerCase() : '';
  const typeFilter = typeElement ? typeElement.value : 'all';
  
  let filtered = allFeedback;
  
  if (filter) {
    filtered = filtered.filter(f => f.url && f.url.toLowerCase().includes(filter));
  }
  
  if (typeFilter !== 'all') {
    filtered = filtered.filter(f => f.feedback === typeFilter);
  }
  
  const container = document.getElementById('feedback-table');
  if (!container) return;
  
  if (filtered.length === 0) {
    container.innerHTML = '<div class="empty-state">No feedback data available</div>';
    return;
  }
  
  const rows = filtered.slice().reverse().map(f => `
    <tr>
      <td class="url-cell" title="${escapeHtml(f.url)}">${escapeHtml(f.url)}</td>
      <td>${f.score !== undefined ? (f.score * 100).toFixed(1) + '%' : 'N/A'}</td>
      <td><span class="badge badge-${f.feedback}">${f.feedback === 'correct' ? '✓ Correct' : '✗ Wrong'}</span></td>
      <td><span class="badge badge-${f.userLabel === 'phishing' ? 'phishing' : 'legit'}">${f.userLabel || 'unknown'}</span></td>
      <td>${f.timestamp ? new Date(f.timestamp).toLocaleString() : 'N/A'}</td>
    </tr>
  `).join('');
  
  container.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>URL</th>
          <th>Score</th>
          <th>Feedback</th>
          <th>User Label</th>
          <th>Date</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  `;
}

/*function renderReports() {
  const filterElement = document.getElementById('report-filter');
  const statusElement = document.getElementById('report-status');
  
  const filter = filterElement ? filterElement.value.toLowerCase() : '';
  const statusFilter = statusElement ? statusElement.value : 'all';
  
  let filtered = allReports;
  
  if (filter) {
    filtered = filtered.filter(r => r.url && r.url.toLowerCase().includes(filter));
  }
  
  if (statusFilter !== 'all') {
    filtered = filtered.filter(r => (r.status || 'pending_review') === statusFilter);
  }
  
  const container = document.getElementById('reports-table');
  if (!container) return;
  
  if (filtered.length === 0) {
    container.innerHTML = '<div class="empty-state">No reports data processed</div>';
    return;
  }
  
  const rows = filtered.slice().reverse().map((r, idx) => `
    <tr>
      <td class="url-cell" title="${escapeHtml(r.url)}">${escapeHtml(r.url)}</td>
      <td>${r.notes ? escapeHtml(r.notes.substring(0, 50)) + '...' : '-'}</td>
      <td><span class="badge badge-${r.status || 'pending'}">${r.status || 'pending_review'}</span></td>
      <td>${r.modelPrediction !== undefined ? (r.modelPrediction * 100).toFixed(1) + '%' : 'N/A'}</td>
      <td>${r.timestamp ? new Date(r.timestamp).toLocaleString() : 'N/A'}</td>
      <td>
        <div class="actions">
          <button class="btn btn-approve" data-ts="${r.timestamp}" data-action="approve">✓</button>
          <button class="btn btn-reject" data-ts="${r.timestamp}" data-action="reject">✗</button>
        </div>
      </td>
    </tr>
  `).join('');
  
  container.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>URL</th>
          <th>Notes</th>
          <th>Status</th>
          <th>Model Score</th>
          <th>Date</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  `;
  
  container.querySelectorAll('.btn-approve, .btn-reject').forEach(btn => {
    btn.addEventListener('click', (e) => {
      const timestamp = parseInt(e.target.dataset.ts);
      const action = e.target.dataset.action;
      updateReportStatus(timestamp, action === 'approve' ? 'approved' : 'rejected');
    });
  });
}

function renderAnalytics() {
  const container = document.getElementById('analytics-content');
  if (!container) return;
  
  const totalFeedback = allFeedback.length;
  const correctCount = totalFeedback > 0 ? allFeedback.filter(f => f.feedback === 'correct').length : 0;
  
  const falsePositives = totalFeedback > 0 ? allFeedback.filter(f => f.feedback === 'wrong' && f.score > 0.5).length : 0;
  const falseNegatives = totalFeedback > 0 ? allFeedback.filter(f => f.feedback === 'wrong' && f.score <= 0.5).length : 0;
  
  const scoreDistribution = {
    low: totalFeedback > 0 ? allFeedback.filter(f => f.score < 0.3).length : 0,
    medium: totalFeedback > 0 ? allFeedback.filter(f => f.score >= 0.3 && f.score < 0.7).length : 0,
    high: totalFeedback > 0 ? allFeedback.filter(f => f.score >= 0.7).length : 0
  };
  
  container.innerHTML = `
    <div class="stats-grid" style="margin-bottom: 20px;">
      <div class="stat-card">
        <h3>False Positives</h3>
        <div class="stat-value" style="color: #ff4444;">${falsePositives}</div>
        <p style="font-size: 12px; color: #666;">Legit sites flagged as phishing</p>
      </div>
      <div class="stat-card">
        <h3>False Negatives</h3>
        <div class="stat-value" style="color: #ff9800;">${falseNegatives}</div>
        <p style="font-size: 12px; color: #666;">Phishing sites missed</p>
      </div>
    </div>
    
    <h3 style="margin-bottom: 15px;">Score Distribution</h3>
    <div style="margin-bottom: 20px;">
      <div style="display: flex; justify-content: space-between; margin-bottom: 5px;">
        <span>Low Risk (0-30%)</span>
        <span>${scoreDistribution.low}</span>
      </div>
      <div class="chart-bar">
        <div class="chart-fill" style="width: ${totalFeedback > 0 ? (scoreDistribution.low/totalFeedback*100) : 0}%; background: #00C851;"></div>
      </div>
    </div>
    <div style="margin-bottom: 20px;">
      <div style="display: flex; justify-content: space-between; margin-bottom: 5px;">
        <span>Medium Risk (30-70%)</span>
        <span>${scoreDistribution.medium}</span>
      </div>
      <div class="chart-bar">
        <div class="chart-fill" style="width: ${totalFeedback > 0 ? (scoreDistribution.medium/totalFeedback*100) : 0}%; background: #ff9800;"></div>
      </div>
    </div>
    <div style="margin-bottom: 20px;">
      <div style="display: flex; justify-content: space-between; margin-bottom: 5px;">
        <span>High Risk (70-100%)</span>
        <span>${scoreDistribution.high}</span>
      </div>
      <div class="chart-bar">
        <div class="chart-fill" style="width: ${totalFeedback > 0 ? (scoreDistribution.high/totalFeedback*100) : 0}%; background: #ff4444;"></div>
      </div>
    </div>
    
    <h3 style="margin-bottom: 15px;">Top Misclassified URLs</h3>
    <div class="table-container">
      ${renderMisclassifiedTable()}
    </div>
  `;
}*/

function renderMisclassifiedTable() {
  const wrong = allFeedback.filter(f => f.feedback === 'wrong').slice(-10).reverse();
  
  if (wrong.length === 0) {
    return '<div class="empty-state">No misclassifications recorded</div>';
  }
  
  const rows = wrong.map(f => `
    <tr>
      <td class="url-cell">${escapeHtml(f.url)}</td>
      <td>${f.score !== undefined ? (f.score * 100).toFixed(1) + '%' : 'N/A'}</td>
      <td><span class="badge badge-${f.userLabel === 'phishing' ? 'phishing' : 'legit'}">${f.userLabel || 'unknown'}</span></td>
      <td>${f.timestamp ? new Date(f.timestamp).toLocaleDateString() : 'N/A'}</td>
    </tr>
  `).join('');
  
  return `
    <table>
      <thead>
        <tr>
          <th>URL</th>
          <th>Score</th>
          <th>Should Be</th>
          <th>Date</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  `;
}

function updateReportStatus(timestamp, status) {
  const report = allReports.find(r => r.timestamp === timestamp);
  if (report) {
    report.status = status;
    
    const phishingReports = allReports.filter(r => r.type === 'user_report' || !r.type);
    const pendingReports = allReports.filter(r => r.type && r.type !== 'user_report');
    
    chrome.storage.local.set({
      phishing_reports: phishingReports,
      pending_reports: pendingReports
    }, () => {
      loadData();
    });
  }
}

// FIXED: Clean export loop that matches your JSON dataset formatting
function exportAllData() {
  console.log("Exporting dataset logs...");
  chrome.storage.local.get({ feedback_history: [], all_verified_training_data: [] }, (result) => {
    const exportData = {
      exportDate: new Date().toISOString(),
      system_meta: {
        project: "SecureRisk ML Inference System",
        compiled_samples: result.all_verified_training_data.length
      },
      user_popup_feedback: result.feedback_history,
      verified_automated_training_pool: result.all_verified_training_data
    };
    
    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `securerisk_retraining_dataset_${new Date().toISOString().split('T')[0]}.json`;
    document.body.appendChild(a); // Manifest V3 DOM injection protection requirement
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  });
}

function clearAllData() {
  if (!confirm('⚠️ WARNING: This will delete ALL feedback and reports. This cannot be undone. Continue?')) {
    return;
  }
  
  chrome.storage.local.remove(['feedback_history', 'phishing_reports', 'pending_reports', 'auto_visited_logs', 'all_verified_training_data'], () => {
    allFeedback = [];
    allReports = [];
    loadData();
    loadAutomatedLoopData();
    alert('All telemetry databases cleared successfully');
  });
}

function escapeHtml(text) {
  if (!text) return '';
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}