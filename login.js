// login.js - SecureRisk Admin Login

// Default credentials (you should change these!)
const DEFAULT_USERNAME = 'admin';
const DEFAULT_PASSWORD = '12345678';

document.addEventListener('DOMContentLoaded', () => {
  // Check if already logged in
  checkAuthentication();
  
  // Setup login form
  const loginForm = document.getElementById('login-form');
  loginForm.addEventListener('submit', handleLogin);
  
  // Focus on username input
  document.getElementById('username').focus();
});

function checkAuthentication() {
  const isLoggedIn = localStorage.getItem('secureRisk_authenticated');
  if (isLoggedIn === 'true') {
    // Redirect to admin page if already logged in
    window.location.href = 'admin.html';
  }
}

function handleLogin(e) {
  e.preventDefault();
  
  const username = document.getElementById('username').value.trim();
  const password = document.getElementById('password').value;
  const errorMessage = document.getElementById('error-message');
  
  // Validate credentials
  if (username === DEFAULT_USERNAME && password === DEFAULT_PASSWORD) {
    // Set authentication token
    localStorage.setItem('secureRisk_authenticated', 'true');
    localStorage.setItem('secureRisk_login_time', new Date().toISOString());
    
    // Redirect to admin page
    window.location.href = 'admin.html';
  } else {
    // Show error message
    errorMessage.textContent = 'Invalid username or password. Please try again.';
    errorMessage.classList.add('show');
    
    // Clear password field
    document.getElementById('password').value = '';
    document.getElementById('username').focus();
  }
}

// Optional: Logout function for use in admin.js
function logout() {
  localStorage.removeItem('secureRisk_authenticated');
  localStorage.removeItem('secureRisk_login_time');
  window.location.href = 'login.html';
}
