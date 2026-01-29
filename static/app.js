// ZeroGate Frontend JavaScript

// Check auth status and update navbar
function checkAuth() {
    const token = localStorage.getItem('token');
    return !!token;
}

// Logout function
function logout() {
    localStorage.removeItem('token');
    window.location.href = '/';
}

// API helper
async function api(endpoint, options = {}) {
    const token = localStorage.getItem('token');
    const headers = {
        'Content-Type': 'application/json',
        ...options.headers
    };
    
    if (token) {
        headers['Authorization'] = `Bearer ${token}`;
    }
    
    const response = await fetch(endpoint, {
        ...options,
        headers
    });
    
    if (response.status === 401) {
        localStorage.removeItem('token');
        window.location.href = '/login';
        return;
    }
    
    return response;
}

// Format date
function formatDate(dateStr) {
    return new Date(dateStr).toLocaleString();
}

// Trust level color
function getTrustClass(score) {
    if (score >= 70) return 'trust-high';
    if (score >= 40) return 'trust-medium';
    return 'trust-low';
}
