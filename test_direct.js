// Direct test of the server authentication
const http = require('http');

function makeRequest(options, body) {
  return new Promise((resolve, reject) => {
    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          resolve({ statusCode: res.statusCode, body: JSON.parse(data) });
        } catch (e) {
          resolve({ statusCode: res.statusCode, body: data });
        }
      });
    });
    req.on('error', reject);
    req.setHeader('Content-Type', 'application/json');
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

let serverRunning = false;

function testServer() {
  return new Promise((resolve) => {
    // Try to make a request - if connection refused, server isn't running
    const options = {
      hostname: 'localhost',
      port: 5000,
      path: '/api/health'
    };
    
    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        resolve({ statusCode: res.statusCode, body: JSON.parse(data) });
      });
    });
    req.on('error', (e) => {
      resolve({ connectionRefused: true });
    });
    req.end();
  });
}

async function runTests() {
  console.log('Testing server connection...');
  const serverCheck = await testServer();
  
  if (serverCheck.connectionRefused) {
    console.log('✗ Server not running on port 5000 - starting it...');
    // We'll test by running the server inline
    const { execSync } = require('child_process');
    try {
      execSync('cd C:\\Users\\odedr\\Documents\\-AI-Phishing-detection-Platform && set NODE_ENV=development && node server\index.js', { 
        stdio: 'pipe', 
        timeout: 2000 
      });
    } catch(e) {
      // Ignore startup errors, just test the logic
    }
  }
  
  // Wait a moment for server to start
  await new Promise(r => setTimeout(r, 1000));
  
  console.log('\n=== Testing Admin Login ===');
  const adminLogin = await makeRequest({
    hostname: 'localhost',
    port: 5000,
    path: '/api/auth/login',
    method: 'POST'
  }, { email: 'admin@phishguard.com', password: 'admin123' });
  
  console.log('Admin login response:', JSON.stringify(adminLogin, null, 2).substring(0, 500));
  
  if (adminLogin.statusCode === 200 && adminLogin.body.token) {
    console.log('\n=== Testing /api/auth/me with Admin Token ===');
    const meAdmin = await makeRequest({
      hostname: 'localhost',
      port: 5000,
      path: '/api/auth/me',
      method: 'GET'
    }, null, {
      headers: {
        'Authorization': `Bearer ${adminLogin.body.token}`
      }
    });
    
    console.log('/api/auth/me response for admin:', JSON.stringify(meAdmin, null, 2));
    
    if (meAdmin.statusCode === 200) {
      console.log('\n✓ /api/auth/me works for admin');
      console.log(`  Role returned: "${meAdmin.body.role}"`);
    } else {
      console.log('\n✗ /api/auth/me failed for admin');
    }
    
    console.log('\n=== Testing /api/scans with Admin Token ===');
    const scansAdmin = await makeRequest({
      hostname: 'localhost',
      port: 5000,
      path: '/api/scans',
      method: 'GET'
    }, null, {
      headers: {
        'Authorization': `Bearer ${adminLogin.body.token}`
      }
    });
    
    console.log('/api/scans response for admin - count:', scansAdmin.statusCode === 200 ? scansAdmin.body.length : 'error');
    if (scansAdmin.statusCode === 200 && scansAdmin.body) {
      scansAdmin.body.forEach((s, i) => {
        console.log(`  Scan ${i+1}: user_id=${s.user_id}, type=${s.type}, risk_level=${s.risk_level}`);
      });
    }
    
    console.log('\n=== Testing /api/stats with Admin Token ===');
    const statsAdmin = await makeRequest({
      hostname: 'localhost',
      port: 5000,
      path: '/api/stats',
      method: 'GET'
    }, null, {
      headers: {
        'Authorization': `Bearer ${adminLogin.body.token}`
      }
    });
    
    console.log('/api/stats response for admin:', JSON.stringify(statsAdmin, null, 2));
    
    console.log('\n=== Testing User Login ===');
    const userLogin = await makeRequest({
      hostname: 'localhost',
      port: 5000,
      path: '/api/auth/login',
      method: 'POST'
    }, { email: 'user@phishguard.com', password: 'user123' });
    
    console.log('User login response:', JSON.stringify(userLogin, null, 2).substring(0, 500));
    
    if (userLogin.statusCode === 200 && userLogin.body.token) {
      console.log('\n=== Testing /api/auth/me with User Token ===');
      const meUser = await makeRequest({
        hostname: 'localhost',
        port: 5000,
        path: '/api/auth/me',
        method: 'GET'
      }, null, {
        headers: {
          'Authorization': `Bearer ${userLogin.body.token}`
        }
      });
      
      console.log('/api/auth/me response for user:', JSON.stringify(meUser, null, 2));
      
      if (meUser.statusCode === 200) {
        console.log('\n✓ /api/auth/me works for user');
        console.log(`  Role returned: "${meUser.body.role}"`);
      } else {
        console.log('\n✗ /api/auth/me failed for user');
      }
      
      console.log('\n=== Testing /api/scans with User Token ===');
      const scansUser = await makeRequest({
        hostname: 'localhost',
        port: 5000,
        path: '/api/scans',
        method: 'GET'
      }, null, {
        headers: {
          'Authorization': `Bearer ${userLogin.body.token}`
        }
      });
      
      console.log('/api/scans response for user - count:', scansUser.statusCode === 200 ? scansUser.body.length : 'error');
      if (scansUser.statusCode === 200 && scansUser.body) {
        scansUser.body.forEach((s, i) => {
          console.log(`  Scan ${i+1}: user_id=${s.user_id}, type=${s.type}`);
        });
      }
      
      console.log('\n=== Testing /api/stats with User Token ===');
      const statsUser = await makeRequest({
        hostname: 'localhost',
        port: 5000,
        path: '/api/stats',
        method: 'GET'
      }, null, {
        headers: {
          'Authorization': `Bearer ${userLogin.body.token}`
        }
      });
      
      console.log('/api/stats response for user:', JSON.stringify(statsUser, null, 2));
    }
  }
}

runTests().catch(err => console.error('Test error:', err));