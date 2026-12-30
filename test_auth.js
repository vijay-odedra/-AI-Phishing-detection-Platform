const http = require('http');

function makeRequest(options, body) {
  return new Promise((resolve, reject) => {
    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch (e) {
          resolve(data);
        }
      });
    });
    req.on('error', reject);
    req.setHeader('Content-Type', 'application/json');
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

async function testAdminLogin() {
  const options = {
    hostname: 'localhost',
    port: 5000,
    path: '/api/auth/login',
    method: 'POST'
  };
  
  try {
    const result = await makeRequest(options, { email: 'admin@phishguard.com', password: 'admin123' });
    console.log('=== Admin Login Result ===');
    console.log('Response:', JSON.stringify(result, null, 2));
    if (result && result.token) {
      console.log('\n✓ Token received - admin login succeeded');
      console.log(`Role in token payload: "${result.role}"`);
    }
    return result;
  } catch (err) {
    console.error('Admin login error:', err.message);
    return null;
  }
}

async function testUserLogin() {
  const options = {
    hostname: 'localhost',
    port: 5000,
    path: '/api/auth/login',
    method: 'POST'
  };
  
  try {
    const result = await makeRequest(options, { email: 'user@phishguard.com', password: 'user123' });
    console.log('=== User Login Result ===');
    console.log('Response:', JSON.stringify(result, null, 2));
    if (result && result.token) {
      console.log('\n✓ Token received - user login succeeded');
      console.log(`Role in token payload: "${result.role}"`);
    }
    return result;
  } catch (err) {
    console.error('User login error:', err.message);
    return null;
  }
}

async function testMeEndpoint(userType) {
  let loginResult;
  if (userType === 'admin') {
    loginResult = await testAdminLogin();
  } else {
    loginResult = await testUserLogin();
  }
  
  if (!loginResult || !loginResult.token) {
    console.log('Login failed, cannot test /api/auth/me');
    return;
  }
  
  const options = {
    hostname: 'localhost',
    port: 5000,
    path: '/api/auth/me',
    method: 'GET',
    headers: {
      'Authorization': `Bearer ${loginResult.token}`
    }
  };
  
  try {
    const result = await makeRequest(options, null);
    console.log(`=== /api/auth/me for ${userType} ===`);
    console.log('Response:', JSON.stringify(result, null, 2));
    if (result && result.role) {
      console.log(`Role from /me endpoint: "${result.role}"`);
      const normalized = result.role ? result.role.toUpperCase() : 'USER';
      console.log(`Normalized role: "${normalized}"`);
    }
  } catch (err) {
    console.error(`/${userType}/me error:`, err.message);
  }
}

async function testScansEndpoint(userType) {
  let loginResult;
  if (userType === 'admin') {
    loginResult = await testAdminLogin();
  } else {
    loginResult = await testUserLogin();
  }
  
  if (!loginResult || !loginResult.token) {
    console.log('Login failed, cannot test /api/scans');
    return;
  }
  
  const options = {
    hostname: 'localhost',
    port: 5000,
    path: '/api/scans',
    method: 'GET',
    headers: {
      'Authorization': `Bearer ${loginResult.token}`
    }
  };
  
  try {
    const result = await makeRequest(options, null);
    console.log(`=== /api/scans for ${userType} ===`);
    console.log('Response count:', result ? result.length : 0);
    console.log('Response:', JSON.stringify(result?.slice(0, 2), null, 2));  // Show first 2
    if (result && result.length > 0) {
      // Check user_ids
      result.forEach((s, i) => {
        console.log(`  Scan ${i+1} user_id: ${s.user_id}, type: ${s.type}`);
      });
    }
  } catch (err) {
    console.error(`/${userType}/scans error:`, err.message);
  }
}

async function testStatsEndpoint(userType) {
  let loginResult;
  if (userType === 'admin') {
    loginResult = await testAdminLogin();
  } else {
    loginResult = await testUserLogin();
  }
  
  if (!loginResult || !loginResult.token) {
    console.log('Login failed, cannot test /api/stats');
    return;
  }
  
  const options = {
    hostname: 'localhost',
    port: 5000,
    path: '/api/stats',
    method: 'GET',
    headers: {
      'Authorization': `Bearer ${loginResult.token}`
    }
  };
  
  try {
    const result = await makeRequest(options, null);
    console.log(`=== /api/stats for ${userType} ===`);
    console.log('Response:', JSON.stringify(result, null, 2));
    if (result) {
      console.log(`Total scans: ${result.totalScans}`);
    }
  } catch (err) {
    console.error(`/${userType}/stats error:`, err.message);
  }
}

console.log('\n===== TESTING LOGIN FLOWS =====\n');
testAdminLogin();
testUserLogin();

console.log('\n===== TESTING /api/auth/me =====\n');
testMeEndpoint('admin');
testMeEndpoint('user');

console.log('\n===== TESTING /api/scans =====\n');
testScansEndpoint('admin');
testScansEndpoint('user');

console.log('\n===== TESTING /api/stats =====\n');
testStatsEndpoint('admin');
testStatsEndpoint('user');