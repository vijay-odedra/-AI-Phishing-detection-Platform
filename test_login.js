const https = require('https');

function makeRequest(options, body) {
  return new Promise((resolve, reject) => {
    const req = https.request(options, (res) => {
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
    console.log('Status would be in headers, but let us check result structure');
    console.log('Response:', JSON.stringify(result, null, 2));
    if (result.token) {
      console.log('\nToken received - admin login succeeded');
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
    if (result.token) {
      console.log('\nToken received - user login succeeded');
    }
    return result;
  } catch (err) {
    console.error('User login error:', err.message);
    return null;
  }
}

async function testMe(userType) {
  // First login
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

testAdminLogin();
testUserLogin();
testMe('admin');
testMe('user');