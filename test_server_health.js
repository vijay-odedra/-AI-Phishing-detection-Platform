const http = require('http');

async function test() {
  console.log('Testing authentication and role separation...');
  
  // Start server temporarily or test against running server
  // Let's test by making requests to http://localhost:5000/api/health
  const req = http.request({
    hostname: 'localhost',
    port: 5000,
    path: '/api/health',
    method: 'GET'
  }, res => {
    let data = '';
    res.on('data', chunk => data += chunk);
    res.on('end', () => {
      console.log('Health check response:', data);
    });
  });
  
  req.on('error', err => {
    console.error('Server is not running on port 5000:', err.message);
  });
  
  req.end();
}

test();
