const http = require('http');
const https = require('https');
const { execFile, spawn } = require('child_process');
const fs = require('fs');

const PORT = process.env.SCANNER_PORT || 3099;
const GITHUB_USER = process.env.GITHUB_USERNAME;
const TRUFFLEHOG = process.env.TRUFFLEHOG_PATH || '/usr/local/bin/trufflehog';
const AGENT_SCRIPT = process.env.AGENT_SCRIPT || '/opt/cybersec-agent/agent.py';
const AGENT_LOG = process.env.AGENT_LOG || '/var/log/cybersec-agent.log';

function log(msg) {
  console.log('[' + new Date().toISOString() + '] ' + msg);
}

function httpGet(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { 'User-Agent': 'github-secret-scanner/1.0' } }, (res) => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => resolve(JSON.parse(data)));
    }).on('error', reject);
  });
}

function scanRepo(repoName) {
  return new Promise((resolve) => {
    execFile(TRUFFLEHOG, ['git', 'https://github.com/' + repoName, '--json', '--no-update'],
      { timeout: 180000 },
      (err, stdout) => {
        const findings = [];
        if (stdout) {
          for (const line of stdout.trim().split('\n')) {
            if (line.trim()) {
              try {
                const f = JSON.parse(line);
                f._repo = repoName;
                findings.push(f);
              } catch {}
            }
          }
        }
        resolve(findings);
      }
    );
  });
}

async function runScan() {
  const repos = await httpGet(
    'https://api.github.com/users/' + GITHUB_USER + '/repos?type=public&per_page=100'
  );
  const all = [];
  for (const repo of repos) {
    log('Scanning ' + repo.full_name + '...');
    const findings = await scanRepo(repo.full_name);
    all.push(...findings);
  }
  return {
    findings: all,
    findings_count: all.length,
    repo_count: repos.length,
    scanned_at: new Date().toISOString()
  };
}

function runAgent(findingsJson) {
  const logStream = fs.createWriteStream(AGENT_LOG, { flags: 'a' });
  logStream.write('\n=== AGENT STARTED ' + new Date().toISOString() + ' ===\n');

  const agent = spawn('python3', [AGENT_SCRIPT], {
    env: process.env,
    stdio: ['pipe', 'pipe', 'pipe']
  });

  agent.stdin.write(JSON.stringify(findingsJson));
  agent.stdin.end();
  agent.stdout.on('data', d => { const m = d.toString().trim(); log('[AGENT] ' + m); logStream.write(m + '\n'); });
  agent.stderr.on('data', d => { const m = d.toString().trim(); log('[AGENT ERR] ' + m); logStream.write('[ERR] ' + m + '\n'); });
  agent.on('close', code => {
    const m = 'Agent finished (exit ' + code + ')';
    log(m); logStream.write(m + '\n'); logStream.end();
  });
}

const server = http.createServer(async (req, res) => {

  // GET /scan — scan only, return JSON
  if (req.url === '/scan' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    try { res.end(JSON.stringify(await runScan())); }
    catch (e) { res.end(JSON.stringify({ error: e.message, findings: [], findings_count: 0, repo_count: 0 })); }

  // POST /analyze — receive findings JSON and run agent
  } else if (req.url === '/analyze' && req.method === 'POST') {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
      res.writeHead(202, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'agent_started' }));
      try { runAgent(JSON.parse(body)); }
      catch (e) { log('Error starting agent: ' + e.message); }
    });

  // GET /scan-and-analyze — scan + auto-trigger agent if findings found
  } else if (req.url === '/scan-and-analyze' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    try {
      const result = await runScan();
      res.end(JSON.stringify(result));
      if (result.findings_count > 0) {
        log(result.findings_count + ' finding(s) detected — starting agent...');
        runAgent(result);
      }
    } catch (e) { res.end(JSON.stringify({ error: e.message })); }

  } else {
    res.writeHead(404);
    res.end('Not found');
  }
});

// When host is undefined, Node.js listens on all interfaces by default
const BIND_HOST = process.env.SCANNER_HOST || undefined;
server.listen(PORT, BIND_HOST, () => log('Scanner API listening on port ' + PORT));
