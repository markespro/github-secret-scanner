// Paste this code into the N8N "Code" node (Formatar Mensagem)
// It formats the scanner output into a detailed Slack security report

const data = $input.first().json;
const findings = data.findings || [];
const repoCount = data.repo_count || 0;
const scannedAt = (data.scanned_at || new Date().toISOString()).replace('T', ' ').substring(0, 19);

const remediacao = {
  'AWS':             '1. Revoke at console.aws.amazon.com/iam → Security credentials\n   2. Audit AWS CloudTrail for unauthorized usage (last 24-72h)\n   3. Remove from history: `git filter-repo --invert-paths --path <file>`\n   4. Create new key and update all systems',
  'Slack':           '1. Revoke at api.slack.com/apps → OAuth & Permissions → Revoke Token\n   2. Check access logs in Slack Admin audit\n   3. Remove from git history\n   4. Generate new token and update integrations',
  'GitHub':          '1. Revoke at github.com → Settings → Developer Settings → Personal Access Tokens\n   2. Check activity at github.com/settings/security-log\n   3. Remove from git history with `git filter-repo`\n   4. Generate new token with minimal required scopes',
  'Google':          '1. Revoke at console.cloud.google.com → APIs & Services → Credentials\n   2. Check Cloud Audit Logs\n   3. Remove from git history\n   4. Create new key with IP/referrer restrictions',
  'Stripe':          '1. Revoke at dashboard.stripe.com → Developers → API Keys\n   2. Check for suspicious transactions\n   3. Remove from git history\n   4. Create new restricted key',
  'Twilio':          '1. Revoke at console.twilio.com → Account → API Keys\n   2. Check for unauthorized calls/SMS\n   3. Remove from git history\n   4. Create new API Key with minimal permissions',
  'SendGrid':        '1. Revoke at app.sendgrid.com → Settings → API Keys\n   2. Check emails sent in the last 72h\n   3. Remove from git history\n   4. Create new key with restricted scopes',
  'Generic API Key': '1. Identify the service by the key pattern and revoke in the provider dashboard\n   2. Audit API usage logs for the last 72h\n   3. Remove from git history with `git filter-repo`\n   4. Use environment variables or a vault (e.g. HashiCorp Vault)',
  'PrivateKey':      '1. Revoke and invalidate the certificate at the issuing CA immediately\n   2. Check for unauthorized access to protected systems\n   3. Remove from git history\n   4. Generate a new key pair — never commit private keys',
  'DEFAULT':         '1. Identify the service and revoke the credential in the provider dashboard\n   2. Audit usage logs for the last 72h\n   3. Remove from repository and git history\n   4. Use a secrets manager (e.g. AWS Secrets Manager, HashiCorp Vault)'
};

function getRem(detector) {
  for (const key of Object.keys(remediacao)) {
    if (key !== 'DEFAULT' && detector.toLowerCase().includes(key.toLowerCase())) return remediacao[key];
  }
  return remediacao['DEFAULT'];
}

if (findings.length === 0) {
  const message = `:white_check_mark: *GitHub Secret Scanner - ${scannedAt}*\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\nNo secrets found in *${repoCount}* public repositories.`;
  return [{ json: { message, has_findings: false } }];
}

const criticos = findings.filter(f => f.Verified);
const possiveis = findings.filter(f => !f.Verified);

let msg = ':rotating_light: *SECURITY REPORT — GitHub Secret Scanner*\n';
msg += '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n';
msg += `📅 *Date:* ${scannedAt}\n`;
msg += `📦 *Repos scanned:* ${repoCount}\n\n`;
msg += '*━━━ SUMMARY ━━━*\n';
msg += `${criticos.length > 0 ? ':red_circle:' : '⚪'} *Critical (verified active):* ${criticos.length}\n`;
msg += `${possiveis.length > 0 ? ':yellow_circle:' : '⚪'} *Possible (pattern match):* ${possiveis.length}\n`;
msg += `📊 *Total findings:* ${findings.length}\n\n`;
msg += '*━━━ FINDINGS ━━━*\n';

findings.slice(0, 10).forEach((f, i) => {
  const detector = f.DetectorName || 'Unknown';
  const verified = f.Verified;
  const repo = f._repo || '';
  const git = ((f.SourceMetadata || {}).Data || {}).Git || {};
  const filePath = git.file || '';
  const commitFull = git.commit || '';
  const commitShort = commitFull.substring(0, 7);
  const line = git.line || '';
  const raw = (f.Raw || '').substring(0, 40);
  const repoUrl = `https://github.com/${repo}`;
  const commitUrl = commitFull ? `${repoUrl}/commit/${commitFull}` : '';
  const fileUrl = (commitFull && filePath) ? `${repoUrl}/blob/${commitFull}/${filePath}${line ? '#L' + line : ''}` : '';

  msg += `\n${i + 1}/${findings.length} ${verified ? ':red_circle: *CRITICAL — Verified ACTIVE credential*' : ':yellow_circle: *POSSIBLE — Secret pattern detected*'}\n`;
  msg += `• *Type:* \`${detector}\`\n`;
  msg += `• *Repo:* \`${repo}\`\n  🔗 ${repoUrl}\n`;
  if (filePath) msg += `• *File:* \`${filePath}\`${line ? ` _(line ${line})_` : ''}\n${fileUrl ? `  🔗 ${fileUrl}\n` : ''}`;
  if (commitShort) msg += `• *Commit:* \`${commitShort}\`\n${commitUrl ? `  🔗 ${commitUrl}\n` : ''}`;
  msg += `• *Excerpt:* \`${raw}...\`\n`;
  msg += `• *Status:* ${verified ? '⚠️ Key confirmed *ACTIVE*' : 'Pattern found — manual verification recommended'}\n`;
  msg += `\n*⚡ REMEDIATION:*\n   ${getRem(detector)}\n`;
  msg += '─────────────────────────────────────\n';
});

if (findings.length > 10) msg += `\n_...and ${findings.length - 10} more findings. Check VPS logs for full output._\n`;

msg += '\n*━━━ NEXT STEPS ━━━*\n';
msg += '1. Address :red_circle: CRITICAL findings immediately\n';
msg += '2. Add `.env` and config files to `.gitignore`\n';
msg += '3. Consider a pre-commit hook with `gitleaks` to prevent future leaks\n';
msg += '4. Migrate secrets to a vault (AWS Secrets Manager / HashiCorp Vault)';

return [{ json: { message: msg, has_findings: true } }];
