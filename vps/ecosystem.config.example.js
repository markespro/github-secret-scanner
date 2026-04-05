// PM2 ecosystem config — copy to ecosystem.config.js and fill in your values
// ecosystem.config.js is in .gitignore and should NEVER be committed

module.exports = {
  apps: [{
    name: 'scanner-api',
    script: '/opt/scanner-api/server.js',
    env: {
      GITHUB_USERNAME: 'your_github_username',
      GITHUB_TOKEN: 'ghp_...',
      ANTHROPIC_API_KEY: 'sk-ant-...',
      SLACK_TOKEN: 'xoxb-...',
      SLACK_CHANNEL: '#your-alert-channel',
      SLACK_OWNER_ID: 'UXXXXXXXXXX',
      TRUFFLEHOG_PATH: '/usr/local/bin/trufflehog',
      AGENT_SCRIPT: '/opt/cybersec-agent/agent.py',
      AGENT_LOG: '/var/log/cybersec-agent.log',
      SCANNER_PORT: '3099'
    }
  }]
}
