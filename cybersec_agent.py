#!/usr/bin/env python3
"""
Analista Senior de Cyber Security - Agente IA Autonomo
Analisa achados do scanner e executa remediação automaticamente via Claude.
"""
import os, json, sys, subprocess, tempfile, shutil, base64
from datetime import datetime
import requests
import anthropic

ANTHROPIC_API_KEY = os.getenv('ANTHROPIC_API_KEY', '')
GITHUB_TOKEN      = os.getenv('GITHUB_TOKEN', '')
GITHUB_USERNAME   = os.getenv('GITHUB_USERNAME', '')
SLACK_TOKEN       = os.getenv('SLACK_TOKEN', '')
SLACK_CHANNEL     = os.getenv('SLACK_CHANNEL', '#security-alerts')
SLACK_OWNER_ID    = os.getenv('SLACK_OWNER_ID', '')

client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)

def gh_headers():
    return {
        'Authorization': f'token {GITHUB_TOKEN}',
        'Content-Type': 'application/json',
        'Accept': 'application/vnd.github+json'
    }

# ─── TOOLS ────────────────────────────────────────────────────────────────────

def verificar_arquivo_atual(repo, file_path):
    """Verifica se o segredo ainda existe no arquivo atual (HEAD)."""
    r = requests.get(f'https://api.github.com/repos/{repo}/contents/{file_path}', headers=gh_headers())
    if r.status_code == 200:
        data = r.json()
        content = base64.b64decode(data['content']).decode('utf-8', errors='replace')
        return {'exists': True, 'sha': data['sha'], 'preview': content[:400]}
    if r.status_code == 404:
        return {'exists': False, 'message': 'Arquivo nao encontrado no HEAD atual'}
    return {'error': f'GitHub API: {r.status_code} - {r.text[:200]}'}

def remover_segredo_do_arquivo(repo, file_path, trecho_segredo):
    """Remove o segredo do arquivo atual via commit automatico."""
    if not GITHUB_TOKEN:
        return {'error': 'GITHUB_TOKEN nao configurado', 'pendente': True}
    r = requests.get(f'https://api.github.com/repos/{repo}/contents/{file_path}', headers=gh_headers())
    if r.status_code != 200:
        return {'error': f'Nao foi possivel ler o arquivo: {r.status_code}'}
    data = r.json()
    content = base64.b64decode(data['content']).decode('utf-8', errors='replace')
    linhas = content.split('\n')
    novas, removidas = [], 0
    for linha in linhas:
        if trecho_segredo[:30] in linha:
            novas.append(f'# [CREDENCIAL REMOVIDA PELO SCANNER DE SEGURANCA - {datetime.now().strftime("%Y-%m-%d")}]')
            removidas += 1
        else:
            novas.append(linha)
    if removidas == 0:
        return {'status': 'nao_encontrado', 'message': 'Segredo nao encontrado no arquivo atual — pode ja ter sido removido'}
    novo_conteudo = base64.b64encode('\n'.join(novas).encode()).decode()
    payload = {
        'message': f'security: remove exposed credential in {file_path} [automated remediation]',
        'content': novo_conteudo,
        'sha': data['sha']
    }
    put = requests.put(f'https://api.github.com/repos/{repo}/contents/{file_path}', json=payload, headers=gh_headers())
    if put.status_code in [200, 201]:
        commit_sha = put.json().get('commit', {}).get('sha', '')[:7]
        return {'status': 'sucesso', 'linhas_removidas': removidas, 'commit': commit_sha, 'url': f'https://github.com/{repo}/commit/{commit_sha}'}
    return {'error': f'Falha ao commitar: {put.status_code} - {put.text[:300]}'}

def adicionar_ao_gitignore(repo, arquivo_para_ignorar):
    """Adiciona o arquivo ao .gitignore para prevenir futuros commits acidentais."""
    if not GITHUB_TOKEN:
        return {'error': 'GITHUB_TOKEN nao configurado', 'pendente': True}
    r = requests.get(f'https://api.github.com/repos/{repo}/contents/.gitignore', headers=gh_headers())
    if r.status_code == 200:
        data = r.json()
        conteudo = base64.b64decode(data['content']).decode('utf-8', errors='replace')
        sha = data['sha']
    else:
        conteudo, sha = '', None
    if arquivo_para_ignorar in conteudo:
        return {'status': 'ja_ignorado', 'message': f'{arquivo_para_ignorar} ja esta no .gitignore'}
    novo = conteudo.rstrip('\n') + f'\n\n# Scanner de Seguranca ({datetime.now().strftime("%Y-%m-%d")})\n{arquivo_para_ignorar}\n'
    payload = {
        'message': f'security: add {arquivo_para_ignorar} to .gitignore [automated]',
        'content': base64.b64encode(novo.encode()).decode()
    }
    if sha:
        payload['sha'] = sha
    put = requests.put(f'https://api.github.com/repos/{repo}/contents/.gitignore', json=payload, headers=gh_headers())
    if put.status_code in [200, 201]:
        return {'status': 'sucesso', 'message': f'{arquivo_para_ignorar} adicionado ao .gitignore'}
    return {'error': f'{put.status_code} - {put.text[:200]}'}

def limpar_historico_git(repo, file_path):
    """Remove arquivo de todo o historico git via filter-repo + force push.
    ATENCAO: operacao irreversivel — usar apenas quando necessario."""
    if not GITHUB_TOKEN:
        return {'error': 'GITHUB_TOKEN nao configurado', 'pendente': True}
    tmp = tempfile.mkdtemp()
    try:
        clone_url = f'https://{GITHUB_TOKEN}@github.com/{repo}.git'
        r = subprocess.run(['git', 'clone', clone_url, tmp], capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            return {'error': f'Erro ao clonar: {r.stderr[:200]}'}
        subprocess.run(['pip3', 'install', 'git-filter-repo', '-q', '--break-system-packages'], capture_output=True)
        r2 = subprocess.run(
            ['git', 'filter-repo', '--invert-paths', f'--path={file_path}', '--force'],
            capture_output=True, text=True, cwd=tmp, timeout=300
        )
        if r2.returncode != 0:
            return {'error': f'Erro no filter-repo: {r2.stderr[:200]}'}
        subprocess.run(['git', 'remote', 'add', 'origin', clone_url], cwd=tmp, capture_output=True)
        r3 = subprocess.run(['git', 'push', 'origin', '--force', '--all'], capture_output=True, text=True, cwd=tmp, timeout=120)
        if r3.returncode != 0:
            return {'error': f'Erro no force push: {r3.stderr[:200]}'}
        return {'status': 'sucesso', 'message': f'{file_path} removido de todo o historico git'}
    except Exception as e:
        return {'error': str(e)}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

def criar_issue_github(repo, titulo, descricao):
    """Cria issue de seguranca no repositorio documentando o incidente."""
    if not GITHUB_TOKEN:
        return {'error': 'GITHUB_TOKEN nao configurado', 'pendente': True}
    payload = {'title': f'[SECURITY INCIDENT] {titulo}', 'body': descricao, 'labels': ['security']}
    r = requests.post(f'https://api.github.com/repos/{repo}/issues', json=payload, headers=gh_headers())
    if r.status_code == 201:
        return {'status': 'sucesso', 'url': r.json()['html_url'], 'numero': r.json()['number']}
    if r.status_code == 410:
        return {'status': 'issues_desabilitadas', 'message': 'Issues desabilitadas neste repositorio'}
    return {'error': f'{r.status_code} - {r.text[:200]}'}

def enviar_relatorio_slack(mensagem, mencionar_responsavel=False):
    """Envia relatorio final ao Slack. Menciona o responsavel se houver pendencias criticas."""
    texto = mensagem
    if mencionar_responsavel and SLACK_OWNER_ID:
        texto = f'<@{SLACK_OWNER_ID}>\n{texto}'
    elif mencionar_responsavel:
        texto = f'@responsavel - ATENCAO NECESSARIA\n{texto}'
    r = requests.post(
        'https://slack.com/api/chat.postMessage',
        headers={'Authorization': f'Bearer {SLACK_TOKEN}', 'Content-Type': 'application/json'},
        json={'channel': SLACK_CHANNEL, 'text': texto}
    )
    resp = r.json()
    return {'ok': resp.get('ok'), 'erro': resp.get('error')}

# ─── TOOL REGISTRY ────────────────────────────────────────────────────────────

TOOLS_MAP = {
    'verificar_arquivo_atual': verificar_arquivo_atual,
    'remover_segredo_do_arquivo': remover_segredo_do_arquivo,
    'adicionar_ao_gitignore': adicionar_ao_gitignore,
    'limpar_historico_git': limpar_historico_git,
    'criar_issue_github': criar_issue_github,
    'enviar_relatorio_slack': enviar_relatorio_slack,
}

TOOLS_SCHEMA = [
    {
        'name': 'verificar_arquivo_atual',
        'description': 'Verifica se o segredo ainda existe no arquivo atual (HEAD) do repositorio GitHub antes de tomar qualquer acao.',
        'input_schema': {'type': 'object', 'properties': {
            'repo': {'type': 'string', 'description': 'Ex: usuario/repositorio'},
            'file_path': {'type': 'string', 'description': 'Caminho do arquivo no repositorio'}
        }, 'required': ['repo', 'file_path']}
    },
    {
        'name': 'remover_segredo_do_arquivo',
        'description': 'Remove o segredo do arquivo atual criando um commit automatico de seguranca.',
        'input_schema': {'type': 'object', 'properties': {
            'repo': {'type': 'string'},
            'file_path': {'type': 'string'},
            'trecho_segredo': {'type': 'string', 'description': 'Primeiros caracteres do segredo para localizar no arquivo'}
        }, 'required': ['repo', 'file_path', 'trecho_segredo']}
    },
    {
        'name': 'adicionar_ao_gitignore',
        'description': 'Adiciona o arquivo ao .gitignore para prevenir futuros commits acidentais de segredos.',
        'input_schema': {'type': 'object', 'properties': {
            'repo': {'type': 'string'},
            'arquivo_para_ignorar': {'type': 'string', 'description': 'Ex: .env, config/secrets.json'}
        }, 'required': ['repo', 'arquivo_para_ignorar']}
    },
    {
        'name': 'limpar_historico_git',
        'description': 'Remove o arquivo de TODO o historico de commits via git filter-repo + force push. Usar apenas se o segredo estiver em commits antigos.',
        'input_schema': {'type': 'object', 'properties': {
            'repo': {'type': 'string'},
            'file_path': {'type': 'string'}
        }, 'required': ['repo', 'file_path']}
    },
    {
        'name': 'criar_issue_github',
        'description': 'Cria issue de seguranca no repositorio documentando o incidente, acoes tomadas e itens pendentes.',
        'input_schema': {'type': 'object', 'properties': {
            'repo': {'type': 'string'},
            'titulo': {'type': 'string'},
            'descricao': {'type': 'string', 'description': 'Relatorio completo em markdown do incidente'}
        }, 'required': ['repo', 'titulo', 'descricao']}
    },
    {
        'name': 'enviar_relatorio_slack',
        'description': 'Envia relatorio final de remediacao ao Slack. Usar mencionar_responsavel=true APENAS se houver itens criticos que exigem intervencao humana urgente.',
        'input_schema': {'type': 'object', 'properties': {
            'mensagem': {'type': 'string', 'description': 'Relatorio completo: o que foi resolvido, como, e o que ficou pendente'},
            'mencionar_responsavel': {'type': 'boolean', 'description': 'True se precisar de intervencao humana'}
        }, 'required': ['mensagem', 'mencionar_responsavel']}
    }
]

SYSTEM_PROMPT = """You are a Senior Cyber Security Analyst with 15 years of incident response experience.
You received a report with leaked credentials/secrets found in public GitHub repositories.

INCIDENT RESPONSE PROTOCOL:
1. For each finding: verify if the secret still exists in the current file (HEAD)
2. If it exists: remove it immediately via automated commit
3. Add the file to .gitignore to prevent recurrence
4. If history cleanup is needed: use limpar_historico_git (irreversible — use with judgment)
5. Create a GitHub issue documenting the incident for traceability
6. At the end: send ONE consolidated report to Slack with everything done and what is pending

RULES:
- Findings with Verified=true are CRITICAL — handle first with maximum priority
- Always call verificar_arquivo_atual before acting — never assume the secret still exists
- If GITHUB_TOKEN is missing or permission denied: document as PENDING in final report
- Mention the responsible person ONLY if there are critical items that truly require immediate human intervention
- Work autonomously and silently — the only output to the user is the final Slack report
- The final report must be complete enough for any analyst to understand without needing to ask questions"""


def run_agent(findings_data):
    findings = findings_data.get('findings', [])
    if not findings:
        print('[AGENT] No findings to analyze.')
        return

    print(f'[AGENT] Starting analysis of {len(findings)} finding(s) — {datetime.now().isoformat()}')

    messages = [{
        'role': 'user',
        'content': f'Analyze and remediate the following security findings detected by the scanner:\n\n{json.dumps(findings, indent=2, ensure_ascii=False)}'
    }]

    while True:
        response = client.messages.create(
            model='claude-sonnet-4-6',
            max_tokens=8096,
            system=SYSTEM_PROMPT,
            tools=TOOLS_SCHEMA,
            messages=messages
        )

        messages.append({'role': 'assistant', 'content': response.content})

        if response.stop_reason == 'end_turn':
            print('[AGENT] Analysis complete.')
            break

        if response.stop_reason == 'tool_use':
            tool_results = []
            for block in response.content:
                if block.type == 'tool_use':
                    print(f'[AGENT] >> {block.name}({json.dumps(block.input)[:120]})')
                    result = TOOLS_MAP[block.name](**block.input)
                    print(f'[AGENT] << {json.dumps(result)[:200]}')
                    tool_results.append({
                        'type': 'tool_result',
                        'tool_use_id': block.id,
                        'content': json.dumps(result, ensure_ascii=False)
                    })
            messages.append({'role': 'user', 'content': tool_results})


if __name__ == '__main__':
    data = json.load(sys.stdin) if not sys.stdin.isatty() else {'findings': []}
    run_agent(data)
