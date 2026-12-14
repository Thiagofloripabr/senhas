// js/github.js — Sync com o GitHub via Contents API.
// O GitHub só recebe arquivos JÁ cifrados: o vault.json (encryptVault)
// e, somente se o usuário ativou a recuperação assistida (opt-in,
// desligado por padrão), o vault-recovery.json (encryptRecovery)
// junto a ele. Desativar a recuperação apaga o vault-recovery.json
// remoto do repositório do próprio usuário (deleteRecovery); o
// vault.json nunca é apagado por este módulo.
// O token nunca é guardado em ficheiro nem em localStorage: só em sessionStorage,
// gerido pelo app.js. Nenhuma função aqui regista o token ou o conteúdo do cofre.

import { bytesToBase64, base64ToBytes, textToBytes, bytesToText } from './crypto.js';

const API_BASE = 'https://api.github.com';

function headers(token) {
  return {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${token}`,
    'X-GitHub-Api-Version': '2022-11-28',
    'Content-Type': 'application/json',
  };
}

function requireConfig({ owner, repo, token }) {
  if (!owner || !repo || !token) {
    throw new Error('Configure owner, repositório do cofre e token.');
  }
}

/**
 * Lê o vault.json do repositório do cofre.
 * @returns {Promise<{exists:boolean, vaultObj:object|null, sha:string|null}>}
 * 404 = ainda não há cofre no GitHub (não é erro).
 */
async function fetchFile({ owner, repo, token, filename }) {
  requireConfig({ owner, repo, token });
  const res = await fetch(
    `${API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodeURIComponent(filename)}`,
    { headers: headers(token) }
  );
  if (res.status === 404) return { exists: false, fileObj: null, sha: null };
  if (res.status === 401 || res.status === 403) {
    throw new Error('Token inválido ou sem acesso a este repositório (HTTP ' + res.status + ').');
  }
  if (!res.ok) throw new Error('Falha ao ler o cofre no GitHub (HTTP ' + res.status + ').');
  const data = await res.json();
  const fileObj = JSON.parse(bytesToText(base64ToBytes(data.content.replace(/\s/g, ''))));
  return { exists: true, fileObj, sha: data.sha };
}

export async function fetchVault({ owner, repo, token }) {
  const { exists, fileObj, sha } = await fetchFile({ owner, repo, token, filename: 'vault.json' });
  return { exists, vaultObj: fileObj, sha };
}

/**
 * Grava o vault.json cifrado no repositório do cofre.
 * Se o ficheiro já existir, é preciso o sha atual (obtido aqui se não for passado).
 */
async function saveFile({ owner, repo, token, filename, fileObj, message, sha = null }) {
  requireConfig({ owner, repo, token });
  if (!fileObj || typeof fileObj !== 'object') throw new Error('Arquivo inválido.');
  let currentSha = sha;
  if (!currentSha) {
    const existing = await fetchFile({ owner, repo, token, filename });
    currentSha = existing.sha;
  }
  const content = bytesToBase64(textToBytes(JSON.stringify(fileObj)));
  const body = { message, content };
  if (currentSha) body.sha = currentSha;
  const res = await fetch(
    `${API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodeURIComponent(filename)}`,
    { method: 'PUT', headers: headers(token), body: JSON.stringify(body) }
  );
  if (res.status === 401 || res.status === 403) {
    throw new Error('Token inválido ou sem permissão de escrita (HTTP ' + res.status + ').');
  }
  if (res.status === 409) {
    throw new Error('Conflito: o cofre mudou no GitHub. Baixe a versão mais recente antes de enviar.');
  }
  if (!res.ok) throw new Error('Falha ao gravar o cofre no GitHub (HTTP ' + res.status + ').');
  const data = await res.json();
  return { sha: data.content && data.content.sha ? data.content.sha : null };
}

export async function saveVault({ owner, repo, token, vaultObj, sha = null }) {
  if (!vaultObj || typeof vaultObj !== 'object') throw new Error('Cofre inválido.');
  return saveFile({ owner, repo, token, filename: 'vault.json', fileObj: vaultObj, message: 'Atualizar cofre cifrado', sha });
}

/**
 * Grava o vault-recovery.json cifrado no mesmo repositório do cofre,
 * com o mesmo token do usuário. Nunca usar token do responsável pelo
 * sistema aqui: este código é público e qualquer token embutido seria
 * extraível por qualquer pessoa.
 */
export async function saveRecovery({ owner, repo, token, recoveryObj, sha = null }) {
  if (!recoveryObj || recoveryObj.type !== 'senhas-recovery' || !recoveryObj.ciphertext) {
    throw new Error('Arquivo de recuperação inválido.');
  }
  return saveFile({ owner, repo, token, filename: 'vault-recovery.json', fileObj: recoveryObj, message: 'Atualizar arquivo de recuperação cifrado', sha });
}

/**
 * Apaga um arquivo do repositório do cofre via Contents API.
 * Uso interno restrito ao arquivo de recuperação (ver deleteRecovery):
 * o vault.json nunca deve ser apagado por aqui.
 * @returns {Promise<{deleted:boolean, existed:boolean}>}
 * Arquivo inexistente (404) não é erro: nada a apagar.
 */
async function deleteFile({ owner, repo, token, filename, message }) {
  requireConfig({ owner, repo, token });
  const existing = await fetchFile({ owner, repo, token, filename });
  if (!existing.exists) return { deleted: false, existed: false };
  const res = await fetch(
    `${API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodeURIComponent(filename)}`,
    { method: 'DELETE', headers: headers(token), body: JSON.stringify({ message, sha: existing.sha }) }
  );
  if (res.status === 404) return { deleted: false, existed: false };
  if (res.status === 401 || res.status === 403) {
    throw new Error('Token inválido ou sem permissão de escrita (HTTP ' + res.status + ').');
  }
  if (res.status === 409) {
    throw new Error('Conflito: o arquivo mudou no GitHub. Tente de novo.');
  }
  if (!res.ok) throw new Error('Falha ao apagar o arquivo de recuperação no GitHub (HTTP ' + res.status + ').');
  return { deleted: true, existed: true };
}

/**
 * Apaga o vault-recovery.json remoto do repositório do próprio usuário,
 * ao desativar a recuperação assistida. Nome do arquivo fixo de
 * propósito: esta função nunca apaga o vault.json. Cópias já
 * exportadas, entregues ao repositório central ou versões antigas no
 * histórico do Git não são recolhidas por esta chamada.
 */
export async function deleteRecovery({ owner, repo, token }) {
  return deleteFile({
    owner, repo, token,
    filename: 'vault-recovery.json',
    message: 'Remover arquivo de recuperação cifrado (recuperação desativada)',
  });
}

/**
 * Testa a conexão: verifica se o repositório existe e se o token tem acesso.
 * @returns {Promise<{ok:boolean, hasVault:boolean}>}
 */
export async function testConnection({ owner, repo, token }) {
  requireConfig({ owner, repo, token });
  const res = await fetch(
    `${API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
    { headers: headers(token) }
  );
  if (res.status === 401 || res.status === 403) {
    throw new Error('Token inválido ou sem acesso a este repositório (HTTP ' + res.status + ').');
  }
  if (res.status === 404) {
    throw new Error('Repositório não encontrado. Confira owner e nome do repositório do cofre.');
  }
  if (!res.ok) throw new Error('Falha ao testar a conexão (HTTP ' + res.status + ').');
  const remote = await fetchVault({ owner, repo, token });
  return { ok: true, hasVault: remote.exists };
}
