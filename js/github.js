// js/github.js — Sync com o GitHub via Contents API.
// O GitHub só recebe o vault.json JÁ cifrado (objeto devolvido por encryptVault).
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
export async function fetchVault({ owner, repo, token }) {
  requireConfig({ owner, repo, token });
  const res = await fetch(
    `${API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/vault.json`,
    { headers: headers(token) }
  );
  if (res.status === 404) return { exists: false, vaultObj: null, sha: null };
  if (res.status === 401 || res.status === 403) {
    throw new Error('Token inválido ou sem acesso a este repositório (HTTP ' + res.status + ').');
  }
  if (!res.ok) throw new Error('Falha ao ler o cofre no GitHub (HTTP ' + res.status + ').');
  const data = await res.json();
  const vaultObj = JSON.parse(bytesToText(base64ToBytes(data.content.replace(/\s/g, ''))));
  return { exists: true, vaultObj, sha: data.sha };
}

/**
 * Grava o vault.json cifrado no repositório do cofre.
 * Se o ficheiro já existir, é preciso o sha atual (obtido aqui se não for passado).
 */
export async function saveVault({ owner, repo, token, vaultObj, sha = null }) {
  requireConfig({ owner, repo, token });
  if (!vaultObj || typeof vaultObj !== 'object') throw new Error('Cofre inválido.');
  let currentSha = sha;
  if (!currentSha) {
    const existing = await fetchVault({ owner, repo, token });
    currentSha = existing.sha;
  }
  const content = bytesToBase64(textToBytes(JSON.stringify(vaultObj)));
  const body = {
    message: 'Atualizar cofre cifrado',
    content,
  };
  if (currentSha) body.sha = currentSha;
  const res = await fetch(
    `${API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/vault.json`,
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
