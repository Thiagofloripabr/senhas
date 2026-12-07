// js/crypto.js — Criptografia do cofre (100% no navegador / WebCrypto).
// Sem dependências externas. Funciona no navegador e no Node (globalThis.crypto.subtle).
// Nenhuma função aqui regista ou expõe senhas: só cifra e decifra bytes.

const ITERATIONS = 600000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const VAULT_VERSION = 1;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function randomBytes(length) {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

// Base64 <-> bytes, tratando Unicode corretamente (via TextEncoder/TextDecoder,
// nunca via btoa/atob direto sobre texto com acentos).
export function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function textToBytes(text) {
  return encoder.encode(text);
}

export function bytesToText(bytes) {
  return decoder.decode(bytes);
}

/**
 * Deriva a chave AES-256-GCM a partir da senha-mestra e do salt.
 * @param {string} masterPassword
 * @param {Uint8Array} salt - 16 bytes
 * @returns {Promise<CryptoKey>}
 */
export async function deriveKey(masterPassword, salt) {
  if (typeof masterPassword !== 'string' || masterPassword.length === 0) {
    throw new Error('Senha-mestra vazia.');
  }
  if (!(salt instanceof Uint8Array) || salt.length !== SALT_BYTES) {
    throw new Error('Salt inválido.');
  }
  const keyMaterial = await globalThis.crypto.subtle.importKey(
    'raw',
    textToBytes(masterPassword),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return globalThis.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations: ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Cifra a lista de entradas e devolve o objeto do cofre.
 * Gera salt novo (16 bytes) e IV novo (12 bytes) a cada chamada.
 * @param {string} masterPassword
 * @param {Array<Object>} entries - [{id, site, url, usuario, senha, categoria, notas, favorito, criadoEm, atualizadoEm}]
 * @returns {Promise<{version:number, salt:string, iv:string, ciphertext:string}>}
 */
export async function encryptVault(masterPassword, entries) {
  if (!Array.isArray(entries)) throw new Error('Entradas inválidas.');
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const key = await deriveKey(masterPassword, salt);
  const plaintext = textToBytes(JSON.stringify(entries));
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    plaintext
  );
  return {
    version: VAULT_VERSION,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

/**
 * Decifra um objeto de cofre. Falha (rejeita) se a senha estiver errada
 * ou se o conteúdo estiver corrompido — o AES-GCM deteta a adulteração.
 * @param {string} masterPassword
 * @param {{version:number, salt:string, iv:string, ciphertext:string}} vaultObj
 * @returns {Promise<Array<Object>>}
 */
export async function decryptVault(masterPassword, vaultObj) {
  if (!vaultObj || vaultObj.version !== VAULT_VERSION) {
    throw new Error('Formato de cofre não suportado.');
  }
  if (!vaultObj.salt || !vaultObj.iv || !vaultObj.ciphertext) {
    throw new Error('Cofre incompleto.');
  }
  const salt = base64ToBytes(vaultObj.salt);
  const iv = base64ToBytes(vaultObj.iv);
  const ciphertext = base64ToBytes(vaultObj.ciphertext);
  const key = await deriveKey(masterPassword, salt);
  const plaintext = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    key,
    ciphertext
  );
  const entries = JSON.parse(bytesToText(new Uint8Array(plaintext)));
  if (!Array.isArray(entries)) throw new Error('Conteúdo do cofre inválido.');
  return entries;
}

export const CRYPTO_PARAMS = { iterations: ITERATIONS, saltBytes: SALT_BYTES, ivBytes: IV_BYTES, version: VAULT_VERSION };
