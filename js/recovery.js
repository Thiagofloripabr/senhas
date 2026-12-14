// js/recovery.js — Arquivo de recuperação (escrow) do Cofre de Senhas.
// Protótipo local, NÃO publicado. Sem dependências, WebCrypto apenas.
//
// Desenho: o app público cifra as entradas para a chave PÚBLICA do sistema.
// Nenhum segredo existe neste módulo nem precisa existir no app público:
// quem cifra só precisa da chave pública. Só a chave PRIVADA correspondente,
// guardada OFFLINE pelo responsável pelo sistema, decifra o arquivo de
// recuperação. Por isso este módulo é encrypt-only de propósito: não há
// função de decifrar aqui, para a chave privada nunca ser pedida, colada
// ou usada no navegador do app público. A decifragem de recuperação é um
// procedimento offline, fora deste app (ver NOTAS.md).
//
// ATENÇÃO — escrow opt-in: a recuperação é uma opção que o usuário
// ativa dentro do app desbloqueado, desligada por padrão. Só com ela
// ativada este módulo é chamado. Quem detém a chave privada offline
// consegue abrir os arquivos de recuperação gerados; sem ativar,
// nenhum arquivo de recuperação existe e perder a senha-mestra perde
// o cofre. Isto está divulgado ao usuário antes da ativação.

export const RECOVERY_FILENAME = 'vault-recovery.json';
export const RECOVERY_VERSION = 1;

// Chave pública real do sistema, gerada offline pelo responsável em
// 2026-12-14 (RSA-OAEP 4096, SPKI base64). keyId: 48dc9231297c1e250e207bf809c59bd19e6e61dd95e635241f6c67620b188323
// A chave privada correspondente NUNCA entra neste arquivo, no
// repositório, no chat ou em qualquer serviço online.
export const RECOVERY_PUBLIC_KEY_SPKI_BASE64 =
  'MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAycjnwtiYwFBhbD8uisyy6mH0bioyr5H3UX25QTHR7EXGQmgfG+tgZmXuyG0keHeg6Tc/RIRkktHKyJFlRg5UH6oaiDJnlghYGPMviJeH63en5TlfdCg/FMRMSSPX506CUrE80M5FYTtC0ESRgdAcKekFM2+RLgxo5Wjj2BKOlaP+Dyu7ru5dFmpDSlaet7Y1CS6niZwK4/QGrMwq/zf+/SeLge3NR+HnSMZIuVzPHxzexmaTWevFAnsWJoTGzipPEYO2CvqBWS0rZlGETZiyXOpS8aZgsclbqzwVLdd3RY6D4gQV7ne/4eQvtrb0yWwKS8GTKfk2tXpLYajSwu/eaY/Y4EWb67IcU3KwFcqRRg7GTQTD6uivXuyE08Ogqbuy2Y7wh9fM02gIaA8HD+G82b89GNIgAVPqaBIS+thiDKuAHit9b4uHZfwtkI3a3Gx3uonFyTQceZsirPSGuM3HY1oedeRtLz8a3HE1WR8wW16xIOkApXnjKGxxHpDcKRsYA9wPPX9rw0fcSoh2TvNpgDR5bRYiAFbDzWGFl2ERbqUJrTrNKUd7Y44KXnxBOvAgGSoiMHl1U7qQhXAztTfpy6BIrwYTs7qYOddV+1ZhmMQ09/DauGzVnAHz211nnPVMrZkeQG5f6bwIVewCiCs3MlMDfl289HKSvHUBsq6KtAECAwEAAQ==';

const IV_BYTES = 12;
const DATA_KEY_BYTES = 32; // AES-256

const encoder = new TextEncoder();

function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

/**
 * A recuperação só pode ser ativada quando há uma chave pública SPKI
 * base64 plausível. Sem isso, o app não deve gerar arquivo de
 * recuperação nenhum (nem fingir que gerou), mesmo com o opt-in ligado.
 * Isto é só a configuração da chave; quem decide gerar é o opt-in do
 * usuário, gerido pelo app.js.
 */
export function isRecoveryConfigured(publicKeySpkiBase64 = RECOVERY_PUBLIC_KEY_SPKI_BASE64) {
  return (
    typeof publicKeySpkiBase64 === 'string' &&
    !publicKeySpkiBase64.includes('PLACEHOLDER') &&
    publicKeySpkiBase64.length >= 200
  );
}

/**
 * Cifra as entradas para o arquivo de recuperação.
 *
 * Esquema híbrido:
 *  1. chave de dados aleatória de 32 bytes (AES-256-GCM) cifra o JSON
 *     das entradas, com IV aleatório de 12 bytes e AAD ligando o
 *     ciphertext ao tipo/versão/keyId do arquivo;
 *  2. a chave de dados é cifrada com a chave pública do sistema
 *     (RSA-OAEP com SHA-256) e guardada em `wrappedKey`.
 *
 * @param {Array<Object>} entries - entradas do cofre (mesmo formato do vault.json)
 * @param {{publicKeySpkiBase64?: string}} [options]
 * @returns {Promise<{version:number, type:string, keyId:string,
 *   alg:{keyWrap:string, content:string}, wrappedKey:string, iv:string,
 *   ciphertext:string, createdAt:string}>}
 */
export async function encryptRecovery(entries, options = {}) {
  if (!Array.isArray(entries)) throw new Error('Entradas inválidas.');
  const publicKeySpkiBase64 = options.publicKeySpkiBase64 ?? RECOVERY_PUBLIC_KEY_SPKI_BASE64;
  if (!isRecoveryConfigured(publicKeySpkiBase64)) {
    throw new Error('Recuperação não configurada: chave pública do sistema ainda é placeholder.');
  }

  const spkiBytes = base64ToBytes(publicKeySpkiBase64.replace(/\s/g, ''));
  const fingerprint = await globalThis.crypto.subtle.digest('SHA-256', spkiBytes);
  const keyId = bytesToHex(new Uint8Array(fingerprint));

  const publicKey = await globalThis.crypto.subtle.importKey(
    'spki',
    spkiBytes,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt']
  );

  const dataKeyBytes = randomBytes(DATA_KEY_BYTES);
  const dataKey = await globalThis.crypto.subtle.importKey(
    'raw',
    dataKeyBytes,
    { name: 'AES-GCM' },
    false,
    ['encrypt']
  );

  const iv = randomBytes(IV_BYTES);
  const additionalData = encoder.encode(`senhas-recovery:v${RECOVERY_VERSION}:${keyId}`);
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData },
    dataKey,
    encoder.encode(JSON.stringify(entries))
  );

  const wrappedKey = await globalThis.crypto.subtle.encrypt(
    { name: 'RSA-OAEP' },
    publicKey,
    dataKeyBytes
  );

  return {
    version: RECOVERY_VERSION,
    type: 'senhas-recovery',
    keyId,
    alg: { keyWrap: 'RSA-OAEP-256', content: 'AES-256-GCM' },
    wrappedKey: bytesToBase64(new Uint8Array(wrappedKey)),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
    createdAt: new Date().toISOString(),
  };
}
