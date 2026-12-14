// js/app.js — Interface do Cofre de Senhas (ES module, sem dependências).
// Recuperação assistida é OPT-IN, desligada por padrão: só depois de o
// usuário ativar explicitamente dentro do app desbloqueado é que o
// vault-recovery.json (cifrado para a chave pública do sistema, ver
// recovery.js) passa a ser gerado junto ao vault.json no salvamento
// local, na exportação e no sync com o GitHub. Sem ativação, nenhum
// arquivo de recuperação é gerado, guardado, exportado ou sincronizado,
// e qualquer recovery local antigo é removido. É escrow divulgado ao
// usuário antes de ativar: quem guarda a chave privada offline consegue
// abrir o arquivo de recuperação; sem ativar, perder a senha-mestra
// perde o cofre. Falha ao gerar com o opt-in ligado remove o arquivo
// antigo desencontrado e mostra erro, nunca finge proteção.
// A senha-mestra e as entradas decifradas vivem só em memória e são apagadas
// no bloqueio. O token do GitHub vive só em sessionStorage.
// Nunca se regista aqui senha, senha-mestra ou token.

import { encryptVault, decryptVault } from './crypto.js';
import { fetchVault, saveVault, saveRecovery, deleteRecovery, testConnection } from './github.js';
import { encryptRecovery, isRecoveryConfigured, RECOVERY_FILENAME } from './recovery.js';

const LOCAL_KEY = 'senhas.vault.v1';
const RECOVERY_LOCAL_KEY = 'senhas.recovery.v1';
// Preferência do opt-in, neste navegador: '1' = ativado; ausente ou
// qualquer outro valor = desligado (padrão, inclusive para quem já
// usava o app). É só um booleano, sem dado do cofre. Importar outro
// cofre apaga a preferência: o novo cofre começa desligado.
const RECOVERY_OPTIN_KEY = 'senhas.recovery.optin.v1';
const SS_OWNER = 'senhas.github.owner';
const SS_REPO = 'senhas.github.repo';
const SS_TOKEN = 'senhas.github.token';
const AUTO_LOCK_MS = 5 * 60 * 1000; // 5 minutos

let masterPassword = null;
let entries = [];
let vaultObj = null;
let recoveryObj = null; // só ciphertext; apagado no bloqueio por higiene
let recoveryErrorState = false; // última geração com opt-in ligado falhou
let inactivityTimer = null;
const shownPasswords = new Set();

const $ = (id) => document.getElementById(id);
const mensagemEl = $('mensagem');
const telaBloqueio = $('telaBloqueio');
const appEl = $('app');

function showMessage(text, type = '') {
  mensagemEl.textContent = text;
  mensagemEl.className = 'mensagem ' + type;
}

function showLockError(text) {
  $('erroBloqueio').textContent = text;
}

function newId() {
  if (globalThis.crypto && typeof globalThis.crypto.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function loadLocalVault() {
  const raw = localStorage.getItem(LOCAL_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || parsed.version !== 1 || !parsed.salt || !parsed.iv || !parsed.ciphertext) return null;
    return parsed;
  } catch {
    return null;
  }
}

function updateLockScreen() {
  const existing = loadLocalVault();
  const isUnlock = Boolean(existing);
  $('tituloBloqueio').textContent = isUnlock ? 'Abrir cofre' : 'Criar cofre';
  $('textoBloqueio').textContent = isUnlock
    ? 'Introduza a senha-mestra para abrir o cofre guardado neste navegador.'
    : 'Crie uma senha-mestra forte. Ela nunca sai deste navegador. Leia o aviso de recuperação assistida abaixo antes de guardar senhas.';
  $('rotuloConfirmacao').hidden = isUnlock;
  $('confirmacaoSenhaMestra').required = !isUnlock;
  $('botaoBloqueio').textContent = isUnlock ? 'Abrir cofre' : 'Criar cofre';
  $('senhaMestra').value = '';
  $('confirmacaoSenhaMestra').value = '';
  showLockError('');
}

function showApp() {
  telaBloqueio.hidden = true;
  appEl.hidden = false;
  render();
  resetInactivityTimer();
  // Repõe os campos de sync a partir do sessionStorage: lock() limpa-os
  // do DOM, mas a configuração da sessão mantém-se por desenho.
  loadSyncConfigFromSession();
  // Idem para a recuperação: toggle, divulgação e estado só voltam ao
  // DOM com o app desbloqueado; na tela de bloqueio nada disso aparece.
  updateRecoveryUi();
}

// Esconder a tela não basta: sem isto, senhas mostradas, o formulário de
// edição e o token do GitHub continuam em texto claro no DOM depois do
// bloqueio (manual ou automático), legíveis por quem pegar no navegador.
function scrubSensitiveDom() {
  $('listaEntradas').innerHTML = '';
  $('contador').textContent = '';
  $('busca').value = '';
  $('somenteFavoritos').checked = false;
  for (const id of [
    'entradaId', 'entradaSite', 'entradaUrl', 'entradaUsuario',
    'entradaSenha', 'entradaCategoria', 'entradaNotas',
    'novaSenhaMestra', 'confirmacaoNovaMestra',
    'syncOwner', 'syncRepo', 'syncToken',
  ]) {
    $(id).value = '';
  }
  $('entradaFavorito').checked = false;
  $('entradaSenha').type = 'password';
  $('mostrarSenhaForm').textContent = 'Mostrar';
  $('statusSync').textContent = '';
  // Recuperação: toggle, divulgação, estado e rótulos voltam ao neutro.
  // A preferência guardada não aparece na tela de bloqueio.
  $('ativarRecuperacao').checked = false;
  $('textoRecuperacao').textContent = '';
  $('statusRecuperacao').textContent = '';
  $('botaoExportar').textContent = 'Exportar cofre cifrado (vault.json)';
  $('textoSync').textContent = 'O arquivo enviado é sempre o cofre cifrado (vault.json). O token fica só nesta sessão do navegador (sessionStorage) — nunca em localStorage e nunca no repositório.';
  // As opções do filtro guardam os nomes das categorias do cofre e o
  // cabeçalho mostra owner/repo do sync: também são dados do cofre e
  // não devem ficar legíveis na tela de bloqueio. Ao reabrir, render()
  // reconstrói as categorias e loadSyncConfigFromSession() repõe o rótulo.
  const filtro = $('filtroCategoria');
  filtro.innerHTML = '';
  const todas = document.createElement('option');
  todas.value = '';
  todas.textContent = 'Todas as categorias';
  filtro.appendChild(todas);
  filtro.value = '';
  $('modoSync').textContent = 'Modo local';
  $('listaVazia').hidden = true;
}

function lock() {
  masterPassword = null;
  entries = [];
  vaultObj = null;
  recoveryObj = null;
  recoveryErrorState = false;
  shownPasswords.clear();
  if (inactivityTimer) { clearTimeout(inactivityTimer); inactivityTimer = null; }
  scrubSensitiveDom();
  appEl.hidden = true;
  telaBloqueio.hidden = false;
  $('formEntrada').hidden = true;
  $('formTrocarMestra').hidden = true;
  updateLockScreen();
  showMessage('Cofre bloqueado.', '');
}

function resetInactivityTimer() {
  if (inactivityTimer) clearTimeout(inactivityTimer);
  if (!masterPassword) return;
  inactivityTimer = setTimeout(() => {
    lock();
    showMessage('Bloqueado automaticamente após 5 minutos sem atividade.', '');
  }, AUTO_LOCK_MS);
}

['click', 'keydown', 'input', 'pointerdown'].forEach((evt) => {
  document.addEventListener(evt, () => { if (masterPassword) resetInactivityTimer(); }, { passive: true });
});

const RECOVERY_DISCLOSURE_TEXT =
  'Recuperação assistida (escrow) — leia antes de ativar. Ao ativar, ' +
  'o app passa a gerar, junto ao cofre cifrado com a sua senha-mestra ' +
  '(vault.json), um arquivo de recuperação (vault-recovery.json) com as ' +
  'mesmas senhas, cifrado para uma chave do sistema, no salvamento ' +
  'local, na exportação e no sync. Quem guarda a chave privada desse ' +
  'sistema, fora do GitHub, consegue abrir esse arquivo de recuperação ' +
  'se você perder a sua senha-mestra e pedir ajuda. Ou seja: com a ' +
  'recuperação ativada, o cofre não é de conhecimento zero absoluto — ' +
  'você confia no responsável pelo sistema e na guarda offline dessa ' +
  'chave. Sem ativar, nenhum arquivo de recuperação é gerado e perder ' +
  'a senha-mestra perde o cofre, sem recuperação. Nenhuma senha é ' +
  'enviada em texto claro: os arquivos só contêm dados cifrados. A ' +
  'entrega do arquivo de recuperação ao repositório central continua ' +
  'manual; ativar aqui não envia nada sozinho para o responsável.';

function isRecoveryOptIn() {
  return localStorage.getItem(RECOVERY_OPTIN_KEY) === '1';
}

function setRecoveryOptIn(enabled) {
  if (enabled) localStorage.setItem(RECOVERY_OPTIN_KEY, '1');
  else localStorage.removeItem(RECOVERY_OPTIN_KEY);
}

// Volta ao padrão desligado e remove o recovery local. Usado ao
// desativar, ao criar um cofre novo e ao importar outro cofre: a
// ativação consciente era para o cofre anterior, não para este.
function resetRecoveryOptIn() {
  setRecoveryOptIn(false);
  recoveryObj = null;
  recoveryErrorState = false;
  localStorage.removeItem(RECOVERY_LOCAL_KEY);
}

function updateRecoveryUi() {
  const enabled = isRecoveryOptIn();
  $('ativarRecuperacao').checked = enabled;
  $('textoRecuperacao').textContent = RECOVERY_DISCLOSURE_TEXT;
  $('botaoExportar').textContent = enabled
    ? 'Exportar cofre + recuperação cifrados'
    : 'Exportar cofre cifrado (vault.json)';
  $('textoSync').textContent = enabled
    ? 'Recuperação ativada neste navegador: os arquivos enviados são os cifrados vault-recovery.json e vault.json, como par (recuperação primeiro). O token fica só nesta sessão do navegador (sessionStorage) — nunca em localStorage e nunca no repositório.'
    : 'Recuperação desligada neste navegador: só o cofre cifrado (vault.json) é enviado. O token fica só nesta sessão do navegador (sessionStorage) — nunca em localStorage e nunca no repositório.';
  if (!enabled) {
    $('statusRecuperacao').textContent =
      'Recuperação assistida desligada (padrão): nenhum arquivo de recuperação é gerado, guardado, exportado ou sincronizado. Perder a senha-mestra perde o cofre.';
  } else if (recoveryErrorState) {
    $('statusRecuperacao').textContent =
      'Atenção: recuperação ativada, mas o arquivo de recuperação NÃO foi gerado no último salvamento e o antigo foi removido. Você não está protegido pela recuperação até um salvamento gerar o arquivo.';
  } else if (!isRecoveryConfigured()) {
    $('statusRecuperacao').textContent =
      'Atenção: recuperação ativada, mas a chave pública do sistema não está configurada neste app. Nenhum arquivo de recuperação é gerado.';
  } else {
    $('statusRecuperacao').textContent =
      'Recuperação assistida ativada neste navegador: vault-recovery.json é gerado junto ao cofre, cifrado para a chave do sistema.';
  }
}

async function saveLocal() {
  // Com o opt-in ligado, gera os dois arquivos a partir das entradas
  // atuais ANTES de gravar qualquer um: um arquivo de recuperação velho
  // restauraria senhas antigas, por isso nunca se reaproveita um
  // recovery guardado sem regenerar, e uma falha a meio não pode deixar
  // o par desencontrado em silêncio. Com o opt-in desligado (padrão),
  // nenhum recovery é gerado e qualquer um antigo é removido.
  const enabled = isRecoveryOptIn();
  const novoVault = await encryptVault(masterPassword, entries);
  let novoRecovery = null;
  let recoveryError = null;
  if (enabled) {
    if (!isRecoveryConfigured()) {
      recoveryError = new Error('Chave pública do sistema não configurada.');
    } else {
      try {
        novoRecovery = await encryptRecovery(entries);
      } catch (err) {
        recoveryError = err;
      }
    }
  }
  vaultObj = novoVault;
  localStorage.setItem(LOCAL_KEY, JSON.stringify(vaultObj));
  if (novoRecovery) {
    recoveryObj = novoRecovery;
    recoveryErrorState = false;
    localStorage.setItem(RECOVERY_LOCAL_KEY, JSON.stringify(recoveryObj));
  } else {
    recoveryObj = null;
    recoveryErrorState = Boolean(enabled && recoveryError);
    localStorage.removeItem(RECOVERY_LOCAL_KEY);
  }
  // Só atualiza a interface se o app estiver desbloqueado; na abertura,
  // showApp() chama updateRecoveryUi() e mostra o estado já correto.
  if (masterPassword && !appEl.hidden) updateRecoveryUi();
  return { recoveryEnabled: enabled, recoveryOk: Boolean(novoRecovery) };
}

// Ativar/desativar só aqui, com o app desbloqueado, e só com
// confirmação explícita depois da divulgação de escrow acima.
$('ativarRecuperacao').addEventListener('change', async (e) => {
  const querAtivar = e.target.checked;
  if (querAtivar) {
    if (!isRecoveryConfigured()) {
      e.target.checked = false;
      showMessage('Recuperação não configurada neste app: chave pública do sistema ausente. Nada foi ativado.', 'erro');
      updateRecoveryUi();
      return;
    }
    const confirmado = window.confirm(
      'Ativar a recuperação assistida neste navegador?\n\n' +
      'O app passará a gerar, junto ao seu cofre, um arquivo de recuperação com as mesmas senhas, cifrado para uma chave do sistema. ' +
      'Quem guarda a chave privada desse sistema, fora do GitHub, consegue abrir esse arquivo se você perder a senha-mestra e pedir ajuda. ' +
      'Com a recuperação ativada, o cofre não é de conhecimento zero absoluto.\n\n' +
      'Sem ativar, nenhum arquivo de recuperação é gerado e perder a senha-mestra perde o cofre.'
    );
    if (!confirmado) {
      e.target.checked = false;
      updateRecoveryUi();
      return;
    }
    setRecoveryOptIn(true);
    const { recoveryOk } = await saveLocal();
    updateRecoveryUi();
    showMessage(recoveryOk
      ? 'Recuperação assistida ativada e arquivo de recuperação gerado junto ao cofre.'
      : 'Recuperação ativada, mas o arquivo de recuperação NÃO foi gerado. Veja o estado da recuperação.', recoveryOk ? 'ok' : 'erro');
    return;
  }
  const confirmado = window.confirm(
    'Desativar a recuperação assistida neste navegador?\n\n' +
    'O arquivo de recuperação local será removido e o app para de gerar, exportar e sincronizar esse arquivo. ' +
    'Cópias já exportadas, sincronizadas ou entregues ao repositório central não são recolhidas automaticamente, ' +
    'e o histórico do Git mantém versões antigas. Se houver sync configurado nesta sessão, o app tenta apagar o ' +
    'vault-recovery.json do seu repositório do cofre (nunca o vault.json).\n\n' +
    'Sem recuperação, perder a senha-mestra perde o cofre.'
  );
  if (!confirmado) {
    e.target.checked = true;
    updateRecoveryUi();
    return;
  }
  resetRecoveryOptIn();
  updateRecoveryUi();
  const cfg = getSyncConfig();
  if (cfg.owner && cfg.repo && cfg.token) {
    try {
      const result = await deleteRecovery(cfg);
      showMessage(result.deleted
        ? 'Recuperação desativada e vault-recovery.json remoto apagado do seu repositório do cofre. Cópias exportadas ou já entregues ao repositório central não foram recolhidas.'
        : 'Recuperação desativada. Não havia vault-recovery.json remoto para apagar. Cópias exportadas ou já entregues ao repositório central não foram recolhidas.', 'ok');
    } catch {
      showMessage('Recuperação desativada neste navegador, mas NÃO foi possível apagar o vault-recovery.json remoto. Apague-o manualmente do seu repositório do cofre; cópias exportadas ou já entregues ao repositório central também não foram recolhidas.', 'erro');
    }
  } else {
    showMessage('Recuperação desativada e arquivo local removido. Cópias já exportadas, sincronizadas ou entregues ao repositório central não foram recolhidas automaticamente.', 'ok');
  }
  updateRecoveryUi();
});

// ---------- Bloqueio / abertura ----------
$('formBloqueio').addEventListener('submit', async (e) => {
  e.preventDefault();
  const password = $('senhaMestra').value;
  const confirm = $('confirmacaoSenhaMestra').value;
  const existing = loadLocalVault();
  showLockError('');
  if (password.length < 8) { showLockError('A senha-mestra precisa de pelo menos 8 caracteres.'); return; }
  try {
    if (existing) {
      entries = await decryptVault(password, existing);
      vaultObj = existing;
      masterPassword = password;
      // Salvar já na abertura: com o opt-in ligado, regenera o par a
      // partir das entradas atuais; desligado (padrão), remove qualquer
      // recovery local antigo, inclusive de outro cofre importado.
      await saveLocal();
      showApp();
      showMessage('Cofre aberto.', 'ok');
    } else {
      if (password !== confirm) { showLockError('A confirmação não coincide com a senha-mestra.'); return; }
      // Cofre novo começa com a recuperação desligada, mesmo que uma
      // preferência antiga tenha ficado neste navegador.
      resetRecoveryOptIn();
      masterPassword = password;
      entries = [];
      await saveLocal();
      showApp();
      showMessage('Cofre criado. Guarde a senha-mestra num lugar seguro. A recuperação assistida está desligada por padrão.', 'ok');
    }
  } catch {
    showLockError('Senha-mestra incorreta ou cofre corrompido.');
  }
});

// ---------- Renderização / CRUD ----------
function getFilteredEntries() {
  const q = $('busca').value.trim().toLowerCase();
  const cat = $('filtroCategoria').value;
  const onlyFav = $('somenteFavoritos').checked;
  return entries.filter((en) => {
    if (onlyFav && !en.favorito) return false;
    if (cat && en.categoria !== cat) return false;
    if (q && !(String(en.site).toLowerCase().includes(q) || String(en.usuario).toLowerCase().includes(q))) return false;
    return true;
  });
}

function rebuildCategoryFilter() {
  const select = $('filtroCategoria');
  const current = select.value;
  const cats = [...new Set(entries.map((en) => en.categoria).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  select.innerHTML = '';
  const all = document.createElement('option');
  all.value = ''; all.textContent = 'Todas as categorias';
  select.appendChild(all);
  for (const cat of cats) {
    const opt = document.createElement('option');
    opt.value = cat; opt.textContent = cat;
    select.appendChild(opt);
  }
  select.value = cats.includes(current) ? current : '';
}

function render() {
  rebuildCategoryFilter();
  const list = getFilteredEntries();
  const ul = $('listaEntradas');
  ul.innerHTML = '';
  $('contador').textContent = list.length === entries.length
    ? `${entries.length} ${entries.length === 1 ? 'senha guardada' : 'senhas guardadas'}`
    : `${list.length} de ${entries.length} senhas`;
  $('listaVazia').hidden = entries.length !== 0;

  for (const en of list) {
    const li = document.createElement('li');

    const head = document.createElement('div');
    head.className = 'cabecalho-entrada';
    const site = document.createElement('span');
    site.className = 'site';
    site.textContent = (en.favorito ? '★ ' : '') + en.site;
    head.appendChild(site);
    if (en.categoria) {
      const cat = document.createElement('span');
      cat.className = 'categoria';
      cat.textContent = en.categoria;
      head.appendChild(cat);
    }
    li.appendChild(head);

    const user = document.createElement('p');
    user.className = 'detalhe';
    user.textContent = 'Usuário: ' + en.usuario;
    li.appendChild(user);

    if (en.url) {
      const urlP = document.createElement('p');
      urlP.className = 'detalhe';
      const a = document.createElement('a');
      a.href = en.url; a.textContent = en.url; a.target = '_blank'; a.rel = 'noopener noreferrer';
      urlP.appendChild(a);
      li.appendChild(urlP);
    }

    const senhaP = document.createElement('p');
    senhaP.className = 'detalhe';
    const senhaSpan = document.createElement('span');
    senhaSpan.className = 'senha-mostrada';
    senhaSpan.textContent = shownPasswords.has(en.id) ? en.senha : '••••••••';
    senhaP.appendChild(document.createTextNode('Senha: '));
    senhaP.appendChild(senhaSpan);
    li.appendChild(senhaP);

    if (en.notas) {
      const notas = document.createElement('p');
      notas.className = 'detalhe';
      notas.textContent = 'Notas: ' + en.notas;
      li.appendChild(notas);
    }

    const botoes = document.createElement('div');
    botoes.className = 'botoes-entrada';

    const btnMostrar = document.createElement('button');
    btnMostrar.type = 'button';
    btnMostrar.textContent = shownPasswords.has(en.id) ? 'Ocultar' : 'Mostrar';
    btnMostrar.addEventListener('click', () => {
      if (shownPasswords.has(en.id)) shownPasswords.delete(en.id); else shownPasswords.add(en.id);
      render();
    });
    botoes.appendChild(btnMostrar);

    const btnCopiar = document.createElement('button');
    btnCopiar.type = 'button';
    btnCopiar.textContent = 'Copiar senha';
    btnCopiar.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(en.senha);
        showMessage('Senha copiada.', 'ok');
      } catch {
        showMessage('Não foi possível copiar. Permita o acesso à área de transferência.', 'erro');
      }
    });
    botoes.appendChild(btnCopiar);

    const btnEditar = document.createElement('button');
    btnEditar.type = 'button';
    btnEditar.textContent = 'Editar';
    btnEditar.addEventListener('click', () => openEntryForm(en));
    botoes.appendChild(btnEditar);

    const btnExcluir = document.createElement('button');
    btnExcluir.type = 'button';
    btnExcluir.className = 'excluir';
    btnExcluir.textContent = 'Excluir';
    btnExcluir.addEventListener('click', async () => {
      if (!window.confirm(`Excluir a senha de “${en.site}”?`)) return;
      entries = entries.filter((x) => x.id !== en.id);
      shownPasswords.delete(en.id);
      await saveLocal();
      render();
      showMessage('Entrada excluída.', 'ok');
    });
    botoes.appendChild(btnExcluir);

    li.appendChild(botoes);
    ul.appendChild(li);
  }
}

$('busca').addEventListener('input', render);
$('filtroCategoria').addEventListener('change', render);
$('somenteFavoritos').addEventListener('change', render);

function openEntryForm(en = null) {
  $('formEntrada').hidden = false;
  $('tituloEntrada').textContent = en ? 'Editar senha' : 'Nova senha';
  $('entradaId').value = en ? en.id : '';
  $('entradaSite').value = en ? en.site : '';
  $('entradaUrl').value = en ? en.url : '';
  $('entradaUsuario').value = en ? en.usuario : '';
  $('entradaSenha').value = en ? en.senha : '';
  $('entradaSenha').type = 'password';
  $('mostrarSenhaForm').textContent = 'Mostrar';
  $('entradaCategoria').value = en ? en.categoria : '';
  $('entradaNotas').value = en ? en.notas : '';
  $('entradaFavorito').checked = en ? Boolean(en.favorito) : false;
  $('entradaSite').focus();
}

$('botaoNovo').addEventListener('click', () => openEntryForm(null));
$('botaoCancelarEntrada').addEventListener('click', () => { $('formEntrada').hidden = true; });
$('botaoBloquear').addEventListener('click', lock);

$('mostrarSenhaForm').addEventListener('click', () => {
  const input = $('entradaSenha');
  const show = input.type === 'password';
  input.type = show ? 'text' : 'password';
  $('mostrarSenhaForm').textContent = show ? 'Ocultar' : 'Mostrar';
});

$('formSenha').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = $('entradaId').value;
  const data = {
    site: $('entradaSite').value.trim(),
    url: $('entradaUrl').value.trim(),
    usuario: $('entradaUsuario').value.trim(),
    senha: $('entradaSenha').value,
    categoria: $('entradaCategoria').value.trim(),
    notas: $('entradaNotas').value.trim(),
    favorito: $('entradaFavorito').checked,
  };
  if (!data.site || !data.usuario || !data.senha) {
    showMessage('Preencha site, usuário e senha.', 'erro');
    return;
  }
  const now = new Date().toISOString();
  if (id) {
    const idx = entries.findIndex((x) => x.id === id);
    if (idx === -1) { showMessage('Entrada não encontrada.', 'erro'); return; }
    entries[idx] = { ...entries[idx], ...data, atualizadoEm: now };
  } else {
    entries.push({ id: newId(), ...data, criadoEm: now, atualizadoEm: now });
  }
  await saveLocal();
  $('formEntrada').hidden = true;
  render();
  showMessage('Senha guardada.', 'ok');
});

// ---------- Gerador de senhas ----------
function generatePassword(length, sets) {
  const pool = sets.join('');
  if (!pool || length < 1) throw new Error('Escolha pelo menos um conjunto de caracteres.');
  const values = new Uint32Array(length);
  globalThis.crypto.getRandomValues(values);
  const chars = Array.from(values, (v) => pool[v % pool.length]);
  // Garante pelo menos um caractere de cada conjunto escolhido.
  sets.forEach((set, i) => {
    if (i < chars.length) chars[i] = set[values[i] % set.length];
  });
  return chars.join('');
}

$('botaoGerar').addEventListener('click', () => {
  const length = Math.min(64, Math.max(8, Number($('tamanhoSenha').value) || 16));
  const sets = [];
  if ($('genMaiusculas').checked) sets.push('ABCDEFGHIJKLMNOPQRSTUVWXYZ');
  if ($('genMinusculas').checked) sets.push('abcdefghijklmnopqrstuvwxyz');
  if ($('genNumeros').checked) sets.push('0123456789');
  if ($('genSimbolos').checked) sets.push('!@#$%^&*()-_=+[]{};:,.<>?');
  try {
    $('entradaSenha').value = generatePassword(length, sets);
    $('entradaSenha').type = 'text';
    $('mostrarSenhaForm').textContent = 'Ocultar';
    showMessage('Senha gerada. Guarde a entrada para a registar no cofre.', 'ok');
  } catch {
    showMessage('Escolha pelo menos um conjunto de caracteres para gerar.', 'erro');
  }
});

// ---------- Exportar / importar ----------
function downloadJson(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

$('botaoExportar').addEventListener('click', async () => {
  if (!vaultObj) { showMessage('Não há cofre para exportar.', 'erro'); return; }
  // Regenera a partir das entradas atuais antes de exportar. Com o
  // opt-in ligado, vault.json e vault-recovery.json são do mesmo
  // momento (nota: dois downloads seguidos podem pedir permissão de
  // downloads múltiplos no navegador, ver NOTAS.md). Desligado, só o
  // vault.json sai.
  let resultado;
  try {
    resultado = await saveLocal();
  } catch {
    showMessage('Não foi possível preparar a exportação. Nada foi exportado.', 'erro');
    return;
  }
  downloadJson('vault.json', vaultObj);
  if (!resultado.recoveryEnabled) {
    showMessage('Cofre cifrado exportado (vault.json). Recuperação desligada: nenhum arquivo de recuperação foi exportado.', 'ok');
  } else if (recoveryObj) {
    downloadJson(RECOVERY_FILENAME, recoveryObj);
    showMessage('Cofre cifrado e arquivo de recuperação exportados. Confira se os dois downloads chegaram.', 'ok');
  } else {
    showMessage('Cofre cifrado exportado (vault.json), mas o arquivo de recuperação NÃO foi gerado. Você não está protegido pela recuperação — veja o estado dela.', 'erro');
  }
});

async function importFile(file, fromLock) {
  try {
    const text = await file.text();
    const parsed = JSON.parse(text);
    if (!parsed || parsed.version !== 1 || !parsed.salt || !parsed.iv || !parsed.ciphertext) {
      throw new Error('Ficheiro inválido.');
    }
    if (fromLock) {
      // Na tela de bloqueio não dá para decifrar antes (ainda não há
      // senha-mestra), então nunca substituir em silêncio: se já houver
      // um cofre neste navegador, confirmar antes de sobrescrever.
      if (loadLocalVault() && !window.confirm(
        'Já existe um cofre guardado neste navegador. Importar este ficheiro vai substituí-lo e o cofre atual será perdido se você não tiver um vault.json exportado. Continuar?'
      )) return;
      localStorage.setItem(LOCAL_KEY, JSON.stringify(parsed));
      // Cofre importado é outro cofre: a ativação anterior não vale
      // para ele. Volta ao padrão desligado e remove o recovery antigo;
      // um novo só é gerado se o usuário ativar de novo, já desbloqueado.
      resetRecoveryOptIn();
      updateLockScreen();
      showMessage('Cofre importado. Introduza a senha-mestra para o abrir. A recuperação assistida voltou a ficar desligada.', 'ok');
      return;
    }
    // No app desbloqueado: só substitui se decifrar com a senha-mestra atual.
    const imported = await decryptVault(masterPassword, parsed);
    if (!window.confirm('Substituir o cofre atual pelo ficheiro importado? A recuperação assistida volta a ficar desligada para o cofre importado.')) return;
    entries = imported;
    resetRecoveryOptIn();
    await saveLocal();
    render();
    updateRecoveryUi();
    showMessage('Cofre importado. Recuperação assistida desligada: ative de novo se quiser, depois de ler o aviso.', 'ok');
  } catch {
    showMessage('Não foi possível importar: ficheiro inválido ou senha-mestra diferente.', 'erro');
  }
}

$('importarApp').addEventListener('change', (e) => {
  const file = e.target.files && e.target.files[0];
  if (file) importFile(file, false);
  e.target.value = '';
});
$('importarBloqueio').addEventListener('change', (e) => {
  const file = e.target.files && e.target.files[0];
  if (file) importFile(file, true);
  e.target.value = '';
});

// ---------- Trocar senha-mestra ----------
$('botaoTrocarMestra').addEventListener('click', () => { $('formTrocarMestra').hidden = false; });
$('cancelarTrocaMestra').addEventListener('click', () => { $('formTrocarMestra').hidden = true; });
$('formTrocarMestra').addEventListener('submit', async (e) => {
  e.preventDefault();
  const nova = $('novaSenhaMestra').value;
  const confirm = $('confirmacaoNovaMestra').value;
  if (nova.length < 8) { showMessage('A nova senha-mestra precisa de pelo menos 8 caracteres.', 'erro'); return; }
  if (nova !== confirm) { showMessage('A confirmação não coincide.', 'erro'); return; }
  masterPassword = nova;
  await saveLocal(); // encryptVault gera salt novo a cada chamada
  $('formTrocarMestra').hidden = true;
  $('novaSenhaMestra').value = '';
  $('confirmacaoNovaMestra').value = '';
  showMessage('Senha-mestra trocada e cofre re-cifrado.', 'ok');
});

// ---------- Sync GitHub ----------
function getSyncConfig() {
  return {
    owner: $('syncOwner').value.trim(),
    repo: $('syncRepo').value.trim(),
    token: $('syncToken').value.trim(),
  };
}

function saveSyncConfigToSession() {
  const cfg = getSyncConfig();
  sessionStorage.setItem(SS_OWNER, cfg.owner);
  sessionStorage.setItem(SS_REPO, cfg.repo);
  sessionStorage.setItem(SS_TOKEN, cfg.token);
}

function loadSyncConfigFromSession() {
  $('syncOwner').value = sessionStorage.getItem(SS_OWNER) || '';
  $('syncRepo').value = sessionStorage.getItem(SS_REPO) || '';
  $('syncToken').value = sessionStorage.getItem(SS_TOKEN) || '';
  updateSyncModeLabel();
}

function updateSyncModeLabel() {
  const owner = sessionStorage.getItem(SS_OWNER);
  const repo = sessionStorage.getItem(SS_REPO);
  const token = sessionStorage.getItem(SS_TOKEN);
  $('modoSync').textContent = (owner && repo && token)
    ? `Sync GitHub configurado: ${owner}/${repo}`
    : 'Modo local';
}

$('botaoTestarSync').addEventListener('click', async () => {
  saveSyncConfigToSession();
  updateSyncModeLabel();
  $('statusSync').textContent = 'A testar conexão…';
  try {
    const result = await testConnection(getSyncConfig());
    $('statusSync').textContent = result.hasVault
      ? 'Conexão OK. Já existe um vault.json neste repositório.'
      : 'Conexão OK. Ainda não há vault.json neste repositório.';
    showMessage('Conexão com o GitHub OK.', 'ok');
  } catch (err) {
    $('statusSync').textContent = err.message || 'Falha na conexão.';
    showMessage('Falha ao testar a conexão com o GitHub.', 'erro');
  }
});

$('botaoSincronizar').addEventListener('click', async () => {
  saveSyncConfigToSession();
  updateSyncModeLabel();
  $('statusSync').textContent = 'A enviar cofre cifrado…';
  try {
    const { recoveryEnabled, recoveryOk } = await saveLocal();
    if (!recoveryEnabled) {
      // Desligado: só o vault.json é enviado. Um vault-recovery.json
      // remoto antigo não é atualizado nem apagado aqui; quem desativou
      // a recuperação já teve a tentativa de remoção no ato de desativar.
      await saveVault({ ...getSyncConfig(), vaultObj });
      $('statusSync').textContent = 'Cofre cifrado enviado para o GitHub. Recuperação desligada: nenhum arquivo de recuperação foi enviado.';
      showMessage('Sincronizado com o GitHub (só vault.json).', 'ok');
      return;
    }
    if (!recoveryOk || !recoveryObj) {
      throw new Error('Arquivo de recuperação não gerado; sync cancelado para não enviar o cofre sem o par nem deixar um recovery remoto antigo desencontrado. Veja o estado da recuperação.');
    }
    // Recuperação primeiro: se o segundo envio falhar, o arquivo de
    // recuperação no GitHub é o mais novo (nunca um velho a fingir
    // cobertura atual) e o erro abaixo diz exatamente o que falta.
    await saveRecovery({ ...getSyncConfig(), recoveryObj });
    try {
      await saveVault({ ...getSyncConfig(), vaultObj });
    } catch (err) {
      $('statusSync').textContent = 'vault-recovery.json enviado, mas o vault.json falhou. Sincronize de novo para completar o par.';
      throw err;
    }
    $('statusSync').textContent = 'Cofre cifrado e arquivo de recuperação enviados para o GitHub.';
    showMessage('Sincronizado com o GitHub (vault.json + vault-recovery.json).', 'ok');
  } catch (err) {
    $('statusSync').textContent = err.message || 'Falha ao sincronizar.';
    showMessage('Falha ao sincronizar com o GitHub.', 'erro');
  }
});

$('botaoBaixarSync').addEventListener('click', async () => {
  saveSyncConfigToSession();
  updateSyncModeLabel();
  $('statusSync').textContent = 'A baixar cofre do GitHub…';
  try {
    const remote = await fetchVault(getSyncConfig());
    if (!remote.exists) {
      $('statusSync').textContent = 'Ainda não há vault.json neste repositório.';
      return;
    }
    const imported = await decryptVault(masterPassword, remote.vaultObj);
    if (entries.length > 0 && !window.confirm('Substituir o cofre local pela versão do GitHub?')) return;
    entries = imported;
    await saveLocal();
    render();
    updateRecoveryUi();
    $('statusSync').textContent = 'Cofre baixado do GitHub e guardado localmente.';
    showMessage('Cofre baixado do GitHub.', 'ok');
  } catch {
    $('statusSync').textContent = 'Não foi possível baixar: cofre remoto inválido ou senha-mestra diferente.';
    showMessage('Falha ao baixar o cofre do GitHub.', 'erro');
  }
});

// ---------- Init ----------
// Não carregar a configuração de sync aqui: preencheria o campo do token
// no DOM (e o rótulo owner/repo no cabeçalho) já na tela de bloqueio,
// antes de abrir o cofre. showApp() repõe tudo ao desbloquear.
updateLockScreen();
