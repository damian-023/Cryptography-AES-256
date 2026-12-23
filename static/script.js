const stateGrid = document.getElementById('stateGrid');
for (let i = 0; i < 16; i++) {
  const cell = document.createElement('div');
  cell.className = 'cell';
  cell.textContent = '00';
  stateGrid.appendChild(cell);
}
const cells = [...stateGrid.children];

function animateGrid(seedText) {
  const bytes = [...seedText].map(c => c.charCodeAt(0) % 256);
  cells.forEach((cell, i) => {
    setTimeout(() => {
      const byte = bytes.length ? bytes[i % bytes.length] : Math.floor(Math.random() * 256);
      cell.textContent = byte.toString(16).padStart(2, '0');
      cell.classList.add('lit');
      setTimeout(() => cell.classList.remove('lit'), 500);
    }, i * 35);
  });
}

async function callApi(endpoint, body) {
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || 'Error inesperado.');
  return data;
}

function showError(el, message) {
  el.textContent = message;
  el.hidden = false;
}

// --- Cifrar ---
const btnEncrypt = document.getElementById('btnEncrypt');
const encryptError = document.getElementById('encryptError');
const encryptResult = document.getElementById('encryptResult');
const encryptOutput = document.getElementById('encryptOutput');

btnEncrypt.addEventListener('click', async () => {
  const text = document.getElementById('plaintext').value;
  const password = document.getElementById('passE').value;
  encryptError.hidden = true;
  encryptResult.hidden = true;

  if (!text || !password) {
    showError(encryptError, 'Escribe un texto y una contraseña.');
    return;
  }

  btnEncrypt.disabled = true;
  animateGrid(text);
  try {
    const data = await callApi('/encrypt', { text, password });
    encryptOutput.value = data.payload;
    encryptResult.hidden = false;
  } catch (err) {
    showError(encryptError, err.message);
  } finally {
    btnEncrypt.disabled = false;
  }
});

document.getElementById('copyBtn').addEventListener('click', () => {
  encryptOutput.select();
  navigator.clipboard.writeText(encryptOutput.value);
});

// --- Descifrar ---
const btnDecrypt = document.getElementById('btnDecrypt');
const decryptError = document.getElementById('decryptError');
const decryptResult = document.getElementById('decryptResult');
const decryptOutput = document.getElementById('decryptOutput');

btnDecrypt.addEventListener('click', async () => {
  const payload = document.getElementById('ciphertext').value.trim();
  const password = document.getElementById('passD').value;
  decryptError.hidden = true;
  decryptResult.hidden = true;

  if (!payload || !password) {
    showError(decryptError, 'Pega el texto cifrado y escribe la contraseña.');
    return;
  }

  btnDecrypt.disabled = true;
  try {
    const data = await callApi('/decrypt', { payload, password });
    decryptOutput.value = data.text;
    decryptResult.hidden = false;
    animateGrid(data.text);
  } catch (err) {
    showError(decryptError, err.message);
  } finally {
    btnDecrypt.disabled = false;
  }
});
