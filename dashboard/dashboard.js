let apiKey;
const form = document.querySelector('#connect-form');
const keyInput = document.querySelector('#api-key');
const select = document.querySelector('#mailbox-select');
const list = document.querySelector('#messages');
const errorBox = document.querySelector('#error');
const status = document.querySelector('#connection-status');
const refresh = document.querySelector('#refresh');

async function request(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { authorization: `Bearer ${apiKey}`, ...(options.headers ?? {}) },
    cache: 'no-store',
  });
  const body = await response.json();
  if (!response.ok) {
    const error = new Error(body?.error?.message ?? `HTTP ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return body;
}

function showError(message = '') {
  errorBox.textContent = message;
  errorBox.hidden = !message;
}

function renderMessages(messages) {
  list.replaceChildren();
  document.querySelector('#message-count').textContent = `${messages.length} ${messages.length === 1 ? 'mensaje' : 'mensajes'}`;
  if (!messages.length) {
    const empty = document.createElement('li');
    empty.textContent = 'Este mailbox todavía no tiene mensajes.';
    list.append(empty);
    return;
  }
  for (const message of messages) {
    const item = document.createElement('li');
    item.className = 'message';
    const title = document.createElement('h3');
    title.textContent = message.subject || '(sin asunto)';
    const meta = document.createElement('time');
    meta.dateTime = message.createdAt;
    meta.textContent = `${message.from || 'remitente desconocido'} · ${new Date(message.createdAt).toLocaleString()}`;
    const body = document.createElement('p');
    body.textContent = message.text || '[Mensaje sin texto]';
    item.append(title, meta, body);
    list.append(item);
  }
}

async function load() {
  if (!apiKey) return;
  showError();
  try {
    const [mailboxes, queue] = await Promise.all([request('/api/v1/mailboxes'), request('/api/v1/queue')]);
    const selected = select.value;
    select.replaceChildren();
    for (const mailbox of mailboxes.data) {
      const option = document.createElement('option');
      option.value = mailbox.id;
      option.textContent = mailbox.address;
      select.append(option);
    }
    if (selected && [...select.options].some((option) => option.value === selected)) select.value = selected;
    select.disabled = mailboxes.data.length === 0;
    document.querySelector('#queue-status').textContent = Object.entries(queue.data)
      .map(([name, count]) => `${name}: ${count}`).join(' · ') || 'No hay trabajos pendientes.';
    if (!select.value) return renderMessages([]);
    renderMessages((await request(`/api/v1/mailboxes/${encodeURIComponent(select.value)}/messages`)).data);
  } catch (error) {
    if (error.status === 401) {
      disconnect();
      showError('La API key no es válida o fue revocada.');
      return;
    }
    showError(error.message);
  }
}

function disconnect() {
  apiKey = undefined;
  keyInput.value = '';
  select.disabled = true;
  select.replaceChildren(new Option('Conecta una API key', ''));
  refresh.disabled = true;
  status.textContent = 'Desconectado';
  document.querySelector('#queue-status').textContent = 'Sin datos';
  renderMessages([]);
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  apiKey = keyInput.value;
  keyInput.value = '';
  status.textContent = 'Conectando…';
  refresh.disabled = false;
  await load();
  status.textContent = apiKey ? 'Conectado. La clave permanece solo en memoria.' : 'Desconectado';
});
refresh.addEventListener('click', load);
select.addEventListener('change', load);
document.querySelector('#disconnect').addEventListener('click', disconnect);
