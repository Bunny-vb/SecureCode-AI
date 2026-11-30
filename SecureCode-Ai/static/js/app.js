// Client-side interactivity for AI-Powered Secure Code Review Assistant

function syncThemeButton() {
  const current = document.documentElement.getAttribute('data-bs-theme') || 'dark';
  const icon = document.getElementById('themeToggleIcon');
  const label = document.getElementById('themeToggleLabel');
  if (!icon || !label) return;
  if (current === 'dark') {
    icon.className = 'bi bi-sun-fill me-1 text-accent-amber';
    label.textContent = 'Light';
  } else {
    icon.className = 'bi bi-moon-stars-fill me-1';
    label.textContent = 'Dark';
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-bs-theme') || 'dark';
  const next = current === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-bs-theme', next);
  localStorage.setItem('scr_label_theme', next);
  syncThemeButton();
}

function formatUtcDatesToLocalAmPm() {
  document.querySelectorAll('.js-local-dt').forEach((el) => {
    const raw = (el.textContent || '').trim();
    const m = raw.match(/^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})\s*UTC$/);
    if (!m) return;
    const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
    if (Number.isNaN(d.getTime())) return;
    const datePart = d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
    const timePart = d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: true });
    el.textContent = `${datePart}, ${timePart}`;
  });
}

document.addEventListener('DOMContentLoaded', () => {
  syncThemeButton();
  formatUtcDatesToLocalAmPm();
});

function togglePasswordVisibility(inputId, btn) {
  const input = document.getElementById(inputId);
  if (!input) return;
  const isHidden = input.type === 'password';
  input.type = isHidden ? 'text' : 'password';
  const icon = btn?.querySelector('i');
  if (icon) {
    icon.className = isHidden ? 'bi bi-eye-slash-fill' : 'bi bi-eye-fill';
  }
  if (btn) {
    btn.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
    btn.setAttribute('title', isHidden ? 'Hide password' : 'Show password');
  }
}

function toggleBeginnerMode() {
  const checked = Boolean(document.getElementById('beginnerToggle')?.checked);
  const wrapper = document.getElementById('beginnerToggleWrapper');
  if (wrapper) {
    wrapper.classList.toggle('is-active', checked);
  }
  document.querySelectorAll('.beginner-section').forEach((el) => {
    el.classList.toggle('d-none', !checked);
  });
  document.querySelectorAll('.technical-section').forEach((el) => {
    el.classList.toggle('d-none', checked);
  });
}

function jumpToLine(lineNo) {
  const target = document.getElementById('src-line-' + lineNo);
  if (target) {
    target.scrollIntoView({ behavior: 'smooth', block: 'center' });
    target.classList.add('border', 'border-info');
    setTimeout(() => target.classList.remove('border', 'border-info'), 1800);
  }
}

async function verifyFix(reviewId, csrfToken) {
  const btn = document.getElementById('verifyFixBtn');
  const box = document.getElementById('verifyResultBox');
  const editor = document.getElementById('fixedCodeEditor');
  if (!editor || !box) return;

  btn.disabled = true;
  btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Rescanning...';

  try {
    const resp = await fetch(`/reviews/${reviewId}/verify-fix`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        csrf_token: csrfToken,
        candidate_code: editor.value,
      }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      box.className = 'alert alert-danger mt-3';
      box.textContent = data.error || 'Verification failed.';
      return;
    }

    const passed = data.verified;
    box.className = `alert ${passed ? 'alert-success' : 'alert-warning'} mt-3`;
    box.innerHTML = `
      <div class="fw-bold mb-1">
        ${passed ? '<i class="bi bi-shield-check me-1"></i>Fix Verified!' : '<i class="bi bi-exclamation-triangle me-1"></i>Partial Fix Detected'}
      </div>
      <div class="small">
        Vulnerabilities: <strong>${data.original_count}</strong> &rarr; <strong>${data.remaining_count}</strong>
        (${data.resolved_count} resolved) &bull;
        Security Score: <strong>${data.original_score}/100</strong> &rarr; <strong>${data.new_score}/100 (${data.new_code_quality})</strong>
      </div>
    `;
  } catch (err) {
    box.className = 'alert alert-danger mt-3';
    box.textContent = 'Network error during fix verification.';
  } finally {
    btn.disabled = false;
    btn.innerHTML = '<i class="bi bi-shield-check me-1"></i>Verify Fix (Rescan)';
  }
}

function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

function formatSimpleMarkdown(text) {
  let safe = escapeHtml(text);
  safe = safe.replace(/```[\s\S]*?```/g, (m) => {
    const inner = m.replace(/^```[^\n]*\n?/, '').replace(/```$/, '');
    return `<pre class="code-block my-2">${inner}</pre>`;
  });
  safe = safe.replace(/`([^`]+)`/g, '<code class="text-info">$1</code>');
  safe = safe.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  safe = safe.replace(/\n/g, '<br>');
  return safe;
}

async function sendChatQuestion(event, reviewId, csrfToken) {
  event.preventDefault();
  const input = document.getElementById('chatInput');
  const container = document.getElementById('chatMessages');
  const sendBtn = document.getElementById('chatSendBtn');
  const question = input.value.trim();
  if (!question) return;

  const userDiv = document.createElement('div');
  userDiv.className = 'chat-bubble-user mb-2 small';
  userDiv.textContent = question;
  container.appendChild(userDiv);
  input.value = '';
  container.scrollTop = container.scrollHeight;

  sendBtn.disabled = true;

  const chatProv = document.getElementById('chatAiProvider')?.value || 'local';
  const chatKey = document.getElementById('chatApiKey')?.value || '';
  const chatModel = document.getElementById('chatAiModel')?.value || '';
  const chatConsent = document.getElementById('chatConsent')?.checked ?? false;

  try {
    const resp = await fetch(`/reviews/${reviewId}/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        csrf_token: csrfToken,
        question: question,
        ai_provider: chatProv,
        api_key: chatKey,
        ai_model: chatModel,
        external_consent: chatConsent,
      }),
    });
    const data = await resp.json();
    const botDiv = document.createElement('div');
    botDiv.className = 'chat-bubble-assistant mb-2 small';
    botDiv.innerHTML = formatSimpleMarkdown(data.reply || data.error || 'No response.');
    container.appendChild(botDiv);
    container.scrollTop = container.scrollHeight;
  } catch (err) {
    const errDiv = document.createElement('div');
    errDiv.className = 'chat-bubble-assistant text-danger mb-2 small';
    errDiv.textContent = 'Failed to reach AI Security Assistant.';
    container.appendChild(errDiv);
  } finally {
    sendBtn.disabled = false;
  }
}

function askSuggestedPrompt(text) {
  const input = document.getElementById('chatInput');
  if (input) {
    input.value = text;
    input.focus();
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const chatProv = document.getElementById('chatAiProvider');
  const chatKey = document.getElementById('chatApiKey');
  const chatModel = document.getElementById('chatAiModel');

  if (chatProv && chatKey && chatModel) {
    const sp = sessionStorage.getItem('scr_ai_provider');
    const sk = sessionStorage.getItem('scr_ai_key');
    let sm = sessionStorage.getItem('scr_ai_model');
    if (sm === 'gemini-3.8-flash' || sm === 'gemini-2.5-flash') {
      sm = 'gemini-3.5-flash-lite';
      sessionStorage.setItem('scr_ai_model', sm);
    }
    if (sp && [...chatProv.options].some(o => o.value === sp)) chatProv.value = sp;
    if (sk) chatKey.value = sk;
    if (sm) chatModel.value = sm;

    chatProv.addEventListener('change', () => sessionStorage.setItem('scr_ai_provider', chatProv.value));
    chatKey.addEventListener('input', () => sessionStorage.setItem('scr_ai_key', chatKey.value));
    chatModel.addEventListener('input', () => sessionStorage.setItem('scr_ai_model', chatModel.value));
  }
});
