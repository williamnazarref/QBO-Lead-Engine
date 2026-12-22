(() => {
  'use strict';
  const form = document.getElementById('login'), input = document.getElementById('code'),
        msg = document.getElementById('msg'), btn = document.getElementById('go');
  let busy = false;

  const clean = v => v.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8);      // trims spaces, dashes, symbols
  const pretty = n => (n.length > 4 ? n.slice(0, 4) + '-' + n.slice(4) : n);

  function say(text, kind) { msg.textContent = text || ''; msg.className = 'msg' + (kind ? ' ' + kind : ''); }
  function fail(text) {
    say(text); input.setAttribute('aria-invalid', 'true');
    input.classList.remove('shake'); void input.offsetWidth; input.classList.add('shake'); input.focus();
  }
  function setBusy(on) {
    busy = on; form.classList.toggle('busy', on); btn.disabled = on; input.disabled = on;
    form.setAttribute('aria-busy', String(on)); btn.querySelector('.label').textContent = on ? 'Checking…' : 'Continue';
  }

  input.addEventListener('input', () => {
    input.value = pretty(clean(input.value));
    input.setAttribute('aria-invalid', 'false'); say('');
  });

  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (busy) return;
    const n = clean(input.value);
    if (n.length !== 8) return fail('Enter the 8-character code, like ABCD-EFGH.');
    setBusy(true); say('');
    try {
      const r = await fetch('/api/verify', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: n }) });
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        say('Access granted. Taking you to your dashboard…', 'ok');
        setTimeout(() => location.assign(d.redirect || '/dashboard'), 700);
        return;                                                                   // stay in loading state until redirect
      }
      setBusy(false); fail(d.message || 'Something went wrong. Please try again.');
    } catch {
      setBusy(false); fail('Can’t reach the server. Check your connection and try again.');
    }
  });
})();
