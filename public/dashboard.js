(async () => {
  'use strict';
  const $ = id => document.getElementById(id);
  try {
    const r = await fetch('/api/session', { credentials: 'same-origin' });
    if (!r.ok) return location.replace('/');
    const s = await r.json();
    $('who').textContent = s.label; $('hello').textContent = 'Welcome, ' + s.label;
    $('exp').textContent = 'Signed in until ' + new Date(s.expiresAt).toLocaleString();
  } catch { $('exp').textContent = 'Can’t reach the server.'; }
  $('out').addEventListener('click', async () => {
    try { await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' }); } finally { location.replace('/'); }
  });
})();
