"""Read-only audit page and approval confirmation pages."""

from __future__ import annotations

AUDIT_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>EEDS Operator Gateway Audit</title>
  <style>
    body { font-family: sans-serif; margin: 1.5rem; background: #111; color: #eee; }
    h1 { font-size: 1.3rem; }
    table { border-collapse: collapse; width: 100%; font-size: 0.9rem; }
    th, td { border-bottom: 1px solid #333; padding: 0.4rem 0.5rem; text-align: left; vertical-align: top; }
    th { color: #9cf; }
    .muted { color: #aaa; }
    input, button { font-size: 1rem; padding: 0.3rem 0.5rem; }
    code { color: #fc6; }
  </style>
</head>
<body>
  <h1>EEDS Operator Gateway — recent actions</h1>
  <p class="muted">Read-only audit log. Secrets are redacted. Paste the gateway bearer token to load entries.</p>
  <p>
    <input id="token" type="password" size="40" placeholder="Bearer token">
    <button id="load">Load</button>
  </p>
  <table>
    <thead>
      <tr><th>When</th><th>Who</th><th>What</th><th>Risk</th><th>Result</th><th>Detail</th></tr>
    </thead>
    <tbody id="rows"></tbody>
  </table>
  <script>
    const tokenInput = document.getElementById('token');
    const saved = sessionStorage.getItem('eeds_token');
    if (saved) tokenInput.value = saved;
    async function load() {
      const token = tokenInput.value.trim();
      sessionStorage.setItem('eeds_token', token);
      const res = await fetch('/api/v1/audit?limit=200', {
        headers: { 'Authorization': 'Bearer ' + token }
      });
      const rows = document.getElementById('rows');
      rows.innerHTML = '';
      if (!res.ok) {
        rows.innerHTML = '<tr><td colspan="6">Unable to load audit log (' + res.status + ')</td></tr>';
        return;
      }
      const data = await res.json();
      for (const item of data.events || []) {
        const tr = document.createElement('tr');
        const detail = item.detail || item.approval_id || JSON.stringify(item.arguments || {});
        tr.innerHTML = '<td>' + (item.ts || '') + '</td>' +
          '<td>' + (item.actor || '') + '</td>' +
          '<td><code>' + (item.tool || item.source || '') + '</code></td>' +
          '<td>' + (item.risk || '') + '</td>' +
          '<td>' + (item.result || '') + '</td>' +
          '<td>' + String(detail).replaceAll('<','&lt;') + '</td>';
        rows.appendChild(tr);
      }
    }
    document.getElementById('load').onclick = load;
    if (saved) load();
  </script>
</body>
</html>
"""


def approval_page(approval_id: str, intent: str) -> str:
    action = "approve" if intent == "approve" else "deny"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>EEDS approval {approval_id}</title>
  <style>
    body {{ font-family: sans-serif; margin: 1.5rem; background: #111; color: #eee; }}
    input, button {{ font-size: 1rem; padding: 0.3rem 0.5rem; }}
    pre {{ background: #222; padding: 1rem; }}
  </style>
</head>
<body>
  <h1>Confirm {action}</h1>
  <p>Approval ID: <code>{approval_id}</code></p>
  <p>Paste the approval token (or bearer token if no dedicated approval token is set).</p>
  <p>
    <input id="token" type="password" size="40" placeholder="Approval token">
    <button id="go">{action.title()}</button>
  </p>
  <pre id="out"></pre>
  <script>
    document.getElementById('go').onclick = async () => {{
      const token = document.getElementById('token').value.trim();
      const res = await fetch('/api/v1/approvals/{approval_id}/{action}', {{
        method: 'POST',
        headers: {{
          'Authorization': 'Bearer ' + token,
          'Content-Type': 'application/json',
          'X-Actor': 'human-web'
        }},
        body: '{{}}'
      }});
      document.getElementById('out').textContent = await res.text();
    }};
  </script>
</body>
</html>
"""
