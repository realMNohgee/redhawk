#!/usr/bin/env python3
"""
Red Team Toolkit — Web GUI Server
Launches a local web interface for the red team toolkit.
Zero dependencies — uses Python's built-in http.server.
"""

import sys
import os
import json
import time
import threading
import subprocess
import tempfile
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

PORT = 4242
TOOLKIT_DIR = os.path.dirname(os.path.abspath(__file__))

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>🛡️ Red Team Toolkit</title>
<style>
  :root {
    --bg: #0d1117;
    --card: #161b22;
    --border: #30363d;
    --green: #3fb950;
    --amber: #d2991d;
    --red: #f85149;
    --blue: #58a6ff;
    --dim: #8b949e;
    --text: #c9d1d9;
    --mono: 'SF Mono', 'Fira Code', 'Cascadia Code', monospace;
  }
  * { margin:0; padding:0; box-sizing:border-box; }
  body { background:var(--bg); color:var(--text); font-family:var(--mono); font-size:13px; line-height:1.5; min-height:100vh; }
  .container { max-width:900px; margin:0 auto; padding:40px 20px; }
  header { text-align:center; margin-bottom:40px; }
  header h1 { font-size:22px; color:var(--green); margin-bottom:4px; }
  header p { color:var(--dim); font-size:11px; }
  .card { background:var(--card); border:1px solid var(--border); padding:24px; margin-bottom:16px; }
  .card h3 { font-size:13px; color:var(--green); margin-bottom:16px; display:flex; align-items:center; gap:8px; }
  label { display:block; font-size:11px; color:var(--dim); margin-bottom:6px; text-transform:uppercase; letter-spacing:0.5px; }
  input, select { width:100%; padding:10px 12px; background:var(--bg); border:1px solid var(--border); color:var(--text); font-family:var(--mono); font-size:13px; margin-bottom:12px; }
  input:focus, select:focus { outline:none; border-color:var(--green); }
  .row { display:flex; gap:12px; }
  .row > * { flex:1; }
  button { padding:10px 24px; background:var(--green); color:#000; border:none; font-family:var(--mono); font-size:13px; font-weight:bold; cursor:pointer; width:100%; }
  button:hover { opacity:0.9; }
  button:disabled { opacity:0.4; cursor:not-allowed; }
  button.ghost { background:transparent; color:var(--dim); border:1px solid var(--border); }
  .status { padding:12px; border:1px solid var(--border); margin-top:16px; font-size:11px; display:none; }
  .status.running { display:block; border-color:var(--amber); color:var(--amber); }
  .status.done { display:block; border-color:var(--green); color:var(--green); }
  .status.error { display:block; border-color:var(--red); color:var(--red); }
  .result { background:var(--card); border:1px solid var(--border); padding:20px; margin-top:16px; display:none; max-height:500px; overflow-y:auto; white-space:pre-wrap; font-size:12px; }
  .result.visible { display:block; }
  .summary { display:flex; gap:12px; margin-top:12px; }
  .stat { flex:1; text-align:center; padding:12px; border:1px solid var(--border); }
  .stat .num { font-size:24px; font-weight:bold; }
  .stat .label { font-size:10px; color:var(--dim); margin-top:4px; }
  .stat.critical .num { color:var(--red); }
  .stat.high .num { color:var(--amber); }
  .stat.medium .num { color:var(--amber); }
  .stat.low .num { color:var(--blue); }
  .tabs { display:flex; gap:0; margin-bottom:16px; border-bottom:1px solid var(--border); }
  .tab { padding:8px 16px; background:transparent; border:none; color:var(--dim); font-family:var(--mono); font-size:12px; cursor:pointer; border-bottom:2px solid transparent; }
  .tab.active { color:var(--green); border-bottom-color:var(--green); }
  .tab-content { display:none; }
  .tab-content.active { display:block; }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>🛡️ Red Team Toolkit</h1>
    <p>security audit · code review · vulnerability scan</p>
  </header>

  <div class="tabs">
    <button class="tab active" onclick="switchTab('web')">🌐 web scan</button>
    <button class="tab" onclick="switchTab('code')">📝 code audit</button>
    <button class="tab" onclick="switchTab('github')">🐙 github repo</button>
  </div>

  <!-- Web Scan Tab -->
  <div id="tab-web" class="tab-content active">
    <div class="card">
      <h3>🌐 Target Website</h3>
      <label>URL or domain</label>
      <input id="web-url" placeholder="https://example.com" value="https://hermtica.com">
      <div class="row">
        <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
          <input type="checkbox" id="web-quick" style="width:auto;margin:0"> quick scan (skip fuzzing)
        </label>
      </div>
      <button onclick="runScan('web')" id="btn-web">▶ start scan</button>
    </div>
  </div>

  <!-- Code Audit Tab -->
  <div id="tab-code" class="tab-content">
    <div class="card">
      <h3>📝 Local Codebase</h3>
      <label>Directory path</label>
      <input id="code-path" placeholder="~/my-project" value="">
      <button onclick="runScan('code')" id="btn-code">▶ audit code</button>
    </div>
  </div>

  <!-- GitHub Tab -->
  <div id="tab-github" class="tab-content">
    <div class="card">
      <h3>🐙 GitHub Repository</h3>
      <label>GitHub URL</label>
      <input id="github-url" placeholder="https://github.com/user/repo" value="">
      <button onclick="runScan('github')" id="btn-github">▶ clone & scan</button>
    </div>
  </div>

  <div id="status" class="status"></div>

  <div id="summary" style="display:none">
    <div class="summary">
      <div class="stat critical"><div class="num" id="s-critical">-</div><div class="label">critical</div></div>
      <div class="stat high"><div class="num" id="s-high">-</div><div class="label">high</div></div>
      <div class="stat medium"><div class="num" id="s-medium">-</div><div class="label">medium</div></div>
      <div class="stat low"><div class="num" id="s-low">-</div><div class="label">low</div></div>
    </div>
  </div>

  <div id="result" class="result"></div>
</div>

<script>
function switchTab(name) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
  document.querySelector(`.tab:nth-${name === 'web' ? '1' : name === 'code' ? '2' : '3'}`).classList.add('active');
  document.getElementById('tab-' + name).classList.add('active');
}

async function runScan(type) {
  const status = document.getElementById('status');
  const result = document.getElementById('result');
  const summary = document.getElementById('summary');

  status.className = 'status running';
  status.textContent = '⏳ scanning...';
  result.className = 'result';
  summary.style.display = 'none';

  let body = { type };
  if (type === 'web') {
    body.url = document.getElementById('web-url').value;
    body.quick = document.getElementById('web-quick').checked;
  } else if (type === 'code') {
    body.path = document.getElementById('code-path').value;
  } else if (type === 'github') {
    body.url = document.getElementById('github-url').value;
  }

  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(body)
    });
    const data = await res.json();

    if (data.error) {
      status.className = 'status error';
      status.textContent = '✗ ' + data.error;
      return;
    }

    status.className = 'status done';
    status.textContent = `✓ scan complete in ${data.duration}s`;

    document.getElementById('s-critical').textContent = data.critical || 0;
    document.getElementById('s-high').textContent = data.high || 0;
    document.getElementById('s-medium').textContent = data.medium || 0;
    document.getElementById('s-low').textContent = data.low || 0;
    summary.style.display = 'block';

    result.innerHTML = data.report;
    result.className = 'result visible';
  } catch (e) {
    status.className = 'status error';
    status.textContent = '✗ connection error — is the server running?';
  }
}
</script>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/" or self.path == "/index.html":
            self._serve_html()
        elif self.path == "/api/health":
            self._json({"status": "ok", "toolkit": TOOLKIT_DIR})
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path == "/api/scan":
            content_length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(content_length))

            scan_type = body.get("type", "web")
            result = self._run_scan(scan_type, body)
            self._json(result)
        else:
            self.send_error(404)

    def _run_scan(self, scan_type, body):
        """Run the actual scan and return results."""
        t0 = time.time()
        tmpdir = None

        try:
            args = [sys.executable, os.path.join(TOOLKIT_DIR, "rtt.py"), "scan"]

            if scan_type == "web":
                url = body.get("url", "")
                if not url:
                    return {"error": "No URL provided"}
                if not url.startswith("http"):
                    url = "https://" + url
                args.append(url)
                if body.get("quick"):
                    args.append("--quick")

            elif scan_type == "code":
                path = body.get("path", "")
                if not path:
                    return {"error": "No path provided"}
                path = os.path.expanduser(path)
                args.extend(["--code", path])

            elif scan_type == "github":
                url = body.get("url", "")
                if not url:
                    return {"error": "No GitHub URL provided"}
                tmpdir = tempfile.mkdtemp(prefix="rtt-gh-")
                clone_result = subprocess.run(
                    ["git", "clone", "--depth", "1", url, tmpdir],
                    capture_output=True, text=True, timeout=30
                )
                if clone_result.returncode != 0:
                    return {"error": f"Clone failed: {clone_result.stderr[:200]}"}
                args.append(url)  # for report target name
                args.extend(["--code", tmpdir])

            output_file = tempfile.mktemp(suffix=".md")
            args.extend(["-o", output_file])

            proc = subprocess.run(args, capture_output=True, text=True, timeout=120, cwd=TOOLKIT_DIR)

            duration = round(time.time() - t0, 1)

            report = ""
            try:
                with open(output_file) as f:
                    report = f.read()
            except:
                report = proc.stdout or "No output"

            # Parse summary from report
            critical = report.count("🔴 CRITICAL")
            high = report.count("🟠 HIGH")
            medium = report.count("🟡 MEDIUM")
            low = report.count("🟢 LOW") + report.count("🔵 INFO")

            # Convert markdown to basic HTML for display
            report_html = _md_to_html(report)

            return {
                "duration": duration,
                "critical": critical,
                "high": high,
                "medium": medium,
                "low": low,
                "report": report_html,
            }

        except subprocess.TimeoutExpired:
            return {"error": "Scan timed out (120s limit)"}
        except Exception as e:
            return {"error": str(e)}
        finally:
            if tmpdir and os.path.isdir(tmpdir):
                import shutil
                shutil.rmtree(tmpdir, ignore_errors=True)

    def _serve_html(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(HTML.encode())

    def _json(self, data):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def log_message(self, format, *args):
        pass  # Quiet


def _md_to_html(md: str) -> str:
    """Quick markdown to HTML converter."""
    import re
    lines = md.split("\n")
    out = []
    in_code = False
    in_table = False

    for line in lines:
        # Code blocks
        if line.strip().startswith("```"):
            if in_code:
                out.append("</pre>")
                in_code = False
            else:
                out.append('<pre style="background:var(--bg);padding:12px;overflow-x:auto;font-size:11px">')
                in_code = True
            continue
        if in_code:
            out.append(line)
            continue

        # Headers
        if line.startswith("#### "):
            out.append(f'<h4 style="color:var(--green);margin-top:12px;margin-bottom:4px">{_esc(line[5:])}</h4>')
        elif line.startswith("### "):
            out.append(f'<h3 style="color:var(--green);margin-top:16px;margin-bottom:8px;font-size:14px">{_esc(line[4:])}</h3>')
        elif line.startswith("## "):
            out.append(f'<h2 style="color:var(--green);margin-top:20px;margin-bottom:8px;font-size:15px">{_esc(line[3:])}</h2>')
        elif line.startswith("# "):
            out.append(f'<h1 style="color:var(--green);margin-bottom:12px;font-size:17px">{_esc(line[2:])}</h1>')
        elif line.startswith("|"):
            if not in_table:
                out.append('<table style="width:100%;border-collapse:collapse;font-size:11px">')
                in_table = True
            cells = [c.strip() for c in line.split("|")[1:-1]]
            if all(c.startswith("-") for c in cells):
                continue
            tag = "th" if not out or out[-1].startswith("<table") else "td"
            out.append("<tr>" + "".join(f'<{tag} style="border:1px solid var(--border);padding:6px 8px;text-align:left">{_esc(c)}</{tag}>' for c in cells) + "</tr>")
        else:
            if in_table:
                out.append("</table>")
                in_table = False
            if line.startswith("**") and ":**" in line:
                out.append(f'<p style="margin:4px 0"><strong style="color:var(--green)">{_esc(line.replace("**","").replace(":",""))}</strong></p>')
            elif line.startswith("- "):
                out.append(f'<li style="margin:2px 0 2px 16px;color:var(--text)">{_esc(line[2:])}</li>')
            elif line.strip():
                txt = re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', line)
                txt = re.sub(r'`(.+?)`', r'<code style="background:var(--bg);padding:1px 4px;font-size:11px">\1</code>', txt)
                out.append(f'<p style="margin:2px 0">{txt}</p>')

    if in_table:
        out.append("</table>")
    if in_code:
        out.append("</pre>")
    return "\n".join(out)


def _esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def main():
    print("""
 ╔══════════════════════════════════════════╗
 ║       🛡️  RED TEAM TOOLKIT — GUI       ║
 ║                                        ║
 ║   Open in browser:                     ║
 ║   ▶ http://localhost:4242              ║
 ║                                        ║
 ║   Press Ctrl+C to stop                 ║
 ╚══════════════════════════════════════════╝
""")
    server = HTTPServer(("0.0.0.0", PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n👋 Shutting down...")
        server.shutdown()


if __name__ == "__main__":
    main()
