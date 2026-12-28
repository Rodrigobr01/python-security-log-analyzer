"""Local, dependency-free HTML dashboard for the analyzer's validated CSV report."""
import argparse
import csv
import html
import io
import ipaddress
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from src.analyzer import REPORT_FILE, VERSION

MAX_BYTES = 1_048_576
MAX_ROWS = 10_000
FIELDS = ("Endereco IP", "Logins com sucesso", "Falhas de login",
          "Classificacao", "Data do relatorio")
FILTERS = ("TODOS", "NORMAL", "SUSPEITO")


def load_report(path: Path) -> list[dict]:
    """Bound and validate the report before rendering or serving it."""
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Report exceeds byte limit")
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig")), delimiter=";")
    if tuple(reader.fieldnames or ()) != FIELDS:
        raise ValueError("Invalid report header")
    rows = []
    for raw in reader:
        if len(rows) >= MAX_ROWS or None in raw or any(raw.get(k) is None for k in FIELDS):
            raise ValueError("Invalid or oversized report")
        ip = str(ipaddress.ip_address(raw[FIELDS[0]]))
        if "%" in ip:
            raise ValueError("Scoped addresses are not supported")
        counts = [int(raw[key]) for key in FIELDS[1:3]]
        if any(value < 0 or value > 1_000_000_000 for value in counts):
            raise ValueError("Invalid count")
        status = raw[FIELDS[3]]
        if status not in FILTERS[1:]:
            raise ValueError("Invalid classification")
        stamp = datetime.strptime(raw[FIELDS[4]], "%Y-%m-%d %H:%M:%S")
        rows.append(dict(zip(FIELDS, (ip, *counts, status, stamp.strftime("%Y-%m-%d %H:%M:%S")))))
    return rows


def summarize(rows: list[dict]) -> dict:
    success = sum(row[FIELDS[1]] for row in rows)
    failed = sum(row[FIELDS[2]] for row in rows)
    total = success + failed
    return {"total": total, "success": success, "failed": failed,
            "alerts": sum(row[FIELDS[3]] == "SUSPEITO" for row in rows),
            "rate": 100 * failed / total if total else 0}


def render(rows: list[dict], selected: str = "TODOS") -> str:
    if selected not in FILTERS:
        raise ValueError("Invalid filter")
    totals = summarize(rows)
    visible = [row for row in rows if selected == "TODOS" or row[FIELDS[3]] == selected]
    safe = lambda x: html.escape(str(x), quote=True)
    metrics = (("Total de eventos", totals["total"]), ("Sucessos", totals["success"]),
               ("Falhas", totals["failed"]), ("Alertas", totals["alerts"]),
               ("Taxa de falha", f'{totals["rate"]:.1f}%'))
    cards = "".join(f'<div class="metric"><span>{safe(k)}</span><strong>{safe(v)}</strong></div>' for k, v in metrics)
    filters = " ".join(f'<a href="/?status={k}" aria-current="{str(k == selected).lower()}">{k.title()}</a>' for k in FILTERS)
    records = "".join("<tr>" + "".join(f"<td>{safe(row[k])}</td>" for k in FIELDS) + "</tr>" for row in visible)
    ranked = sorted(rows, key=lambda row: row[FIELDS[2]], reverse=True)[:10]
    bars = "".join(f'<li><span>{safe(row[FIELDS[0]])}</span><meter min="0" max="{max(1, ranked[0][FIELDS[2]])}" value="{row[FIELDS[2]]}"></meter><b>{row[FIELDS[2]]}</b></li>' for row in ranked)
    alert = f'{totals["alerts"]} IP(s) suspeito(s)' if totals["alerts"] else "Nenhum alerta registrado"
    return f"""<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Log Analyzer {VERSION}</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#0b1524;color:#e5eef8;font:16px system-ui,sans-serif}}
main{{max-width:1180px;margin:auto;padding:32px 20px}}header{{border-bottom:1px solid #34475d;margin-bottom:24px}}
h1{{margin:0 0 6px;font-size:clamp(26px,4vw,38px)}}h2{{font-size:20px}}
p,span{{color:#b1c3d5}}.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:12px}}
.metric,section{{background:#142539;border:1px solid #334a61;border-radius:10px;padding:18px}}
.metric strong{{display:block;font-size:30px;color:#70e6cb;margin-top:8px}}section{{margin:18px 0}}
a{{color:#8cf5e4;text-decoration:underline;display:inline-block;padding:9px 12px}}
a[aria-current="true"]{{background:#274758;border-radius:6px;color:white}}
ul{{list-style:none;padding:0}}li{{display:grid;grid-template-columns:minmax(105px,1fr) 2fr 52px;gap:12px;align-items:center;padding:7px 0}}
meter{{width:100%;height:14px}}.table-wrap{{overflow:auto}}table{{width:100%;border-collapse:collapse;white-space:nowrap}}
td,th{{padding:11px;border-bottom:1px solid #34475d;text-align:left}}.alert{{color:#facc91}}
</style></head><body><main><header><h1>Security Operations Dashboard</h1>
<p>Security Log Analyzer {VERSION} · Laboratório local · Dados de demonstração</p></header>
<div class="metrics">{cards}</div><section><h2>Alertas</h2><p class="alert">{safe(alert)}</p>
<h2>Falhas por IP (até 10)</h2><ul>{bars}</ul></section>
<section><h2>Relatório de segurança</h2><nav aria-label="Filtrar relatório">{filters}
<a href="/report.csv">Baixar CSV validado</a></nav><div class="table-wrap"><table>
<thead><tr>{''.join(f'<th scope="col">{safe(k)}</th>' for k in FIELDS)}</tr></thead>
<tbody>{records}</tbody></table></div></section><p>Atualize a página para consultar o relatório mais recente. Uso acadêmico, não produção.</p>
</main></body></html>"""


def csv_bytes(rows: list[dict]) -> bytes:
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=FIELDS, delimiter=";")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue().encode("utf-8-sig")


def handler_for(report: Path):
    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, _format, *args):
            # Do not log raw request input in this local demo.
            return

        def reply(self, status, content, mime, download=False):
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            if download:
                self.send_header("Content-Disposition", 'attachment; filename="security_report.csv"')
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self):
            try:
                request = urlsplit(self.path)
                if request.path == "/health" and not request.query:
                    self.reply(200, b"ok\n", "text/plain; charset=utf-8")
                    return
                if request.path not in ("/", "/report.csv"):
                    self.reply(404, b"Not found\n", "text/plain; charset=utf-8")
                    return
                query = parse_qs(request.query, keep_blank_values=True, max_num_fields=1)
                if ((query and set(query) != {"status"}) or
                        (request.path == "/report.csv" and query)):
                    raise ValueError("Invalid query")
                values = query.get("status", ["TODOS"])
                if len(values) != 1 or values[0] not in FILTERS:
                    raise ValueError("Invalid query")
                rows = load_report(report)
                if request.path == "/report.csv":
                    self.reply(200, csv_bytes(rows), "text/csv; charset=utf-8", download=True)
                else:
                    self.reply(200, render(rows, values[0]).encode("utf-8"), "text/html; charset=utf-8")
            except FileNotFoundError:
                self.reply(503, b"Run python -m src.analyzer first.\n", "text/plain; charset=utf-8")
            except (UnicodeError, ValueError, csv.Error):
                self.reply(400, b"Invalid report or request.\n", "text/plain; charset=utf-8")
            except OSError:
                self.reply(503, b"Report unavailable.\n", "text/plain; charset=utf-8")

    return DashboardHandler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8501)
    parser.add_argument("--report", type=Path, default=REPORT_FILE)
    args = parser.parse_args()
    with ThreadingHTTPServer((args.host, args.port), handler_for(args.report)) as server:
        print(f"Local dashboard: http://{args.host}:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
