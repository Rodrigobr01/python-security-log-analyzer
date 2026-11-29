
# ==========================================
# PYTHON SECURITY LOG ANALYZER
# Version: 1.1
# Defensive Cybersecurity Project
# ==========================================

import csv
import ipaddress

from pathlib import Path
from collections import Counter
from datetime import datetime

# Configuracoes
BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "logs" / "access.log"
REPORT_DIR = BASE_DIR / "reports"
REPORT_FILE = REPORT_DIR / "security_report.csv"

THRESHOLD = 5


def analyze_logs():

    total_events = 0
    successful_logins = 0
    failed_logins = 0
    invalid_lines = 0

    failed_ips = Counter()
    successful_ips = Counter()

    print("=" * 55)
    print("PYTHON SECURITY LOG ANALYZER")
    print("Version 1.1")
    print("=" * 55)

    if not LOG_FILE.exists():
        print("ERRO: Arquivo de logs nao encontrado.")
        return

    # Leitura dos registros
    with open(LOG_FILE, "r", encoding="utf-8") as file:

        for line in file:

            line = line.strip()

            if not line:
                continue

            parts = line.split("|")

            if len(parts) != 3:
                invalid_lines += 1
                continue

            timestamp = parts[0].strip()
            ip = parts[1].strip()
            status = parts[2].strip().upper()

            # Validar endereco IP e data
            try:
                ip = str(ipaddress.ip_address(ip))

                datetime.strptime(
                    timestamp,
                    "%Y-%m-%d %H:%M:%S"
                )

            except ValueError:
                invalid_lines += 1
                continue

            if status not in ("SUCCESS", "FAILED"):
                invalid_lines += 1
                continue

            total_events += 1

            if status == "SUCCESS":
                successful_logins += 1
                successful_ips[ip] += 1

            elif status == "FAILED":
                failed_logins += 1
                failed_ips[ip] += 1

    # Resumo
    print("\n[ SECURITY SUMMARY ]")
    print(f"Total de eventos: {total_events}")
    print(f"Logins com sucesso: {successful_logins}")
    print(f"Falhas de login: {failed_logins}")
    print(f"Linhas invalidas: {invalid_lines}")

    # Alertas
    print("\n[ SECURITY ALERTS ]")

    alerts = 0

    for ip, attempts in failed_ips.most_common():

        if attempts >= THRESHOLD:

            alerts += 1

            print("-" * 55)
            print("ALERTA: POSSIVEL BRUTE FORCE")
            print(f"Endereco IP: {ip}")
            print(f"Tentativas: {attempts}")
            print("Classificacao: SUSPEITO")

    if alerts == 0:
        print("Nenhum IP suspeito identificado.")

    # Criar pasta de relatorios
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    all_ips = set(failed_ips) | set(successful_ips)

    # Data de geracao do relatorio
    generated_at = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    # Exportar relatorio CSV
    with open(
        REPORT_FILE,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as csv_file:

        writer = csv.writer(
            csv_file,
            delimiter=";"
        )

        writer.writerow([
            "Endereco IP",
            "Logins com sucesso",
            "Falhas de login",
            "Classificacao",
            "Data do relatorio"
        ])

        for ip in sorted(all_ips):

            failures = failed_ips[ip]
            successes = successful_ips[ip]

            classification = (
                "SUSPEITO"
                if failures >= THRESHOLD
                else "NORMAL"
            )

            writer.writerow([
                ip,
                successes,
                failures,
                classification,
                generated_at
            ])

    print("\n[ REPORT GENERATED ]")
    print(f"Arquivo: {REPORT_FILE}")
    print(f"Total de alertas: {alerts}")
    print("Analise finalizada com sucesso!")
    print("=" * 55)


if __name__ == "__main__":
    analyze_logs()
