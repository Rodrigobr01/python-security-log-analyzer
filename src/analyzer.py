# ==========================================
# PYTHON SECURITY LOG ANALYZER
# Security Engine Version: 4.1.0
# Defensive Cybersecurity Project
# ==========================================

import csv
import ipaddress
import sys
import tempfile

from pathlib import Path
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

# CONFIGURACOES

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "logs" / "access.log"
REPORT_DIR = BASE_DIR / "reports"
REPORT_FILE = REPORT_DIR / "security_report.csv"

THRESHOLD = 5
WINDOW_MINUTES = 5

VERSION = "4.1.0"


# VALIDACAO DOS REGISTROS

def parse_log_line(line):

    parts = line.strip().split("|")

    if len(parts) != 3:
        return None

    timestamp, ip, status = [
        part.strip() for part in parts
    ]

    try:
        timestamp = datetime.strptime(
            timestamp,
            "%Y-%m-%d %H:%M:%S"
        )

        ip = str(ipaddress.ip_address(ip))

    except ValueError:
        return None

    status = status.upper()

    if status not in ("SUCCESS", "FAILED"):
        return None

    return timestamp, ip, status


# LEITURA DOS LOGS

def load_logs(log_file):

    events = []
    invalid_lines = 0

    with log_file.open(
        "r",
        encoding="utf-8"
    ) as file:

        for line in file:

            if not line.strip():
                continue

            event = parse_log_line(line)

            if event is None:
                invalid_lines += 1
                continue

            events.append(event)

    events.sort(key=lambda event: event[0])

    return events, invalid_lines


# MOTOR DE DETECCAO TEMPORAL

def detect_suspicious_ips(
    events,
    threshold=THRESHOLD,
    window_minutes=WINDOW_MINUTES
):

    if threshold < 1 or window_minutes <= 0:
        raise ValueError(
            "Configuracao de deteccao invalida."
        )

    window = timedelta(minutes=window_minutes)

    attempts = defaultdict(deque)
    suspicious_ips = set()

    for timestamp, ip, status in sorted(
        events,
        key=lambda event: event[0]
    ):

        if status != "FAILED":
            continue

        ip_attempts = attempts[ip]

        while (
            ip_attempts
            and timestamp - ip_attempts[0] > window
        ):
            ip_attempts.popleft()

        ip_attempts.append(timestamp)

        if len(ip_attempts) >= threshold:
            suspicious_ips.add(ip)

    return suspicious_ips


# CONTABILIZACAO DOS EVENTOS

def calculate_statistics(events):

    successful_ips = Counter()
    failed_ips = Counter()

    for timestamp, ip, status in events:

        if status == "SUCCESS":
            successful_ips[ip] += 1

        elif status == "FAILED":
            failed_ips[ip] += 1

    return successful_ips, failed_ips


# GERACAO DO RELATORIO CSV

def generate_report(
    report_file,
    successful_ips,
    failed_ips,
    suspicious_ips
):

    report_file.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    all_ips = set(successful_ips) | set(failed_ips)

    generated_at = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    temporary_path = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="w",
            newline="",
            encoding="utf-8-sig",
            dir=report_file.parent,
            suffix=".tmp",
            delete=False
        ) as csv_file:

            temporary_path = Path(csv_file.name)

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

                classification = (
                    "SUSPEITO"
                    if ip in suspicious_ips
                    else "NORMAL"
                )

                writer.writerow([
                    ip,
                    successful_ips[ip],
                    failed_ips[ip],
                    classification,
                    generated_at
                ])

        temporary_path.replace(report_file)

    finally:

        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


# EXECUCAO PRINCIPAL

def analyze_logs():

    print("=" * 55)
    print("PYTHON SECURITY LOG ANALYZER")
    print(f"Security Engine Version {VERSION}")
    print("=" * 55)

    try:

        events, invalid_lines = load_logs(LOG_FILE)

        successful_ips, failed_ips = (
            calculate_statistics(events)
        )

        suspicious_ips = detect_suspicious_ips(events)

        print("\n[ SECURITY SUMMARY ]")
        print(f"Total de eventos: {len(events)}")
        print(
            f"Logins com sucesso: "
            f"{sum(successful_ips.values())}"
        )
        print(
            f"Falhas de login: "
            f"{sum(failed_ips.values())}"
        )
        print(f"Linhas invalidas: {invalid_lines}")

        print("\n[ DETECTION RULES ]")
        print(f"Limite de falhas: {THRESHOLD}")
        print(f"Janela temporal: {WINDOW_MINUTES} minutos")

        print("\n[ SECURITY ALERTS ]")

        for ip in sorted(suspicious_ips):

            print("-" * 55)
            print("ALERTA: POSSIVEL BRUTE FORCE")
            print(f"Endereco IP: {ip}")
            print(f"Falhas totais: {failed_ips[ip]}")
            print("Classificacao: SUSPEITO")

        if not suspicious_ips:
            print("Nenhum IP suspeito identificado.")

        generate_report(
            REPORT_FILE,
            successful_ips,
            failed_ips,
            suspicious_ips
        )

        print("\n[ REPORT GENERATED ]")
        print(f"Arquivo: {REPORT_FILE}")
        print(f"Total de alertas: {len(suspicious_ips)}")
        print("Analise finalizada com sucesso!")
        print("=" * 55)

        return 0

    except FileNotFoundError as error:

        print(
            f"ERRO: Arquivo nao encontrado: {error}",
            file=sys.stderr
        )

    except PermissionError as error:

        print(
            f"ERRO: Permissao negada: {error}",
            file=sys.stderr
        )

    except UnicodeError as error:

        print(
            f"ERRO: Codificacao invalida: {error}",
            file=sys.stderr
        )

    except (OSError, ValueError) as error:

        print(
            f"ERRO: {error}",
            file=sys.stderr
        )

    return 1


if __name__ == "__main__":
    sys.exit(analyze_logs())
