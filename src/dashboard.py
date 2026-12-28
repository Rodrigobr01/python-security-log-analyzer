
# ==========================================
# PYTHON SECURITY LOG ANALYZER
# Dashboard Version 4.0.0
# Defensive Cybersecurity Project
# ==========================================

import streamlit as st
import pandas as pd
import plotly.express as px

from pathlib import Path

# Configuracao da pagina
st.set_page_config(
    page_title="Cyber Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# Caminho do relatorio
BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_FILE = BASE_DIR / "reports" / "security_report.csv"

# Cabecalho
st.title("🛡️ Cyber Security Dashboard")
st.caption("Security Operations Center | Python Security Log Analyzer V2.0")

st.divider()

# Menu lateral
st.sidebar.title("Security Operations Center")

st.sidebar.info(
    "Projeto educacional de analise "
    "de logs e deteccao de ameacas."
)

st.sidebar.markdown("### System Information")
st.sidebar.write("Version: 4.0.0")
st.sidebar.write("Environment: Local Lab")
st.sidebar.write("Data Source: CSV")
st.sidebar.write("Monitoring: Offline")

# Atualizar painel
if st.sidebar.button("Atualizar dashboard"):
    st.rerun()

# Verificar relatorio
if not REPORT_FILE.exists():

    st.error("Relatorio de seguranca nao encontrado.")

    st.code("python src/analyzer.py")

    st.stop()

# Carregar dados
try:

    df = pd.read_csv(
        REPORT_FILE,
        sep=";",
        encoding="utf-8-sig"
    )

except Exception as error:

    st.error(f"Erro ao carregar relatorio: {error}")
    st.stop()

# Calcular indicadores
success = int(df["Logins com sucesso"].sum())
failed = int(df["Falhas de login"].sum())
total = success + failed

alerts = df[
    df["Classificacao"] == "SUSPEITO"
]

total_alerts = len(alerts)

failure_rate = (
    failed / total * 100
    if total > 0
    else 0
)

# Indicadores principais
st.subheader("Security Overview")

col1, col2, col3, col4, col5 = st.columns(5)

col1.metric("Total Events", total)

col2.metric("Successful Logins", success)

col3.metric("Failed Logins", failed)

col4.metric("Security Alerts", total_alerts)

col5.metric("Failure Rate", f"{failure_rate:.1f}%")

st.divider()

# Status de seguranca
if total_alerts > 0:

    st.warning(
        f"Atencao: {total_alerts} enderecos IP "
        "classificados como suspeitos."
    )

else:

    st.success("Nenhum IP suspeito identificado.")

# Graficos
left, right = st.columns(2)

with left:

    st.subheader("Login Distribution")

    login_data = pd.DataFrame({
        "Status": ["Success", "Failed"],
        "Events": [success, failed]
    })

    fig_pie = px.pie(
        login_data,
        names="Status",
        values="Events",
        hole=0.55,
        color="Status",
        color_discrete_map={
            "Success": "#22c55e",
            "Failed": "#ef4444"
        }
    )

    st.plotly_chart(
        fig_pie,
        use_container_width=True
    )

with right:

    st.subheader("Failed Attempts by IP")

    fig_bar = px.bar(
        df,
        x="Endereco IP",
        y="Falhas de login",
        color="Classificacao",
        color_discrete_map={
            "NORMAL": "#22c55e",
            "SUSPEITO": "#ef4444"
        }
    )

    st.plotly_chart(
        fig_bar,
        use_container_width=True
    )

st.divider()

# Alertas de seguranca
st.subheader("Security Alerts")

if not alerts.empty:

    st.dataframe(
        alerts,
        use_container_width=True,
        hide_index=True
    )

else:

    st.success("Nenhum alerta registrado.")

# Relatorio completo
st.subheader("Complete Security Report")

filter_status = st.selectbox(
    "Filtrar classificacao",
    ["TODOS", "NORMAL", "SUSPEITO"]
)

if filter_status == "TODOS":

    filtered_df = df

else:

    filtered_df = df[
        df["Classificacao"] == filter_status
    ]

st.dataframe(
    filtered_df,
    use_container_width=True,
    hide_index=True
)

# Download do relatorio
st.download_button(
    label="Download Security Report",
    data=REPORT_FILE.read_bytes(),
    file_name="security_report.csv",
    mime="text/csv"
)

st.divider()

# Rodape
st.caption(
    "Python Security Log Analyzer V2.0 | "
    "Cybersecurity | Data Analytics | Cloud Computing"
)

st.caption(
    "Educational project - Synthetic security data"
)
