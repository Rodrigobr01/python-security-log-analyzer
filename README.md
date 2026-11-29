
# 🛡️ Python Security Log Analyzer

# 🛡️ Python Security Log Analyzer

[![Python Security CI](https://github.com/Rodrigobr01/python-security-log-analyzer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Rodrigobr01/python-security-log-analyzer/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/Python-3.13-blue)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-red)
![Version](https://img.shields.io/badge/Version-3.0.0-blue)
![Security Engine](https://img.shields.io/badge/Security_Engine-2.0-purple)
![Tests](https://img.shields.io/badge/Tests-18%2F18-brightgreen)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Status](https://img.shields.io/badge/Status-Active_Development-orange)
![AWS](https://img.shields.io/badge/AWS-Planned-lightgrey)

## 📌 Sobre o projeto

Projeto educacional de cibersegurança defensiva,
desenvolvido para analisar registros de autenticação,
identificar padrões suspeitos e apresentar indicadores
de segurança em um dashboard interativo.

O objetivo é aplicar conhecimentos de programação,
infraestrutura de TI, análise de dados, segurança da
informação e computação em nuvem.

## 🎯 Funcionalidades

- Leitura e processamento de logs de autenticação.
- Validação de endereços IPv4 e IPv6.
- Validação de datas e horários.
- Identificação de registros inválidos.
- Contagem de falhas de autenticação por IP.
- Identificação de possíveis ataques de força bruta.
- Geração automática de relatórios CSV.
- Dashboard interativo.
- Gráficos de indicadores de segurança.
- Filtros de classificação.
- Download de relatórios.
- Testes automatizados.

## 🛠️ Tecnologias utilizadas

- Python
- Streamlit
- Pandas
- Plotly
- Unittest
- Git
- GitHub
- Visual Studio Code

## 🏗️ Arquitetura

    Security Logs
          |
          v
    Python Log Analyzer
          |
          v
    Input Validation
          |
          v
    Threat Detection
          |
          v
    CSV Security Report
          |
          v
    Streamlit Dashboard

## 📂 Estrutura do projeto

    python-security-log-analyzer/
    |
    |-- docs/
    |-- logs/
    |   |-- access.log
    |-- reports/
    |   |-- security_report.csv
    |-- src/
    |   |-- analyzer.py
    |   |-- dashboard.py
    |-- tests/
    |   |-- test_analyzer.py
    |-- .gitignore
    |-- README.md
    |-- requirements.txt

O relatório CSV é gerado durante a execução
e não é armazenado no repositório.

## 🚀 Instalação no Windows

Clonar o repositório após sua publicação:

    git clone https://github.com/Rodrigobr01/python-security-log-analyzer.git

Acessar o diretório:

    cd python-security-log-analyzer

Criar o ambiente virtual:

    python -m venv .venv

Ativar o ambiente virtual:

    .venv\Scripts\activate.bat

Instalar as dependências:

    python -m pip install -r requirements.txt

## ▶️ Executar o analisador

    python src/analyzer.py

## 📊 Executar o dashboard

    python -m streamlit run src/dashboard.py --server.address 127.0.0.1

Acessar pelo navegador:

    http://127.0.0.1:8501

## 🧪 Testes automatizados

    python -m unittest discover -s tests -v

Resultado validado:

| Indicador | Resultado |
|---|---:|
| Testes executados | 8 |
| Testes aprovados | 8 |
| Testes reprovados | 0 |
| Taxa de aprovação | 100% |

## 📈 Resultados da simulação

| Indicador | Resultado |
|---|---:|
| Registros recebidos | 17 |
| Eventos válidos | 13 |
| Logins bem-sucedidos | 3 |
| Falhas de autenticação | 10 |
| Registros inválidos | 4 |
| IPs suspeitos | 2 |
| Taxa de falhas | 76,9% |

## 🔒 Critério de detecção

Um endereço IP é classificado como suspeito
quando apresenta cinco ou mais falhas de
autenticação no conjunto de registros analisado.

Essa classificação representa um alerta
heurístico, não a confirmação de um ataque.

## ⚠️ Limitações atuais

- Utilização de dados simulados.
- Processamento offline.
- Regra de detecção com limite fixo.
- Ausência de janela temporal de detecção.
- Ausência de monitoramento em tempo real.
- Cobertura parcial de testes automatizados.
- Tratamento incompleto de erros de gravação.

## 🗺️ Roadmap

- [x] Estrutura inicial do projeto
- [x] Analisador de logs
- [x] Validação de registros
- [x] Detecção de padrões suspeitos
- [x] Relatórios CSV
- [x] Dashboard interativo
- [x] Testes automatizados
- [ ] Tratamento avançado de exceções
- [ ] Detecção por janela temporal
- [ ] Integração com Amazon S3
- [ ] Integração com Amazon CloudWatch
- [ ] Automação CI/CD com GitHub Actions

## 👨‍💻 Autor

Rodrigo Pereira Brizola

Estudante de tecnologia em transição de carreira
para Tecnologia da Informação, com interesse em
infraestrutura, segurança, automação, análise
de dados e Cloud Computing.

GitHub:
https://github.com/Rodrigobr01

LinkedIn:
https://www.linkedin.com/in/rodrigobrizola

## 📚 Finalidade educacional

Este projeto utiliza registros fictícios e foi
desenvolvido exclusivamente para aprendizado,
experimentação e segurança defensiva.

---

Developed by Rodrigo Brizola | 2026

---

## Dashboard de Segurança Cibernética

Interface interativa desenvolvida com Python, Streamlit, Pandas e Plotly para análise e visualização de eventos de segurança.

### Visão geral — Security Overview

![Security Dashboard](docs/dashboard.png)

### Alertas e relatórios — Security Alerts

![Security Alerts](docs/dashboard-1.png)

### Funcionalidades do Dashboard

- Indicadores de segurança (KPIs).
- Análise de tentativas de autenticação.
- Identificação de padrões suspeitos.
- Classificação heurística de endereços IP.
- Gráficos interativos.
- Filtros de classificação.
- Exportação de relatórios CSV.

> Projeto educacional de segurança cibernética desenvolvido com dados sintéticos e análise offline.
---

## Security Engine 2.0

### Project Version 3.0.0

A nova versão introduz melhorias na arquitetura,
na detecção de eventos suspeitos e na qualidade do software.

### Melhorias implementadas

- Detecção temporal utilizando Sliding Window.
- Limite de tentativas configurável no código.
- Janela temporal configurável no código.
- Validação de endereços IPv4 e IPv6.
- Ordenação cronológica dos eventos.
- Tratamento de exceções.
- Substituição atômica do relatório CSV.
- Arquitetura modular.
- 18 testes automatizados.
- Integração contínua com GitHub Actions.
- Licenciamento Open Source MIT.

### Regras de detecção

| Parâmetro | Configuração |
|---|---|
| Limite de falhas | 5 tentativas |
| Janela temporal | 5 minutos |
| Algoritmo | Sliding Window |
| Estrutura de dados | Deque |
| Classificação | Heurística |

### Quality Assurance

| Indicador | Resultado local |
|---|---|
| Testes automatizados | 18 |
| Testes aprovados | 18 |
| Testes reprovados | 0 |
| Taxa de aprovação | 100% |

### Limitações

- Processamento offline.
- Utilização de logs sintéticos.
- Detecção baseada em regras heurísticas.
- Processamento dos eventos em memória.
- Não possui monitoramento em tempo real.
- Integração AWS ainda não implementada.

### Cloud Integration Roadmap

- [ ] AWS IAM
- [ ] Amazon S3
- [ ] AWS SDK for Python (Boto3)
- [ ] Amazon CloudWatch
- [ ] Cloud Architecture Documentation

### License

This project is licensed under the MIT License.
See the [LICENSE](LICENSE) file for details.
