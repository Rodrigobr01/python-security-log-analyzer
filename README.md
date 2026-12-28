# Python Security Log Analyzer — v4.1.0

[![CI](https://github.com/Rodrigobr01/python-security-log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/Rodrigobr01/python-security-log-analyzer/actions/workflows/ci.yml)

Projeto acadêmico de segurança defensiva e análise de registros de autenticação. O motor Python detecta tentativas repetidas em uma janela temporal, gera CSV e oferece dashboard HTML local. A v4.1.0 elimina as dependências Python de terceiros do runtime e substitui a imagem-base Debian por Alpine.

## Recursos

- Validação de IP, timestamp e status; detecção temporal com limiar de cinco falhas em cinco minutos.
- Monitor somente leitura de snapshots de logs locais, com janela móvel, limite de 1 MiB e 10 mil registros por leitura; registros parciais aguardam nova leitura.
- Demonstração sintética que acrescenta eventos inventados em diretório temporário; nenhum tráfego externo.
- Dashboard local responsivo sem bibliotecas externas, artefatos JSON, cobertura do motor, monitor e dashboard, Bandit, pip-audit, Trivy e contêiner não root.
- 42 testes unitários e de integração locais (34 anteriores + 8 novos). O resultado de cada gate remoto está no workflow acima; cobertura e auditorias não devem ser inferidas da contagem de testes.

## Executar gratuitamente

Python 3.13 recomendado; motor, monitor e dashboard usam apenas a biblioteca padrão.

```bash
python src/analyzer.py
python -m src.live_monitor --demo
python -m src.live_monitor --watch logs/access.log --interval 2 --samples 3
python -m unittest discover -s tests -v
```

Use timestamps locais recentes para testes próprios da janela de cinco minutos. O monitor não persiste histórico e não é um agente SIEM para produção; snapshots maiores que os limites são rejeitados. O log fornecido é sintético; não publique registros de terceiros.

Dashboard:

```bash
python -m src.analyzer
python -m src.dashboard
```

Abra http://127.0.0.1:8501. O dashboard oferece indicadores, visualização de falhas por IP, filtro de classificação e CSV validado. Não é um servidor de produção; não exponha logs públicos ou dados reais.

Docker local opcional:

```bash
docker build -t security-analyzer:local .
docker run --rm -p 127.0.0.1:8501:8501 security-analyzer:local
```

## Evidências

- [Demonstração sintética](evidence/v4.0.0-synthetic.json): cinco falhas inventadas geram um alerta; uma linha inválida é contabilizada.
- [GitHub Actions](https://github.com/Rodrigobr01/python-security-log-analyzer/actions): testes, cobertura mínima de 75% do motor, monitor e dashboard, análise estática, auditoria de dependências e imagem; artefatos por execução.
- Os resultados são de ambiente local/CI, não de incidentes reais ou de monitoramento empresarial.

As imagens históricas da v3/v4.0 permanecem no repositório; não representam a interface v4.1.0. Consulte [remediação](docs/security-remediation.md).

## English

Educational defensive security log analyzer. v4.1.0 replaces the third-party UI stack with a standard-library local dashboard, introduces a patched-at-build Alpine non-root container, and retains bounded polling, synthetic monitoring and strict CI gates. Local results do not demonstrate production security. See the latest workflow for verified gate status.

MIT License.
