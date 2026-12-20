# Remediation-Agent

Status: Scanner working (parses pinned requirements, batch-checks OSV.dev, recommends the smallest safe upgrade per package). LLM tool-calling agent in progress.

## Usage
```
pip install -r requirements.txt
python -m remediation_agent.scan sample-requirements.txt
```