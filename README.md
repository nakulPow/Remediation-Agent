# Remediation-Agent

An LLM agent that scans pinned Python dependencies for known vulnerabilities (OSV.dev), recommends the smallest safe upgrade, and flags major-version jumps for human review.

"Status: working — scanner and LLM agent."

## Setup
Create a `.env` file in the repo root:
```
OPENAI_API_KEY=your-key-here
```

## Usage
```
pip install -r requirements.txt
python -m remediation_agent.scan sample-requirements.txt
python -m remediation_agent.agent sample-requirements.txt
```

## Sample output

```
Round 0: check_vulnerabilities({'packages': [{'name': 'django', 'version': '3.2.0'}, {'name': 'requests', 'version': '2.25.0'}, {'name': 'pyyaml', 'version': '5.3'}, {'name': 'pywin32', 'version': '306'}]})
Round 1: recommend_upgrade({'name': 'django', 'version': '3.2.0'})
Round 1: recommend_upgrade({'name': 'requests', 'version': '2.25.0'})
Round 1: recommend_upgrade({'name': 'pyyaml', 'version': '5.3'})
```
Final: Vulnerable pinned packages and recommended upgrades:

| Package | Current | Vulnerabilities | Recommended | Risk |
|---|---:|---:|---:|---|
| Django | `3.2.0` | 72 | `5.2.19` | **Major — human review required** |
| requests | `2.25.0` | 8 | `2.33.0` | Minor |
| PyYAML | `5.3` | 4 | `5.4` | Minor |

Suggested pinned requirements:

```txt
django==5.2.19
requests==2.33.0
pyyaml==5.4
pywin32==306
```

`pywin32==306` was not reported as vulnerable.

The unpinned entries were not assessed: `flask>=2.0` and `-r other.txt`. Pin Flask to a concrete version and inspect `other.txt` before completing remediation.