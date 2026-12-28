# Palo Alto Firewall AI Agent V3 — Risk Scoring

Offline deterministic security policy risk scoring for normalized PAN-OS rule exports. Separate prototype from V1 and V2.

## Workflow
Normalized CSV → policy inspection → weighted risk indicators → score and classification → human review.

## Scoring
| Indicator | Weight |
|---|---:|
| Any source | 25 |
| Any destination | 25 |
| Any application | 30 |
| End logging disabled | 10 |
| Security profile missing | 10 |

High >=70, medium >=40, otherwise low. Missing fields are reported as unknown and excluded from scoring. Scores are illustrative review priorities, not validated risk measurements.

## Run
Python 3.10+, standard library only.
```bash
python agent.py sample_rules.csv
python -m unittest discover -s tests
```

## Input
Normalized CSV fields: name, action, source, destination, application, log_end, security_profile, disabled. Boolean fields use yes/no. Populate security_profile from your own export transformation; it is an analyst-supplied indicator, not a native PAN-OS field assertion.

## Limitations
No live firewall API, LLM, configuration writes, object expansion, policy ordering, shadow/unused detection, NAT, threat logs, or validated scoring model. Only explicit any values are recognized. Review results with policy owners before acting. Offline sample and tests executed; real firewall exports not tested.
