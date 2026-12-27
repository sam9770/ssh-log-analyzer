# SSH Log Analyzer

Detects possible SSH brute-force attempts in Linux auth logs.

## Run
Requires Python 3.8 or newer. No external packages.

```bash
python3 analyzer.py sample_auth.log
```

## Concepts
Regex log parsing, per-IP counting, flagging a successful login after repeated failures.

## Limitations
Counts over the whole file; no time window.
