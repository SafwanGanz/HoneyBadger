# HoneyBadger

HoneyBadger scans websites and gives each target a risk score from 0 to 100 to help spot likely honeypots.

It checks seven layers:
- cookie behavior
- HTML comment density
- hidden form fields
- fake endpoints like /admin and /.env
- response time anomalies
- HTTP headers
- service fingerprint mismatch

## Install

```bash
pip install -r requirements.txt
```

## Usage

```bash
python -m src.main https://example.com
python -m src.main --batch targets.txt --threads 20 --output report.json
python -m src.main --help
```

Results are saved as JSON in the output folder by default.

## Disclaimer

Use this only on systems you own or have permission to test. Respect local laws and rules.
