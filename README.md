![IAM Access Key Rotation Auditor banner](assets/banner.png)

# IAM Access Key Rotation Auditor

Audits IAM access keys from metadata: key age, multiple active keys, unused keys and keys on human console users who should be using SSO instead.

![Cyber Legends logo](assets/cyber-legends-logo.png)

**Cyber Legends** - Imagin The Possibility - https://cyberlegends.org - info@cyberlegends.org
Author: Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore.
Domain: Identity and Access Management (IAM) | Topics: `iam` `access-keys` `credential-rotation` `aws-iam` `python`

## Sample output chart

![Sample chart](assets/chart.png)

## Checks

| ID | Severity | Finding |
|---|---|---|
| KEY-01 | high | Access key older than 90 days |
| KEY-02 | critical | Access key older than a year |
| KEY-03 | medium | More than one active access key |
| KEY-04 | high | Access key unused for over 90 days |
| KEY-05 | medium | Human user has long-lived access keys |

Risk score per item: critical 40, high 25, medium 12, low 5, capped at 100.
Grades: critical (70+), high (40+), medium (15+), low (1+), clean (0).

## Quick start

No dependencies. Python 3.9+.

```bash
git clone https://github.com/sajidhussainraza/iam-access-key-rotation-auditor.git
cd iam-access-key-rotation-auditor
python3 src/iam_access_key_rotation_auditor/cli.py --demo
python3 src/iam_access_key_rotation_auditor/cli.py examples/sample.json --output report.json
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Input format

A JSON list of items, each an object with an `id` plus the fields the checks
read. See `examples/sample.json` (one clean item, one risky item). Use
sanitized exports only - never real secrets or credentials.

## Standards mapping

- **NIST SP 800-53 IA / AC families** - Identification, authentication and access control
- **ISO/IEC 27001:2022 A.5.15-A.5.18, A.8.2-A.8.5** - Access control and identity management
- **CIS Benchmarks IAM sections** - Identity configuration checks modelled here
- **NIST SP 800-63** - Digital identity guidance

Full table: [docs/standards-mapping.md](docs/standards-mapping.md)

## Why this exists

Security, GRC and audit teams repeat this analysis in spreadsheets before
every assessment. This tool makes it repeatable, testable and
evidence-friendly: same input, same output, every time.

## Responsible use

Use only on systems and data you own or are authorized to assess. Outputs
support professional judgement; they do not replace a certified auditor,
assessor or legal advice.

## License

MIT - see [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).
