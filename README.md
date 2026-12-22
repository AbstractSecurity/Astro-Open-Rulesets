# Astro-Open-Rulesets

This repository contains open-source rulesets developed and maintained by the Abstract Security Threat Research Organization (ASTRO). These rules are designed to aid in threat detection and DFIR activities.

## Project Overview

Astro-Open-Rulesets provides detection capabilities for various threat types. These rules can be integrated into your security tools and workflows to enhance detection capabilities.

## Repository Structure

```
├── LICENSE              # License information
├── README.md            # This file
├── tests/               # Samples each YARA rule must and must not match
└── yara-rules/          # Main directory for all YARA rules
    ├── dfir/            # Digital Forensics & Incident Response rules
    └── macos/           # macOS specific detection rules

```

## Rule Categories

### DFIR (Digital Forensics & Incident Response)

Rules in this category focus on identifying sensitive information and artifacts useful during incident response.

`yara-rules/dfir/credentials.yar` finds credentials at rest: what was on a system that an intruder could have read, and so what to rotate. A match is not a sign of an attack by itself. The rules match a credential and not text that looks like one: a token is matched whole (a longer run of the same characters, such as a hash, does not match), and the general rules read text files only and need a value that can be a secret. The comment at the top of the file gives the details.

### macOS

Rules specific to macOS threat detection

### Severity

Every rule has a `severity` in its `meta` section, which says how much a match means on its own:

| `severity` | Rules |
|---|---|
| `high` | A signature of known malware (the AppleProcessHub rules) |
| `medium` | A credential in a vendor's format (AWS, GCP, Okta, Duo, Azure, Slack, GitHub); a suspicious launchd job |
| `low` | The general credential rules, and kinds that most systems hold (an SSH host key, a Google API key built into a program) |

## Testing

`tests/test_rules.py` runs every rule against made-up samples: those it must match, and those it must not (a program that holds a key's header, a hash, source code, a property list that is not a launchd job). No sample is a real credential; each is drawn at random when the test runs.

```
pip install yara-x
python3 tests/test_rules.py
```

With `yara-python` installed as well, the same samples are run under classic YARA. The rules are written to give the same result in both engines. Run the test before sending a change to a rule, and add a sample for what the change is about.


## Usage

These YARA rules can be used with any tool that supports the YARA format, including:

- YARA CLI
- ClamAV (with YARA support)
- Various EDR and security products
- Forensic analysis frameworks

## Contributing

Contributions are welcome! If you have improvements to existing rules or new rules to add, please submit a pull request.

## License

See the [LICENSE](LICENSE) file for details.

## About ASTRO

Abstract Security Threat Research Organization (ASTRO) is dedicated to researching and sharing information about emerging threats.
