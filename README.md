# keyhound

Find leaked credentials in a source tree before they ship.

## Features

- rules for AWS/GitHub/Slack/Stripe/Google keys, private keys, JWTs
- Shannon-entropy filter to cut false positives
- redacted output, JSON & SARIF reports, CI exit code, .keyhoundignore

## Usage

```
    python keyhound.py .
    python keyhound.py src -f sarif -o keyhound.sarif
    python keyhound.py --list-rules
```

Run `python keyhound.py -h` for all options.

## Requirements

Python 3.9+ and the standard library only (no third-party packages).

## Scope / ethics

This is a security tool. Only use it against systems you own or are explicitly
authorised to test.

## Credits & license

Reworked from [disruptops/cred_scanner](https://github.com/disruptops/cred_scanner) by DisruptOps, Inc.,
used under the MIT License. The original license text is kept in `LICENSE`.
This reworked version is a substantial rewrite; significant new code is
Copyright (c) 2026 and released under the same MIT License.
