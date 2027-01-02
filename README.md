# tls-grade

Grade the TLS setup of your own servers: protocol versions, certificate and HSTS.

**Why:** Old protocol versions and broken certificates are easy to miss until an audit or an outage.

## Install

```sh
pip install git+https://github.com/Arax7X/tls-grade
```

## Use

```sh
tls-grade yourcompany.com
tls-grade internal.example:8443 --require A
tls-grade --starttls smtp mail.yourcompany.com
```

## What it does

A: all good. B: no TLS 1.3 or no HSTS. C: still accepts TLS 1.0 or 1.1. F: certificate not trusted or nothing modern. A certificate with less than 14 days left, or a Strict-Transport-Security header shorter than six months, also gives a B.

Mail servers have no web header and are graded without one. Up to eight servers are checked at once (`--jobs`). Only test servers you are allowed to test.

Renewals take a while? `--warn-days 30` warns a month ahead.

`--starttls imap` and `--starttls postgres` grade mailbox and database servers the same way.

`--csv` puts the grades of many servers in one spreadsheet.

## Licence

MIT
