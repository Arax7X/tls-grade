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

A: all good. B: no TLS 1.3 or no HSTS. C: still accepts TLS 1.0 or 1.1. F: certificate not trusted or nothing modern. Only test servers you are allowed to test.

## Licence

MIT
