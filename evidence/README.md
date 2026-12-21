# Evidence

Three consecutive end-to-end runs of the current `poc.py`, executed on
2026-12-21 against the FirmAE full-system QEMU emulation of firmware
2.05WWB02. No physical device was available.

Each log was produced by the following command and contains its verbatim
output:

```bash
HEDWIG_TARGET=<router-ip> python3 poc.py
```

The three logs are byte-identical (md5 `0a4ccae08c86964b3798626e867c4c91`).
Each shows baseline MISS, config-tree HIT, `/etc` traversal HIT, control
MISS, then `[VULNERABLE]` and exit code 0. The config-tree response
contains `<device>`, `<account>` and `<session>`.

Redaction rules:

- The default PoC never prints response bodies, credentials, session
  material, cookies or the target address; do not add them to logs. In
  particular, the `DEVICE.ACCOUNT.xml` body (which may contain password
  material and session settings) is never echoed; the log records only
  `config tree visible: True` after checking for `<device>` and
  `<account>`.
- Remove internal host paths and real intranet addresses if a custom run
  prints them.
- Do not fabricate logs. Asserted-but-unobserved output is not evidence.
- Logs must correspond to the final `poc.py`; rerun instead of editing
  results.