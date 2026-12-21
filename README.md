# D-Link DIR-868L B1 2.05WWB02 — unauthenticated LFI via hedwig.cgi

## Summary

| Field | Value |
|---|---|
| Vendor | D-Link |
| Product | DIR-868L Wireless AC1750 Dual-Band Gigabit Router |
| Hardware revision | B1 |
| Tested firmware | 2.05WWB02 (buildver 2.05, buildno gbbf, buildrev b02, hwver B1, fw_sign wrgac02_dlink.2013gui_dir868lb) |
| CWE | CWE-98 PHP file inclusion (path traversal CWE-22) |
| Entry point | `POST /hedwig.cgi` (handler `FUN_00015140` in `/htdocs/cgibin`) |
| Sink | `/htdocs/webinc/fatlady.php:20-26` |
| Auth required | No — only a syntactically valid `uid` cookie value |
| Impact | Unauthenticated read of any readable `*.php` output, configuration disclosure, file-existence oracle |

## Relationship to other disclosures

**CVE-2018-10957** documents CSRF in `hedwig.cgi` and `pigwidgeon.cgi` on
DIR-868L; it covers a different weakness class. **CVE-2026-133495** covers
path traversal in the `fatlady` handler on D-Link DIR-600L 2.17b02, and
**CVE-2024-40505** covers `hedwig.cgi` traversal on DAP-1650; both are
different products and do not cover DIR-868L. The same setcfg include
pattern in `/htdocs/webinc/wand.php` is reachable through the authenticated
`pigwidgeon.cgi` handler and is a separate advisory.

## Threat model and prerequisites

- The management web interface is reachable over plaintext HTTP from the
  attacker's position (LAN side in the tested environment).
- No credentials or session are required; the `uid` cookie is an
  arbitrary placeholder, not a session (see Mechanism).

## Mechanism

1. Every CGI under `/htdocs/web/` is a symbolic link to the single stripped
   ARM binary `/htdocs/cgibin`, which dispatches on `argv[0]`. The hedwig
   handler stores the POST body as XML under
   `/runtime/session/<uid>/postxml` and runs
   `/htdocs/webinc/fatlady.php` with that prefix.
2. `uid` comes from the Cookie header via `FUN_000111a4`, which checks only
   that the value is shorter than `0x101` bytes and never validates a
   session. A header such as `Cookie: uid=<valid-xml-name>` is
   sufficient. Without the cookie the module node is not created; the
   response is `No modules for Hedwig` and no include is reached.
3. `fatlady.php` reads the attacker-controlled `service` element:

   ```php
   $service = query("service");
   $target = "/htdocs/phplib/fatlady/".$service.".php";
   if (isfile($target)==1) dophp("load", $target);
   ```

   There is no `..` normalisation, no whitelist of the 85 existing `.php`
   handlers (the directory holds 93 entries, including non-PHP items) and no
   directory restriction. `isfile()` is the only gate and
   `dophp("load", ...)` executes the file as PHP. The `.php` suffix is
   appended unconditionally.

## Environment and dependencies

- An owned or explicitly authorized DIR-868L B1 running 2.05WWB02, or its
  isolated FirmAE full-system QEMU instance. All dynamic results in this
  repository were obtained on the FirmAE full-system QEMU emulation; no
  physical device was available.
- Python 3 standard library only; no third-party packages.

## Repository layout

- `poc.py`: the only entry point; baseline check, two traversal probes and
  one control probe.
- `evidence/`: three consecutive run logs and the evidence rules.
- `experiments/`: optional hardened-verification notes. No weaponized
  payload is shipped.

## Reproduction steps

1. Start the authorized device or isolated emulator and confirm the web
   interface answers on plaintext HTTP.
2. Run the probe with the device address in `HEDWIG_TARGET`:

   ```bash
   HEDWIG_TARGET=<router-ip> python3 poc.py
   ```

3. Read the verdict and the exit code.

## Expected output

Verbatim output of `evidence/poc_run1.log`:

```text
hedwig.cgi unauthenticated LFI probe
target: from HEDWIG_TARGET (not printed)

[+] baseline: module node created ('No implementation for' observed)

[HIT] config tree dump (/device/account, /device/session)
      service=../../webinc/getcfg/DEVICE.ACCOUNT.xml
      config tree visible: True

[HIT] traversal out of /htdocs into /etc
      service=../../../../etc/events/SENDMAIL

[MISS] control: non-existent file
      service=../../../../etc/events/NOSUCHFILE

[VULNERABLE] unauthenticated traversal and PHP inclusion confirmed
exit code: 0
```

## Three-state verdicts

| Verdict | Meaning | Exit code |
|---|---|---|
| `[VULNERABLE]` | Baseline works and both traversal probes return `OK` | 0 |
| `[NOT VULNERABLE]` | Baseline works but both traversal probes are rejected | 1 |
| `[INCONCLUSIVE]` | Baseline, control or transport failed; manual review needed | 2 |

An environment failure is never reported as patched.

## Boundaries

- The PoC is read-only: it includes stock files and reads their output; no
  write primitive is exercised.
- Only firmware 2.05WWB02 was tested; the earliest affected version is
  unknown.
- Only existing `*.php` files are reachable; the `.php` suffix is appended
  by the server, so non-PHP files cannot be included.
- Direct execution of uploaded content was not demonstrated.
- Exploitation from outside the LAN was not demonstrated.
- Included event and service scripts are executed as PHP, so inclusion can
  have configuration side effects; no such side effect is used by this
  probe.

## Payload policy

The default probe uses stock paths only:
`/htdocs/webinc/getcfg/DEVICE.ACCOUNT.xml`, `/etc/events/SENDMAIL`, and one
non-existent control name. No attacker-supplied file, upload, service
start, credential change or persistent value is used.

## Evidence

`evidence/` holds three byte-identical run logs from 2026-12-21, each
ending with `[VULNERABLE]` and exit code 0. Response bodies are never
printed; see `evidence/README.md` for rules.

## Disclosure

The product is end-of-life and no longer supported by D-Link (EOL
announcement: https://supportannouncement.us.dlink.com/security/publication.aspx?name=SAP10397).
This issue is submitted directly to VulDB for coordinated disclosure and
CVE assignment.

CVE: Pending

## Disclaimer

Use only against devices you own or are explicitly authorized to test.