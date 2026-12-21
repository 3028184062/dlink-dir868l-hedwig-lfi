# Experiments

No experiment scripts are shipped with this repository.

Optional hardened verification, only in an isolated environment you own or
are explicitly authorized to test:

- Including a stock event or service script under `/etc/events/` or
  `/etc/services/` executes it as PHP. Some of those scripts change device
  configuration and run as root. If such a script is included, record the
  original configuration and restore it manually afterwards.
- Do not include scripts that start network services, add credentials, or
  persist state. Those actions are outside the read-only claim of this
  advisory.

Rules:

- Verify only against a device or emulator you own.
- Record every side effect and its manual restoration.
- Do not publish weaponized payloads in this repository.
