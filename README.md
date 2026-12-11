# kf-mailbox

KERI Foundation mailbox for staging and demos.

This service is the store-and-forward data plane. `kf-boot` allocates it and binds each onboarded account to it. It does not receipt KELs and it does not run inside the witness.

One non-transferable operator AID serves every account on this process. `POST /mailboxes` registers a controller AID. Messages are stored only for registered controllers, keyed by `{recipient AID}/{topic}`. Deleting a registration does not stop the operator.

## Run

```bash
uv sync
uv run kf-mailbox serve
```

`uv sync` installs the project and the `dev` group (pytest, ruff) into `.venv`. Python 3.14 is pinned in `.python-version`. `uv sync --no-dev` installs the service without the dev tools.

Defaults:

| Surface | Bind | Role |
| --- | --- | --- |
| Boot | `127.0.0.1:6731` | `POST /mailboxes`, `DELETE /mailboxes/{aid}`, `GET /health` |
| Public | `127.0.0.1:6732` | CESR `PUT /` deposit, `POST /` `qry`/`mbx` poll, `GET /oobi/...` |

`KF_MAILBOX_PUBLIC_URL` is the URL wallets should use when it differs from the bind address (for example `http://192.0.2.10:6732`).

Set `KF_MAILBOX_CORS_ALLOW_ORIGINS` to a comma-separated list of wallet origins (for example `https://wallet.example,http://localhost:4173`) to restrict browser access to the public API. The default is `*`. The boot API does not enable CORS.

`--log-level` (or `KF_MAILBOX_LOG_LEVEL`) sets the log level for kf-mailbox and keripy: `CRITICAL`, `ERROR`, `WARNING` (default, also used when the variable is empty), `INFO` or `DEBUG`. Any other value stops startup with a usage error. The public `PUT /` and `POST /` deposits are answered `204` before the body is parsed, so a deposit that cannot be parsed or is refused still gets `204`. At the default level the log shows parse failures (keripy, `ERROR`, "Parser msg extraction error") and each `/fwd` refused by kf-mailbox's registration check (`WARNING`, with a fixed reason). Signature failures and other processing errors are logged by keripy only at `INFO` or `DEBUG`. keripy's `ERROR` lines quote parts of the rejected deposit, so each log record is written as one line, with line breaks and other control characters escaped, and cut to 4096 characters.

`/fwd` deposits sent by keripy `Poster.forward` (as of keripy 84ef932, which witness-hk uses to deliver witness query replies) are accepted. Each one logs an `INFO` line so you can tell when that compatibility path is no longer used.

Point kf-boot at the boot API and advertise the public URL:

```bash
export KF_BOOT_MBX_BOOT_URL=http://127.0.0.1:6731
export KF_BOOT_MBX_PUBLIC_URL=http://127.0.0.1:6732
```

## Boot API

`POST /mailboxes` with `{"aid": "<controller AID>"}` returns:

```json
{"cid": "<controller>", "eid": "<operator>", "name": "kf-mailbox", "oobis": [".../oobi/<operator>/controller"], "status": "allocated", "url": "http://127.0.0.1:6732"}
```

The call is idempotent for the same controller. `DELETE /mailboxes/{aid}` removes that controller. `{aid}` is the account AID, not the operator AID.

## Wallet path

After allocation, the wallet resolves the operator OOBI. It publishes the recipient's public key history and recipient-signed mailbox role to the public CESR endpoint. The operator must accept both before the recipient introduction is available.

Share `/oobi/{recipient}/mailbox/{operator}` from the public URL. This returns the recipient's key history, the operator's signed location, and the recipient's signed mailbox authorization. Only registered recipients with an accepted mailbox authorization are served. Importing this introduction lets another wallet discover the delivery route without a separate mailbox registration step.
