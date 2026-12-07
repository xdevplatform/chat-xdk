# X Chat key setup for connected apps

A command-line tool for Enterprise app owners. It goes through your connected
users and sets up X Chat keys for the accounts that have none.

A [connected app](https://docs.x.com/xchat/chat-xdk/connected-apps) reads and
sends a user's 1:1 X Chat messages with the app owner's keys, so it never
needs the user's private keys. But the user's account must have X Chat keys
of its own before encrypted chats work for it, and an account that has never
opened X Chat has none (`GET /2/users/{id}/public_keys` returns no keys).
A user can fix that by opening X Chat in an X app and creating a PIN. This
tool does the same step for accounts you operate, without the app.

For each user in your list, with that user's own token, it:

1. Reads the account's public keys. If the account has any, it stops there
   and leaves the account unchanged.
2. Generates a key pair with the Chat XDK and saves the private keys in a
   local state directory.
3. Registers the public key (`POST /2/users/{id}/public_keys`) and reads the
   account back to confirm it.
4. Stores the private keys in [Juicebox](https://docs.x.com/xchat/chat-xdk/setup-and-identity#secure-key-backup-juicebox),
   X Chat's secure key backup, under a PIN, then recovers them with that PIN
   to check the stored copy is the registered key.
5. Deletes the local private keys.

Later, the user (or whoever operates the account) enters the PIN in an X app
to unlock X Chat there.

Juicebox is the default key storage. You can store the keys in your own
system instead, or as well: see [Key storage connectors](#key-storage-connectors).

> **Only run this for accounts you own or operate.** It creates the account's
> X Chat identity on your machine. For accounts whose owners use X themselves,
> ask them to open X Chat and create a PIN instead, as
> [Handling private keys](https://docs.x.com/xchat/handling-private-keys)
> describes. The tool never replaces keys: an account that already has keys is
> always left alone.

## Requirements

- Python 3.10 or later.
- The Chat XDK for Python, 0.8.0 or later: `pip install -r requirements.txt`.
  The tool has no other dependency.
- For each user, a user-context token your app holds:
  an OAuth 2.0 access token with the `dm.read`, `dm.write`, `tweet.read` and
  `users.read` scopes, or OAuth 1.0a user tokens from an app with the "Read,
  Write and Direct Messages" permission.

## Run it

All commands run from this directory.

### 1. List your users

Write a CSV file with a header row, one user per line. `user_id` is the
numeric X user id.

OAuth 2.0:

```csv
user_id,access_token
1234567890,<the user's OAuth 2.0 access token>
```

OAuth 1.0a:

```csv
user_id,oauth_token,oauth_token_secret
1234567890,<the user's token>,<the user's token secret>
```

With OAuth 1.0a tokens, also put your app's consumer key and secret in the
environment as `X_CONSUMER_KEY` and `X_CONSUMER_SECRET`.

A JSON Lines file (`.jsonl`, one object per line, same field names) works
too. This file holds live tokens: keep it out of version control and delete
it when you are done.

### 2. Dry run

```bash
python -m xchat_key_setup --users users.csv --dry-run
```

A dry run looks up every user and reports what a real run would do. It
registers nothing, generates no keys and no PINs, and writes no file except
the report, if you ask for one.

### 3. Real run

```bash
python -m xchat_key_setup --users users.csv --confirm --report report.json
```

Nothing is registered without `--confirm`. The log has one or more lines per
user and ends with a count per status. `--report` writes the same results as
JSON.

Start with one test account, and unlock X Chat for it in an X app with its
PIN, before you run a full list.

### 4. Hand over the PINs

By default the tool generates a random 4-digit PIN for each user it sets up
and writes it to `state/pins.csv` (`user_id,pin`, readable by you only).
Deliver each PIN to the person who will unlock that account, over a channel
you trust, and then delete the file.

To choose the PINs yourself, pass `--pins-file pins.csv` with the same two
columns. A PIN must have at least 4 characters and must not be one repeated
character or a run of consecutive digits. The tool checks each PIN before it
registers anything for that user.

`--pin-length` changes the length of generated PINs. Before you use longer or
non-numeric PINs, check that the user can enter one where they will unlock
X Chat.

The user can change the PIN after unlocking. A wrong PIN uses up one of a
small, fixed number of guesses that cannot be reset, so make sure each user
gets the right one.

### 5. Rerun whenever you like

Running the same command again is safe:

- A user who has keys, from this tool or from anywhere else, is skipped.
- A user whose run stopped part way continues from where it stopped, with
  the same keys. See [Reruns](#reruns).
- A user who had failed is tried again.

## Results

| Status | Meaning | What to do |
| --- | --- | --- |
| `set_up` | Keys registered, stored and verified; local private keys deleted. | Deliver the PIN. |
| `already_has_keys` | The account had keys. Nothing was changed. | Nothing. |
| `would_set_up` | Dry run: the account has no keys. | Run with `--confirm`. |
| `would_resume` | Dry run: an earlier run left this user part way. | Run with `--confirm`. |
| `rate_limited` | Registration hit a rate limit. The keys are kept locally. | Rerun after the time in the message. |
| `failed` | A step failed. `stage` and `detail` say which and why. | Fix the cause and rerun. |
| `conflict` | The account has keys, and they are not the keys an earlier run was part way through setting up. Nothing was changed. | See the message; usually the user set up X Chat themselves in the meantime. |
| `not_processed` | The run stopped early before reaching this user. | Rerun. |

The exit code is `0` when every user is `set_up`, `already_has_keys` or a
dry-run status, `1` when any user needs attention, and `2` for a problem with
the command line or the input files.

`failed` results name the stage: `lookup`, `prepare` (a connector refused the
user before anything was changed, for example a missing PIN), `generate`,
`register`, `confirm` (the registration was sent but the key is not on the
account yet) or `store:<connector>`.

Pass `--client-app-id <your app id>` to have each result say whether the
account's public-key record lists your app under `connected_apps`. The log
warns about accounts that do not.

## Key storage connectors

A connector is where a user's private keys are kept. `--connector` picks one,
and you can repeat it to store the keys in several places:

```bash
# Juicebox only (the default)
python -m xchat_key_setup --users users.csv --confirm

# Juicebox and your own store
python -m xchat_key_setup --users users.csv --confirm \
    --connector juicebox --connector my_company.vault:VaultConnector

# Your own store only: no Juicebox backup and no PIN
python -m xchat_key_setup --users users.csv --confirm \
    --connector my_company.vault:VaultConnector
```

| `--connector` | Stores the keys in |
| --- | --- |
| `juicebox` | Juicebox, under the user's PIN. The user can unlock X Chat in an X app. |
| `directory:/path` | One file per user in a directory. A small example to copy from; see the warning in [`directory.py`](xchat_key_setup/connectors/directory.py). |
| `module:Class` | Your own connector class, imported from `module`. |

Without the Juicebox connector, an account's keys exist only where your
connector put them. Nobody can unlock that account in an X app with a PIN,
and X cannot recover the keys.

The local private keys are deleted only after every connector has stored the
keys and read them back.

### Write your own

Subclass `KeyStorageConnector` and implement `store` and `verify`:

```python
from xchat_key_setup.connectors import ConnectorError, KeyMaterial, KeyStorageConnector


class VaultConnector(KeyStorageConnector):
    name = "vault"

    def __init__(self):
        self.vault = connect_to_your_vault()  # settings from your environment

    def store(self, key: KeyMaterial) -> None:
        blob = key.export_keys()
        try:
            # One secret per account and key version.
            self.vault.put(f"xchat/{key.user_id}/{key.public_key_version}", bytes(blob))
        except VaultError as err:
            raise ConnectorError(f"vault write failed: {err}") from None
        finally:
            blob[:] = bytes(len(blob))  # zero the buffer

    def verify(self, key: KeyMaterial) -> None:
        stored = self.vault.get(f"xchat/{key.user_id}/{key.public_key_version}")
        if not key.matches(stored):
            raise ConnectorError("the vault does not hold the registered key")
```

The contract, in full in [`base.py`](xchat_key_setup/connectors/base.py):

- `preflight()` runs once before any user, dry runs included. Check your
  configuration here and change nothing.
- `prepare(user_id)` runs before a key pair is generated. Raise
  `ConnectorError` to skip the user while nothing has changed.
- `store(key)` stores the keys. It can run again for the same user and keys
  after a failure, so it must be safe to repeat.
- `verify(key)` reads the stored keys back and checks them with
  `key.matches(...)`. When it returns, the tool may delete the local copy.
- Raise `ConnectorError` for failures. Its message goes to the log and the
  report, so never put key material in it.

`key.export_keys()` is the blob `import_keys` loads back into a `Chat`. Store
it like a root password: encrypted at rest, with restricted and audited
access. [Handling private keys](https://docs.x.com/xchat/handling-private-keys)
has the full guidance.

You can also call the tool from your own code and pass connector instances
directly: build a `KeySetupRunner` as [`cli.py`](xchat_key_setup/cli.py) does.

## Reruns

The state directory (`./state`, or `--state-dir`) is what makes a rerun safe.
For each user being set up it holds:

- `<user_id>.key`: the new private keys, written before the public key is
  registered and deleted once every connector has verified its copy.
- `<user_id>.json`: the public registration request and the progress. No
  secret.

What a rerun does with a user who was left part way:

| Where the earlier run stopped | The rerun |
| --- | --- |
| Before registration, or registration was rate limited or failed | Sends the same registration again, with the same keys. |
| After registration, before or during storage | Finds its key on the account and goes straight to storage. It does not register again. |
| The registration's response was lost | Reads the account. If the key is there, continues to storage; if not, sends the same registration again. |

A registration is sent at most once per run. Lookups are retried on server
errors, and a lookup that fails is reported as `failed`: it is never read as
"this user has no keys".

Keep the state directory until every user is `set_up` or `already_has_keys`
and the final log line reports no private keys waiting. Only one run can use
a state directory at a time.

## Limits

- **Registration is rate limited.** The X API allows only a small number of
  public-key registrations in a day. A `429` on registration marks the user
  `rate_limited` and keeps the keys for the rerun. After 3 users in a row
  (`--stop-after-rate-limits`) the run stops, and the rest are
  `not_processed`.
- **Juicebox is rate limited** to roughly 30 recoveries a minute from one IP
  address. The tool spaces its Juicebox calls 2.5 seconds apart
  (`--juicebox-min-interval`), so allow about 5 seconds per user it sets up.
- **Lookups** that hit a rate limit wait for the reset when it is at most 15
  minutes away (`--max-rate-limit-wait`).
- The tool is sequential: one user at a time.

## Security notes

- The log, the report and the progress files never contain a private key, a
  PIN or a token. Errors from the X API are reduced to the status and the
  error's title and detail.
- Private keys are on disk, unencrypted, from generation until they are
  verified in storage: normally a few seconds, longer when a run stops part
  way. The state directory is created readable by you only. Run the tool on a
  machine and a disk you would trust with these keys. Deleting a file
  overwrites it first, which is best effort on SSDs and copy-on-write
  filesystems.
- `state/pins.csv` and your users file are secrets. Delete them when you are
  done.
- Tokens are sent only to `https://api.x.com`, only in the `Authorization`
  header, and redirects are not followed.
- An account that already has keys is never registered again. Registering new
  keys on such an account would replace its X Chat identity.

## After setup

Your app talks to these users through the connected apps flow, with the app
owner's keys and each user's token:
[Build connected apps without sharing private keys](https://docs.x.com/xchat/chat-xdk/connected-apps).
If you are moving from the legacy DM endpoints, see
[Migrate from legacy DMs](https://docs.x.com/xchat/migrate-from-legacy-dms).

## Tests

```bash
python -m unittest discover
```

The tests need no credentials and no network. They run the whole flow
against a local stand-in for the two X API routes and an in-memory stand-in
for the Juicebox realms ([`tests/fakes.py`](tests/fakes.py)). Key generation,
export, import, key matching and the registration's key-binding check all run
in the real Chat XDK; only the two calls that reach a Juicebox realm (`setup`
and `unlock`) are replaced.

That is also the limit of what has been checked: this tool has not yet been
run against the live X API or the live Juicebox realms. Do the dry run and a
one-account real run first.
