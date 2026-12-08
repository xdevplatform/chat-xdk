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
to unlock X Chat there. You choose where the PINs come from: a random PIN per
user, one default PIN for everyone, a PIN you pick for each user, or a PIN
derived from the user id. See [PINs](#pins).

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

### 2. Choose the PINs

Each account the tool sets up gets a PIN. Pick one source and pass the same
option to the dry run and the real run:

| Option | Each user's PIN | What you hand over |
| --- | --- | --- |
| none | A random 4-digit PIN. | The PINs in `state/pins.csv`. |
| `--default-pin` | One PIN for everyone, from the `XCHAT_DEFAULT_PIN` environment variable. In a terminal, leave the variable unset and the tool asks for the PIN. | The one PIN. |
| `--pins-file pins.csv` | The PIN you chose for that user. | The PINs you chose. |
| `--pin-resolver module:function` | The PIN your function returns for that user. | The PINs you chose. |
| `--pin-from-user-id` | The last four digits of the user id. | The rule, and `state/pins.csv` for the few users it cannot apply to. |

A random PIN per user is the safest of these. A default PIN is known to
everyone you give it to, and a PIN derived from a user id is guessable.
[PINs](#pins) has the rules a PIN must pass, the file formats and what each
choice costs in security.

### 3. Dry run

```bash
python -m xchat_key_setup --users users.csv --dry-run
```

A dry run checks every PIN, looks up every user and reports what a real run
would do. It registers nothing, generates no keys and no PINs, and writes no
file except the report, if you ask for one.

### 4. Real run

```bash
python -m xchat_key_setup --users users.csv --confirm --report report.json
```

Nothing is registered without `--confirm`. The log has one or more lines per
user and ends with a count per status. `--report` writes the same results as
JSON.

Start with one test account, and unlock X Chat for it in an X app with its
PIN, before you run a full list.

### 5. Hand over the PINs

Deliver each PIN to the person who will unlock that account, over a channel
you trust. When the tool chose the PINs (random or from user ids), they are
in `state/pins.csv` (`user_id,pin,source`, readable by you only): delete the
file once they are delivered.

The user can change the PIN after unlocking. A wrong PIN uses up one of a
small, fixed number of guesses that cannot be reset, so make sure each user
gets the right one.

### 6. Rerun whenever you like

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
the command line or the input files, a PIN that cannot be used included.

`failed` results name the stage: `lookup`, `prepare` (a connector refused the
user before anything was changed, for example a missing PIN), `generate`,
`register`, `confirm` (the registration was sent but the key is not on the
account yet) or `store:<connector>`.

Pass `--client-app-id <your app id>` to have each result say whether the
account's public-key record lists your app under `connected_apps`. The log
warns about accounts that do not.

## PINs

The PIN protects an account's private keys in Juicebox. Someone who can sign
in as the account, with a stolen session or with an app that holds the
user's token, can ask Juicebox for those keys, and the PIN is the only thing
that stops them. They get a small, fixed number of guesses.

### Which PINs are accepted

Every PIN passes the same check, whichever option it came from:

1. It is exactly four digits, `0` to `9`.
2. It is not one digit repeated, such as `0000`.
3. It is not a run that goes up or down by one, such as `1234` or `9876`.
   A run that wraps is fine: `8901` is accepted.

That leaves 9,976 of the 10,000 four-digit PINs.

Rule 1 is what the X apps accept: their passcode screen takes digits only and
submits at the fourth. Rules 2 and 3, and a minimum of four characters, are
what the Chat XDK enforces when keys are registered under a PIN
(`validate_pin_strength` in
[`crates/core/src/keys/juicebox.rs`](../../crates/core/src/keys/juicebox.rs)).
The tests compare this tool's check with the SDK's for every four-digit PIN.

The check runs for every user in your list before the first request:

- **A PIN that breaks a rule stops the run.** The tool logs one line for each
  user affected, with the rule that was broken, and exits with code `2`.
  Nothing has been changed. Fix the PINs and run again.
- **A user with no PIN** is named in a warning. The run goes on, because the
  user may already have keys and need no PIN. If the user does need keys,
  that user is reported as `failed` at `prepare` with nothing changed.

The connector checks each PIN once more just before it uses it.

`--pin-policy sdk` drops rule 1 and accepts any PIN of four or more
characters. Use it only for accounts that are never unlocked in an X app, for
example ones your own service unlocks with the SDK: nobody can type such a
PIN into an X app.

### A random PIN per user (the default)

The tool generates a random 4-digit PIN for each user it sets up and writes
it to `state/pins.csv` before using it. A rerun reads the file and keeps the
PIN it finds there for a user. `--pin-handoff-file` moves that file.
`--pin-length` changes the number of digits and needs `--pin-policy sdk`.

### One default PIN for everyone

```bash
export XCHAT_DEFAULT_PIN=<your PIN>
python -m xchat_key_setup --users users.csv --confirm --default-pin
```

Or leave `XCHAT_DEFAULT_PIN` unset in a terminal, and the tool asks for the
PIN twice without showing it. The PIN is never a command-line argument, so it
stays out of your process list, and the prompt keeps it out of your shell
history as well.

Everyone who is told the default PIN knows the PIN of every account set up
with it. Have each user change the PIN after the first unlock.

### A PIN you choose for each user

`--pins-file` reads the PINs from a file. The format follows the extension:

```csv
user_id,pin
1234567890,2580
```

```json
{"1234567890": "2580"}
```

- CSV needs a header row with `user_id` and `pin` columns. Other columns are
  ignored, so your users file can carry the PINs in a `pin` column and be
  passed to both `--users` and `--pins-file`.
- `.jsonl` is one object per line with `user_id` and `pin`.
- `.json` is one object that maps each user id to its PIN.

Write PINs as text. A spreadsheet or a JSON number turns `0042` into `42`,
which the tool then refuses.

`--pin-resolver module:function` asks your own code instead, for example to
read the PINs from a secret store:

```python
# my_company/pins.py
def pin_for(user_id: str) -> str | None:
    return secret_store.get(f"xchat-pin/{user_id}")  # None: no PIN for this user
```

```bash
python -m xchat_key_setup --users users.csv --confirm --pin-resolver my_company.pins:pin_for
```

The function is called once per user in a run.

### PINs from user ids

> **A PIN derived from a user id is guessable.** A user id is public, so
> anyone who knows this rule knows the PIN. Whoever can sign in as the
> account can then recover its private keys on the first try. Use
> `--pin-from-user-id` only for accounts where that is acceptable, and have
> each user change the PIN after the first unlock.

`--pin-from-user-id` gives each user a PIN worked out from the user id alone,
so the same id always gets the same PIN:

1. The last four digits of the id. An id shorter than four digits is padded
   on the left with zeros: `42` gives `0042`.
2. If those four digits are not an accepted PIN, the four digits that end one
   place earlier, then two places earlier, and so on to the start of the id.
   `1000006789` ends in the run `6789`, so its PIN is `0678`.
3. If no four digits in a row are an accepted PIN, as in `1111` or `123`: the
   SHA-256 hash of `xchat-key-setup:pin:v1:<id>:<n>`, read as a number,
   modulo 10000, for `n` = 0, 1, 2 and so on until the result is accepted.

Step 1 is enough unless the id ends in one of the 24 four-digit PINs the
rules refuse, which is 0.24% of all endings. Before the run, the log names
each user who gets a PIN from step 2 or 3. Every PIN the tool uses is also
written to `state/pins.csv`, so that is where you find the PIN of those
users: their `source` column reads `earlier-digits` or `hashed` instead of
`last-four`.

### From your own code

Each option is a class in [`pins.py`](xchat_key_setup/pins.py): `GeneratedPins`,
`DefaultPin`, `PinFile`, `PinResolver` and `UserIdPins`. Pass one to
`JuiceboxConnector`, and call `check_pins(provider, user_ids)` before the run
to get every unusable or missing PIN at once.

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

A user who was left part way has its keys stored again on the rerun, under
the PIN the rerun's PIN option gives. With random PINs that is the PIN
already in `state/pins.csv`. If you change the PIN option between runs, the
user gets the PIN of the new option and `state/pins.csv` is updated to match.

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
- `state/pins.csv`, your PINs file and your users file are secrets. Delete
  them when you are done.
- A default PIN and a PIN derived from a user id protect the keys less than a
  random PIN does: see [PINs](#pins).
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
