# Account and encryption

Reference: the "local account and encryption" section at the top of `src/app.js`. Fixtures:
`fixtures/crypto/vectors.json` (made with test keys; the Android tests unlock it and decrypt every sample).

All primitives are standard: PBKDF2-HMAC-SHA256, AES-256-GCM (12-byte IV, 16-byte tag appended to the ciphertext,
no additional data), HMAC-SHA256 and SHA-256. Base64 is standard base64 with padding. Text is UTF-8.

## The account file

`prodify-account.md` sits in the data folder (and in the cloud as the object `account`). It is **never encrypted**.

```
---
prodify-account: 1
name: Ana
encrypted: true
kdf: PBKDF2-SHA256, AES-256-GCM
iterations: 600000
salt: <base64, 16 bytes>
key: <base64: IV + sealed data key>
recovery-iterations: 100000
recovery-salt: <base64, 16 bytes>
recovery-key: <base64: IV + sealed data key>
key-id: <16 hex chars>
created: 2026-01-01
---
# Prodify account

(an explanation for people who open the file)
```

- Fields are read by `^name:\s*(.*)$` per line. A file without `prodify-account: 1` is not an account.
  `iterations` defaults to 600000 and `recovery-iterations` to 100000. `key-id` is written only when known.
- **Data key:** 32 random bytes. Everything else is encrypted with it.
- **Password unlock:** `PBKDF2-SHA256(password, base64decode(salt), iterations, 32 bytes)` is an AES-GCM key that
  opens `key` (`IV = first 12 bytes`). A failed GCM tag means a wrong password.
- **Recovery key:** 32 characters from `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`, shown in groups of four
  (`ABCD-EFGH-…`). Before use it's uppercased and stripped of everything but `A–Z` and `0–9`. It opens
  `recovery-key` the same way, with `recovery-salt` and `recovery-iterations`.
- **Key id:** `hex(SHA-256(utf8("prodify-key-id:") ‖ dataKey))`, first 8 bytes. It shows whether two devices, or a
  device and a cloud, use the same account without revealing the key.
- Changing the password re-seals the same data key with a new salt. Files are not re-encrypted.

## Encrypted text files

With `encrypted: true`, every file except the account file is written as:

```
PRODIFY-ENCRYPTED v1
<base64 of IV ‖ ciphertext, in lines of 76 characters, each ending in \n>
```

- Reading: a file whose text starts with `PRODIFY-ENCRYPTED v1\n` is encrypted. Remove the header, remove all
  whitespace, base64-decode, split off the 12-byte IV and decrypt.
- Encrypted and plain files can be mixed in one folder (a device that synced in between). Readers accept both.
  Writers write the form the account asks for, and rewrite files found in the other form.

## Encrypted attachments

Bytes `PRDENC1\n` (`50 52 44 45 4E 43 31 0A`), then the 12-byte IV, then the ciphertext. Anything without that
prefix is a plain attachment.

## Hidden file names

Used for cloud object ids and, on the desktop, for "App storage" with encryption on.

- **Name hash:** `HMAC-SHA256(key = SHA-256(utf8("prodify-names:") ‖ dataKey), message = utf8(path))`, first 16 bytes,
  lowercase hex (32 characters).
- App storage keeps such a file as `enc/<name hash>`. Its encrypted text is `<path>\n<content>`, so the real name
  travels inside.

## Prodify Cloud sign-in verifier

The server never sees the password. Signing in sends
`hex(PBKDF2-SHA256(password, utf8("prodify-cloud-login:" + lowercase(trim(email))), 300000, 32 bytes))`.
The cloud password and the account password are the same password: signing in on a new device also unlocks the
data key from the cloud's `account` object.

## Android notes

- Use `javax.crypto` (`PBKDF2WithHmacSHA256`, `AES/GCM/NoPadding`, `HmacSHA256`), which exists on every supported
  Android version. No extra library is needed.
- Keep the unlocked data key only in memory, or wrapped by an Android Keystore key when "stay unlocked" or biometric
  unlock is on. Never store it in plain preferences.
- 600,000 PBKDF2 rounds take a moment on a phone. Run them off the main thread and show a `LoadingIndicator`.
