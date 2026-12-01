# Changelog

## 0.2.0

For app developers:

- `Zugang(..., legacy_verify=fn)`: an app that brings password hashes of its own old login can
  have them checked once; a correct password logs in and the hash is replaced by argon2.
- `z.users.change_password(user_id, current, new, keep_token=None)`: for the settings page; a wrong
  current password counts like a wrong login, other sessions end.
- `z.add_template_globals(**names)`: functions and values that an app's own `templates=` use.
- `z.users.delete(user_id)`: removes a user with roles and sessions.

## 0.1.0 (unreleased)

First version. For app developers:

- Three login modes: no login, local login (argon2), Pocket ID.
- A start screen offers only the two standalone modes; Pocket ID is set by environment variable.
- "No login" only on this computer; the container needs `<APP>_ONLY_THIS_COMPUTER=1`.
- Every mode hands the app the same `Identity` (user ID, groups, roles).
