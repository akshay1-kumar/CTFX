# Platform validation

2026-12-23, against the authorised CTF platform. The event had already ended.

| Check | Result |
|---|---|
| Login and logout | works |
| Challenge list, categories, descriptions | 28 challenges read |
| Evidence files | 35 downloaded; all match the size and SHA-256 given by the platform |
| Full automatic analysis | all 28 ran; 118 tool steps, none failed |
| Classification | see [ACCURACY_REPORT.md](ACCURACY_REPORT.md) |

**How:** the requests were read from the site's own front-end code, not guessed. The script could only
log in, log out and send GET requests to the account, category, challenge and file addresses.

**Not done:** no flags submitted, no hints unlocked, no admin pages opened, no scanning, and the
challenge services themselves were not contacted. Nothing was changed.

**Left behind:**

- The first of three logins could not log out, because the script did not yet send the CSRF token.
  That session stays on the server until it expires. The other two were logged out.
- The password is not stored in this repository or in CTFX. Since it was shared in a chat, change it.
