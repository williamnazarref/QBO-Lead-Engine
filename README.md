# Access portal

Single-code login with a protected dashboard. Node 18+, no packages to install.

    node tools/create-code.js --label "William" --days 30   # prints a code like K7QM-4XH2
    node server.js                                          # http://localhost:3000

- `node tools/create-code.js --list` lists codes, `--revoke <id>` disables one (its sessions end immediately).
- Codes are stored only as keyed hashes in `data/codes.json`. Keep `data/` private and out of version control.
- Behind HTTPS (recommended): set `COOKIE_SECURE=1`, and `TRUST_PROXY=1` if a proxy sets X-Forwarded-For.
- Set `APP_SECRET` to a long random string in production (otherwise one is generated in `data/secret.key`).
- To use a real database, replace `loadCodes()` / `saveCodes()` in `lib.js`.
- Sessions last 8 hours (`SESSION_HOURS`). Five wrong codes in five minutes locks that address out for the rest of the window.
