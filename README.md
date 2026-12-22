# Eye of Agamotto — Local Prototype

## Run on Windows
1. Extract this ZIP.
2. Open PowerShell in the extracted `eoa` folder.
3. Run `python -m pip install -r requirements.txt`.
4. Run `python app.py`.
5. Open `http://127.0.0.1:5000`.

## First login
On the first launch, the login screen asks you to create the first Manager account.
Choose a username and a strong password (at least 10 characters). On later launches,
sign in with that account. The Manager can create Analyst accounts from Settings.

## Existing database
The application creates `eoa.db` in this folder. If you already have an `eoa.db`,
copy it into this folder before running this package to retain your previous findings,
watchlist, and user accounts. Do not delete or overwrite your old database until
you have verified the new version.

## Dashboard
The threat activity line chart is a visual trend of imported findings by first-seen date.
It is not a stock-price chart and does not connect to a stock exchange. The example
records loaded from Settings are synthetic demonstration data, not real threats.
No live dark-web feed connectors are configured in this local prototype.

## Notes
- Flask session authentication and Werkzeug password hashing are enabled.
- The server binds to 127.0.0.1 for local use only.
- Do not expose this prototype to the public internet without a security review,
  HTTPS, production secret management, CSRF protection, rate limiting, and deployment hardening.
