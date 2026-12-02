# Plinth

Plinth is a Flask application for cataloging museum objects and the places that
display them. It builds on the historic aircraft register, searchable directories,
and trip planner from [AirplaneFinder](https://github.com/trylinux/AirplaneFinder).

## Requirements and setup

- Python 3.9.2+ and MySQL 8.0+ (or MariaDB 10.6+).
- Browser access to the configured public CDNs for jQuery, Three.js, fonts,
  icons, and globe boundary data. Geolocation requires HTTPS or localhost.

Create a virtual environment and install the application dependencies:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
mysql -u root -p < schema.sql
```

Configuration is read from `web.config` first, then environment variables, then
built-in defaults. Copy `web.config.example` or set the environment:

```bash
export MYSQL_HOST=127.0.0.1
export MYSQL_PORT=3306
export MYSQL_USER=root
export MYSQL_PASSWORD=yourpassword
export MYSQL_DB=airplane_museum_tracker
export SECRET_KEY=replace-with-a-long-random-secret
```

Debug is off by default and the development server binds to localhost on port 5000.
For local development, explicitly enable debug:

```bash
SERVER_DEBUG=true .venv/bin/python app.py
```

Open [the local app](http://localhost:5000). For production set `SERVER_DEBUG=false`,
use a non-default secret, serve HTTPS, and install `requirements-prod.txt` for
Gunicorn. Secure session/remember cookies and security headers default to enabled
when debug is false. An explicit value in `web.config` overrides the matching
environment variable.

### Site branding

Set `[app] site_name` in `web.config` or `SITE_NAME` in the environment to
name your catalog. The public and management pages and the account emails
use that name. The email sender display name also uses it by default and can
be set separately with `[email] sender_name` or `EMAIL_SENDER_NAME`.

Set `[app] site_tagline` (`SITE_TAGLINE`) to customize the home page heading
and its browser title. Set `[app] site_description` (`SITE_DESCRIPTION`) to
customize the footer description and home page metadata. Omit these settings
to use the original `airplane.museum` branding and copy.

### First administrator on a fresh database

Create an administrator without loading demonstration data:

```bash
.venv/bin/flask --app app shell
```

In that shell, choose an unused username and enter a password that meets the
policy (at least eight characters, including a letter and a digit):

```python
from getpass import getpass
from models import db, User
from app import _validate_password_strength
password = getpass("Administrator password: ")
assert _validate_password_strength(password) is None
user = User(username="admin", role="admin")
user.set_password(password)
db.session.add(user)
db.session.commit()
exit()
```

### Optional demonstration data

**`seed_data.py` clears existing catalog, account, assignment, and API-key data.**
Run it only against a disposable demonstration database:

```bash
.venv/bin/python seed_data.py
```

It creates sample aircraft and museums, four users (`admin`, two managers, and a
viewer), and prints the generated admin API key and demonstration credentials.
The admin demonstration password is `admin`; change all demonstration passwords
before using that database beyond local testing. Seeding is not an upgrade step.

### Existing databases

`schema.sql` describes a fresh database. `db.create_all()` and `CREATE TABLE IF
NOT EXISTS` do not upgrade existing columns. Review and apply the relevant SQL
migration files for an older installation:

- `migrate_missile_rocket.sql`
- `migrate_display_status_drop_on_loan.sql`
- `migrate_aircraft_facts.sql`
- `migrate_airframe_history.sql`
- `migrate_full_designation.sql`
- `migrate_airframe_identity.sql` — replaces `uq_model_tail` with
  `uq_airframe (full_designation, tail_number, operator_country)` and adds the
  `construction_number` and `operator_country` columns. **Apply this one before
  deploying the matching code**, which writes both columns. It is guarded and
  re-runnable, and it adds the new unique key before dropping the old one. MySQL DDL
  commits implicitly: a failure can leave earlier column additions in place,
  while preserving the old unique index until the replacement succeeds.

Also apply these upgrades when the corresponding tables/columns are absent:

- `migrate_museum_access.sql`
- `migrate_aircraft_types.sql`
- `migrate_aircraft_types_scope.sql` (after aircraft types)
- `migrate_aircraft_type_aliases.sql` (after aircraft types and scope)
- `migrate_generalized_catalog.sql` (before deploying the mixed catalog API)

Apply one with, for example:

```
mysql -u YOUR_DB_USER -p airplane_museum_tracker < migrate_full_designation.sql
```

## Features and views

- **Aircraft directory:** search manufacturer, model, variant, names, tail number,
  or aliases; sort and paginate results; open details and museum locations.
- **Museum directory:** search by name or location, filter by region, sort, and
  view aircraft collections. Country/state filters are also available in the API.
- **Discovery globe:** country borders and labels, US state detail at close zoom,
  steady markers, hover/tap museum information, drag rotation, button/wheel/pinch
  zoom, reset, and pause. Desktop and mobile use the same globe implementation.
- **Proximity:** the dashboard finds museums displaying a specific aircraft;
  the museum directory finds nearby museums by typed location. `/near-me`
  supports device location, a typed location, a radius, collections, and directions.
- **Facts and contributors:** aviation facts at `/facts`; contributor rankings at
  `/contributors`.
- **Management:** aircraft, museums, exhibit links, reusable aircraft templates,
  facts, CSV/JSON bulk import, API keys, and administrator user management.
- **Mobile:** dedicated public templates and responsive management pages. Museum
  editing works on phones; login and role requirements are the same on every device.
  The fixed Home, Aircraft, Museums, Near Me, and Facts tabs also appear on
  management pages and desktop layouts at widths up to 900px.
  `?desktop=1` forces the desktop layout for the session; `?desktop=0` clears that
  override and resumes user-agent detection. `/desktop-only` is a legacy redirect
  to `/admin`.

Public aircraft/museum details request `visible_only=true`, so visitors see only
`on_display` exhibits. `in_storage` and `under_restoration` remain available in
management views and unfiltered detail API responses. Dashboard `link_count` and
globe aircraft counts include only `on_display` links. Museums without coordinates
remain searchable; `/nearest` and `/museums/nearby` return them separately, while
`/museums/nearest` and the globe require coordinates.

## Histories, street map, and trip planning

Aircraft details now link to sourced individual airframe histories. Editors can
add dated or approximate milestones, retain source citations, and publish drafts.
The museum directory links to `/map`, a conventional map with clustered markers
and area search, and `/trips` finds museum stops for several wanted aircraft.
Trips can target a specific airframe or any example of a model, and saved plans
stay in the current browser. Distances are straight-line estimates; external
directions provide road navigation. Optionally, a Google Routes API key
(`GOOGLE_MAPS_API_KEY` or `[google] api_key`) adds the drivable route to the trip
map plus driving miles and times per stop — see the feature guide for setup.

Existing installations must apply `migrate_airframe_history.sql` before using
the new history pages. See [the feature and upgrade guide](docs/exploration.md)
for commands, map provider configuration, API fields, permissions, and limitations.

## Authentication and permissions

Web sessions use Flask-Login. Registration creates a viewer account. Management
pages require login; the write APIs enforce role and museum scope. Logout uses `POST /logout`; changing a password invalidates existing session
and remember cookies. Public registration always creates a viewer, including on
an empty database; use the local administrator bootstrap above. Session writes
need a CSRF token, sent as `X-CSRFToken` by the UI.

| User role | Capabilities |
|---|---|
| `viewer` | Public catalog reads; own account and read-only API keys |
| `manager` | Create/update shared aircraft, templates and facts; create museums; edit assigned museums and their exhibit links |
| `aircraft_admin` | Full catalog CRUD and bulk import, including all museums; own account and keys |
| `admin` | All catalog operations plus user, role, assignment, and other users' key management |

Museum/country assignments restrict managers' museum and exhibit writes.
Aircraft records, facts, and templates are shared catalog data; their write gates
are role-based. Reads are public and are not restricted to assigned museums.

The JSON API accepts Bearer tokens on catalog write endpoints:

```text
Authorization: Bearer amt_your_api_key_here
```

Key permissions are `read`, `readwrite`, or `admin`. Effective access is limited
by both the key permission and its owner's **current** role and scope. Disabling
a user disables their keys; lowering a role also lowers access through old keys.
A supplied invalid Authorization header does not fall back to a logged-in session.
User and key management endpoints require sessions rather than Bearer auth.
Send `Accept: application/json` to receive JSON `401` responses when a session
is missing or expired. Clients that prefer HTML or send no preference still
receive the sign-in redirect. Public JSON reads can continue after session expiry.

Create/revoke your keys at `/account` or `/admin/api-keys`. Raw keys are returned
only at creation. `POST /api/v1/keys` and `/api/v1/users/{id}/keys` support `expires_in_days`
(an integer from 1 to 36500); omit it for no
expiration. Session idle timeouts default to 15 minutes for admins, 30 for managers
and aircraft admins, and 60 for viewers; the absolute timeout is 12 hours. Login
lockout defaults to five failed attempts for 15 minutes. Password policy defaults
to eight characters including a letter and a digit.

### Sign-up confirmation and password reset (email)

Public sign-up and "Forgot your password?" send email through Brevo's HTTPS
API. The feature switches on only when all three required settings are
present (`[app] public_base_url`, `[email] brevo_api_key`, `[email]
sender_email`, or the matching environment variables), and only for an
`https` public URL. Until then sign-up works as it always has: no email
needed, signed in straight away.

```ini
[app]
public_base_url = https://airplane.museum

[email]
brevo_api_key = xkeysib-...
sender_email = no-reply@airplane.museum
# sender_name = airplane.museum
# verify_max_age = 86400      ; seconds a confirmation link lasts
# reset_max_age = 3600        ; seconds a reset link lasts
```

Once on:

- New accounts must confirm their address before they can sign in. Existing
  and administrator-created accounts are not affected.
- Reset links work once: a reset changes the password hash, which the link
  is bound to, and ends every session of the account (`session_token`).
- Confirmation links change nothing on GET. Mail scanners follow links, so
  confirming takes a button press.
- Forgot-password and resend answer the same whether or not an address is
  registered.
- Links are built from `public_base_url`, never from the request's Host
  header.

Apply `migrate_transactional_email.sql` **before** deploying the code: the
app reads the new columns on every user load. Its first query lists
duplicate addresses and must come back empty before the unique index is
added. Authenticate the sender domain in Brevo (SPF, DKIM, DMARC) before
switching delivery on, or the messages land in spam.

## API overview

All paths below are prefixed with `/api/v1`. The built-in
[API documentation](http://localhost:5000/api/v1/docs) includes a complete route
index generated from the running application, plus field and query descriptions.

| Public GET endpoint | Purpose |
|---|---|
| `/aircraft/search` | Aircraft search with `q`, pagination, and sorting |
| `/aircraft/{aircraft_id}` | Aircraft detail; optional `visible_only=true` |
| `/museums/search` | `q`, `region`, `country`, `state`, pagination, sorting |
| `/museums/{museum_id}` | Museum collection; optional `visible_only=true` |
| `/museums/regions`, `/museums/countries` | Region/country counts |
| `/museums/globe` | Museums with coordinates and on-display aircraft counts |
| `/museums/nearby` | Typed `location`, optional `region`; limit 10 by default, maximum 50 |
| `/museums/nearest` | `lat`/`lon` or `location`, optional `radius` in miles; limit 10 by default, maximum 50 |
| `/nearest` | Required `aircraft` and `location`; optional `museum`; limit 5 by default, maximum 25 |
| `/exhibits` | Aircraft exhibit links; optional `q`, `sort_by`, `sort_dir` |
| `/catalog/items`, `/catalog/items/{item_id}` | Mixed catalog of aircraft and other museum objects |
| `/catalog/exhibits`, `/catalog/exhibits/{exhibit_id}` | Museum exhibit links for all catalog categories |
| `/templates`, `/templates/{template_id}` | Aircraft templates; optional `q` on the list |
| `/facts`, `/facts/random` | Facts, optional `aircraft_id`; list accepts `include_inactive=true` |
| `/contributors`, `/stats`, `/docs` | Rankings, counts, API reference |

Aircraft/museum search returns `{results, total, page, pages}`. The default page
size is `RESULTS_PER_PAGE` (20); the per-request `per_page` cap is 100. Request
successive pages for the complete result set. `sort_dir` is `asc` or `desc`;
unsupported `sort_by` values use default ordering. Museum sort fields include
`name`, `city`, `state_province`, `country`, `region`, and `id`; aircraft fields
include designation, names, manufacturer, type, class, role, year, and ID.

| Write endpoints | Required key permission / corresponding session role |
|---|---|
| POST `/aircraft`, `/museums`, `/exhibits`, `/templates`, `/facts` | `readwrite`; manager or data admin, subject to museum scope |
| PUT or PATCH `/aircraft/{aircraft_id}`, `/museums/{museum_id}`, `/exhibits/{link_id}`, `/templates/{template_id}`, `/facts/{fact_id}` | `readwrite`; partial updates, subject to scope |
| DELETE on those same detail paths | `admin`; admin or aircraft_admin |
| POST `/aircraft/bulk_import`, `/museums/bulk_import` | `admin`; admin or aircraft_admin |

| Session endpoints | Access |
|---|---|
| GET/POST `/keys`, DELETE `/keys/{key_id}` | Own keys; admins may revoke others' keys |
| GET `/users`, GET `/users/{user_id}` | Admin sees all; other users see only themselves |
| POST `/users`, PUT/PATCH/DELETE `/users/{user_id}` | Admin only; cannot delete your own account |
| GET/POST `/users/{user_id}/keys` | Own keys or admin managing another user |

Send JSON objects for API writes. `is_active` and `dry_run` are JSON booleans,
not strings. Legacy `/api/...` aliases remain for older clients and templates;
new clients should use `/api/v1/...`.

- Museum citation replacement uses the same museum/country assignment rules as
  museum edits. Aircraft citation replacement remains a shared catalog operation.
- Exhibit updates edit `display_status` and `notes`. The aircraft and museum IDs
  identify the link and must match it if included in the request.
- A processed aircraft or museum import returns the existing report with HTTP
  `200` and an `outcome` of `preview`, `applied`, or `rejected`. A rejected
  batch includes row errors and commits no records.
- Treat a timed-out create or import as an unknown outcome. Check the catalog
  before retrying. Duplicate detection uses record identity when available, so
  a repeated request can create a second record when identity is unknown.

### Cataloging other museum objects

The `/api/v1/catalog` endpoints read the existing aircraft register alongside
other objects. The original aircraft, aircraft exhibit, and museum endpoints
retain their numeric IDs and response formats. The existing web and Android
catalogs use those aircraft endpoints.

On an existing database, apply `migrate_generalized_catalog.sql` before deploying
the API. It creates two tables and can be run again if interrupted. Aircraft and
their existing museum links are read directly from their original tables. If you
roll back the app, retain the new tables to preserve the objects and their links.
Use a catalog-aware version for museum merges once a museum has object links.

1. `POST /api/v1/catalog/items` with a JSON object such as
   `{"category":"locomotive","name":"City of York","identifier":"23065","date_label":"c. 1929"}`.
   `category` is a lowercase slug such as `locomotive` or `decorative-art`, and
   `aircraft` is reserved. `name` is required. `creator`, `identifier`,
   `date_label`, and `description` are optional and can be `null`. An identifier
   can hold an accession number, serial, or other catalog reference. It need
   not be unique.
2. `POST /api/v1/catalog/exhibits` with the returned item ID and an existing
   numeric museum ID, for example `{"item_id":"object:42","museum_id":7}`.
   An item can be linked to several museums, once per museum. `display_status`
   defaults to `on_display` and also accepts `in_storage` and
   `under_restoration`. `notes` is optional public text.

Item and exhibit IDs are strings, with `aircraft:` and `object:` prefixes.
Use the item ID with `/catalog/items/{item_id}` and the exhibit ID with
`/catalog/exhibits/{exhibit_id}`. Aircraft item writes use `/aircraft/{id}`.
Aircraft exhibit writes through either API update the same links.

Both catalog lists are public and return `{results, total, page, pages}`. Use
`page` and `per_page` (maximum 100) to paginate. Filter by `category` or use `q`
to search names, creators, identifiers, and aircraft designations, model names,
and aliases. Exhibit search also matches museum name and city. Filter the
exhibit list by numeric `museum_id`, prefixed `item_id`, or `visible_only=true`
for on-display links.
Exhibit responses include the item and museum.

`POST` and `PATCH` require `readwrite`. Managers can edit shared objects and
write exhibit links at their assigned museums. `PATCH` edits item fields or
an exhibit's `display_status` and `notes`. `DELETE` requires `admin`. Deleting
an item removes its links. Deleting a museum removes its links and keeps the
items. Museum merges move object links, combine notes on matching links, and
reject conflicting display statuses. Check for an item after a timed-out
create before retrying. The same item payload can create a second record.

## Museum fields

Create requests require `name`, `city`, `country`, and `region`. Museum bulk import
defaults omitted/empty `country` to `United States`. Other fields are
`state_province`, `postal_code`, `address`, `website`, `access_type`, `latitude`, and
`longitude`.

Valid regions are `North America`, `Europe`, `Asia`, `Asia-Pacific`, `Middle East`,
`South America`, `Africa`, and `Oceania`.

`access_type` records whether an ordinary visitor can get in: `public` (walk in),
`appointment` (call ahead or open-house only), or `restricted` (military base,
escort or DoD ID required). It defaults to `public`, so museum CSVs written before
the column existed import unchanged. Proximity endpoints — `/api/v1/nearest` and
`/api/v1/museums/nearest` — omit `restricted` museums by default, since the app
answers "where can I go and see it"; pass `include_restricted=1` to include them.
Restricted museums remain fully searchable and still serve their detail pages. Supply both coordinates or neither;
latitude must be -90 through 90 and longitude -180 through 180. Zero is a valid
coordinate. Partial edits validate the resulting coordinate pair.

```bash
curl 'http://localhost:5000/api/v1/aircraft/search?q=C-130'

curl -X POST http://localhost:5000/api/v1/museums \
  -H 'Authorization: Bearer amt_YOUR_KEY' \
  -H 'Content-Type: application/json' \
  -d '{"name":"RAF Museum","city":"London","country":"United Kingdom","region":"Europe"}'
```

## Bulk Import

Aircraft and museums can be imported in bulk from CSV or JSON.

**Web UI:** `/admin/import` — file upload or paste, with a Validate (dry-run)
button before the real Import. The page is in the admin nav under
**Bulk Import**.

**API:** `POST /api/v1/aircraft/bulk_import`, `POST /api/v1/museums/bulk_import`.
Either send a multipart `file` upload, or a JSON body of the form

```json
{ "format": "csv",
  "data":   "<the CSV or JSON text>",
  "dry_run": false }
```

`format` accepts `csv`, `json`, or `auto`. The response is a per-row report:

```json
{ "created": 4, "linked": 4, "skipped": 0, "errors": [], "dry_run": false }
```

`linked` counts how many rows also produced a museum exhibit link (see the
link columns below).

**Rules**

- Permission: `admin` or `aircraft_admin`.
- Cap: 5,000 rows per request and `MAX_CONTENT_LENGTH` bytes (1 MiB by default). Split larger imports.
- Rate limit: `BULK_IMPORT_RATE_LIMIT`, default **200 per hour**. A
  multi-file load (one file per museum, plus a dry run) is easily 80+
  requests, so the old 10/hour cap returned `429 Too Many Requests` — an
  HTML error page, not a JSON report, which reads like a failed import
  rather than throttling. Raise it in `config.py` or via the
  `BULK_IMPORT_RATE_LIMIT` env var if you need more.
- Atomic: any validation error rolls back the whole batch — partial
  imports are too painful to debug after the fact.
- Both dry runs and imports check existing duplicates: `(full_designation, tail_number, operator_country)`
  for aircraft with known tail numbers, or manufacturer + base model + usable
  construction number, and `(name, city, country)` for museums.
  Duplicates are reported as skipped and prevent the batch from being written.
  Remove them before importing again.

**Aircraft column / field names** (CSV header order = JSON keys)

`manufacturer`, `model`, `variant`, `tail_number`, `model_name`,
`aircraft_name`, `aircraft_type`, `wing_type`, `military_civilian`,
`role_type`, `year_built`, `description`, `aliases`. Required:
`manufacturer`, `model`. `aliases` in CSV is **semicolon**-separated
(`Herc;Hercules`); in JSON it's an array.

**Optional link columns** — `museum_id`, `museum_name`, `display_status`.
Supplying `museum_id` *or* `museum_name` (not both) also creates the
exhibit link, so one file can say what the aircraft is and where to go see
it. The museum must already exist — import museums first. `museum_name`
matches case-insensitively but must be exact and unambiguous; if two
museums share a name the row errors and tells you their ids.
`display_status` defaults to `on_display` (`in_storage`,
`under_restoration` also valid). An unresolvable museum fails the whole
batch like any other validation error.

**Museum field names**

`name`, `city`, `state_province`, `country`, `postal_code`, `region`,
`address`, `website`, `access_type`, `latitude`, `longitude`. Required: `name`,
`city`, `region`. `latitude` and `longitude` must both be present or both empty.
`access_type` is `public` (the default when omitted), `appointment`, or
`restricted` — see below.

Sample files: `scripts/sample_aircraft.csv`, `scripts/sample_museums.csv`.

## Python Scripts

A small set of CLI tools in `scripts/` that talk to the public REST API.
They depend only on the [`requests`](https://pypi.org/project/requests/)
library — install once: `pip install requests`.

**Configuration** (env vars; flags override)

```
AIRPLANE_BASE_URL    # default http://127.0.0.1:5000
AIRPLANE_API_KEY     # needed for writes; bulk import requires admin-level data access
```

**Tools**

| Script | What it does |
|---|---|
| `airplane_api.py` | Reusable `AirplaneClient` class — used by every script below; also fine to `import` from your own one-offs. |
| `export_aircraft.py` | Dump every aircraft to CSV or JSON in the bulk-import format. |
| `export_museums.py` | Same for museums. |
| `import_data.py` | POST a CSV/JSON file to the bulk-import endpoint with `--dry-run` support. |
| `find_nearest.py` | CLI wrapper for `/api/v1/nearest`. |
| `health_check.py` | Smoke-tests `/api/v1/stats`, exits non-zero on failure. Cron-friendly. |

**Common workflows**

```bash
# Export aircraft and museum fields (no API key needed; reads are public)
python3 scripts/export_aircraft.py --format json --out aircraft_backup.json
python3 scripts/export_museums.py  --format json --out museum_backup.json

# Prepare NEW records using the export column format
python3 scripts/export_aircraft.py --format csv --out aircraft.csv
# Replace the exported rows with new aircraft; import inserts, it does not update.
# To edit existing records, use the management UI or PATCH endpoints.
AIRPLANE_API_KEY=amt_... \
    python3 scripts/import_data.py --entity aircraft --file aircraft.csv --dry-run
AIRPLANE_API_KEY=amt_... \
    python3 scripts/import_data.py --entity aircraft --file aircraft.csv

# Quick lookups (no auth)
python3 scripts/find_nearest.py "C-130" "Dayton, OH"

# Cron-friendly status probe (exits 0 on success, non-zero on failure)
* * * * *  python3 /opt/AirplaneFinder/scripts/health_check.py --quiet \
              || curl -s https://status-collector.example.com/airplane-down
```

These exports are not full database backups: they omit accounts, exhibit
relationships, facts, and history. Aircraft exports include construction numbers
and operator countries. Default CSV output prefixes potential spreadsheet
formulas with an apostrophe. Use JSON or `--raw-csv` for lossless machine
interchange; raw CSV containing untrusted text should not be opened in a
spreadsheet. Review any prefixed cells before reimporting spreadsheet output.

## Maintenance

### Running the test suite

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest
```

The suite uses an **in-memory SQLite** database — no MySQL needed locally.
Coverage includes authentication, role/scope enforcement, CRUD and deletion,
imports, public display filtering, proximity, facts, mobile route access, API
contracts, maintenance scripts, and helpers. Get the current test count with
`pytest --collect-only -q`; it changes as regressions are added. Browser checks
use an isolated fixture server: see [tests/browser/README.md](tests/browser/README.md).

Run a single file or test:

```bash
pytest tests/test_auth.py
pytest tests/test_auth.py::TestLogout::test_logout_actually_logs_out_with_remember_cookie -v
```

### Deploying (gunicorn + systemd)

> Pushes to `main` deploy automatically via GitHub Actions — see
> [`docs/DEPLOY.md`](docs/DEPLOY.md) for setup and operation. The manual steps
> below remain the fallback and the way to repair a broken venv.

The server runs the app under gunicorn, launched by a systemd unit pointing
at `.venv/bin/gunicorn`. Install the production requirements — **not** just
`requirements.txt`, which deliberately omits gunicorn:

```bash
cd /home/debian/AirplaneFinder
.venv/bin/pip install -r requirements-prod.txt
sudo systemctl restart airplanefinder
```

**If the service dies with `ModuleNotFoundError: No module named 'gunicorn'`,**
the `.venv/bin/gunicorn` launcher exists but its package doesn't. Two usual
causes:

1. The venv was rebuilt from `requirements.txt` alone, so gunicorn was never
   reinstalled.
2. The system Python was upgraded (a Debian dist-upgrade from, say, 3.11 to
   3.13). The venv still has `lib/python3.11/site-packages`, which the new
   interpreter ignores — so *every* package looks missing, and gunicorn is
   simply the first import to fail.

Tell them apart:

```bash
ls /home/debian/AirplaneFinder/.venv/lib/     # which pythonX.Y the venv holds
python3 -V                                    # which the system now has
.venv/bin/python -c "import flask"            # fails too? then it is case 2
```

Case 1 — reinstall into the existing venv:

```bash
.venv/bin/pip install -r requirements-prod.txt
```

Case 2 — the venv is orphaned; rebuild it:

```bash
cd /home/debian/AirplaneFinder
rm -rf .venv
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements-prod.txt
sudo systemctl restart airplanefinder
```

Verify before restarting, so a broken venv fails in your shell rather than
in systemd:

```bash
.venv/bin/gunicorn --version
sudo systemctl status airplanefinder --no-pager
```

### TLS: serve the full certificate chain

**Symptom.** Scripts that talk to `https://airplane.museum` fail with
`CERTIFICATE_VERIFY_FAILED: unable to get local issuer certificate`, or curl's
`SSL certificate problem: unable to get local issuer certificate` — while the
site loads fine in a browser.

**Cause.** The server sends only the leaf certificate. Check it:

```bash
echo | openssl s_client -connect airplane.museum:443 -servername airplane.museum \
     -showcerts 2>/dev/null | grep -c 'BEGIN CERTIFICATE'
```

A count of `1` means only one certificate was sent. Check your CA's required
chain; the correct count depends on the certificate issuer. To validate a
downloaded leaf against its intermediate:

```bash
openssl verify -untrusted intermediate.pem leaf.pem      # -> leaf.pem: OK
```

Browsers hide the problem because they fetch the missing intermediate
themselves using the AIA extension. `curl`, `requests` and `urllib` do not —
so this breaks every script while the site looks healthy.

**Fix.** Point the web server at the full chain, not the bare certificate.
Let's Encrypt and most CAs ship both files:

```nginx
ssl_certificate      /etc/ssl/certs/airplane.museum/fullchain.pem;  # not cert.pem
ssl_certificate_key  /etc/ssl/private/airplane.museum/privkey.pem;
```

Apache: `SSLCertificateFile` should be the fullchain, or set
`SSLCertificateChainFile` alongside it. Reload, then re-run the openssl check
above and confirm that the server supplies the required intermediate certificates.

Do **not** work around this with `verify=False`, `curl -k`, or by pinning a
custom CA bundle in the scripts. That disables certificate checking for every
host those scripts talk to, to paper over a one-line server config.

### Pre-deploy security check

Before each deploy, run:

```bash
bash scripts/security_check.sh
```

This runs **`pip-audit`** against `requirements.txt` and `requirements-prod.txt` to flag dependencies
with known CVEs in the [PyPI Advisory Database](https://pypi.org/security/),
and prints a summary of outdated packages in your `.venv` for visibility.

The script installs `pip-audit` into a one-shot temporary venv if it isn't
already on your `$PATH`, so it doesn't pollute the app's runtime
environment. Exit code is non-zero on findings, so it can fail a CI pipeline
or a deploy script — wire it in as the first step of whatever you use.

## Project structure

- `app.py`: Flask routes, session/API auth, validation, imports, and API docs route index.
- `exploration.py`: airframe history, museum-map API, and trip-planning logic.
- `models.py`, `schema.sql`, `migrate_*.sql`: ORM models, fresh schema, and upgrades.
- `config.py`, `web.config.example`: file/environment configuration and defaults.
- `geocoder.py`, `logger.py`: location resolution/cache and structured logs.
- `templates/`: desktop/public and responsive management views; `templates/mobile/`
  contains dedicated phone views. `_admin_nav.html` is the shared management navigation.
- `static/js/app.js`: shared desktop helpers, escaping, sorting, and paginated catalog loading.
- `static/js/museum-globe.js`: shared mobile/desktop globe.
- `static/css/style.css`, `static/css/mobile.css`: responsive shared and phone layouts.
- `scripts/`: API clients, import/export, research conversion, and data maintenance.
- `data/`: catalog CSVs and historical research/source notes; see
  [data/METHODOLOGY.md](data/METHODOLOGY.md).
- `tests/`: pytest regressions and optional Playwright browser checks.


## Android app

The offline Android companion lives in [`android/`](android/README.md). It shares
the mobile website's styling and globe, keeps a local catalog and saved trips,
and refreshes from public catalog snapshots. Its README covers Android Studio,
builds, emulator tests, snapshot publication, and the distinction between the
bundled research seed and an authoritative production export.

## Security review and maintenance safeguards

See [the November 2026 review](docs/code-review-2026-11-04.md) for findings,
OWASP coverage, validation evidence, deployment changes, and remaining work.

Catalog website/source links must be absolute HTTP(S) URLs without credentials
or control characters. Invalid legacy links are suppressed when rendered.
Text lengths are validated against the production schema, and publish flags
require JSON booleans. Aircraft-type drafts require a manager or data admin;
Bearer access additionally requires a readwrite/admin key.

API reads default to `API_RATE_LIMIT=120 per minute`; proximity/geocoding uses
`GEOCODE_RATE_LIMIT=20 per minute`, including legacy endpoint aliases. Configure
`RATELIMIT_STORAGE_URI` with a shared supported backend for multiple workers;
`memory://` is a per-process development fallback. Install the backend's driver
when configuring it. Terminate TLS at a trusted proxy, overwrite forwarded
headers there, and keep the application port private. Configure upstream request
and billing budgets as well as application limits.

Both `POST /api/v1/aircraft/{keep_id}/merge` and
`POST /api/v1/museums/{keep_id}/merge` require admin-level catalog access.
Pass `drop_id`; museum merges also require `expected_aircraft_ids`, the losing
collection reviewed by the caller. Each operation is transactional, preserves
related history/facts/notes/assignments, and refuses conflicting fields or stale
collections. Reconcile conflicts explicitly before retrying. A multi-pair script
run is not one transaction; refresh the plan after a partially completed run.

`apply_merge.py` now previews by default and requires `--base-url`; writes need
`--apply` plus losing museum IDs or `--all`. It uses the merge APIs and never
falls back to client-side deletion. Deploy the API changes before using it.
The name, construction-number, and operator-country apply scripts likewise
require `--plan`, `--base-url`, and `--apply` for writes. They share a bounded-field
plan runner, check current values on reruns, and stop on failures. Old one-off
research planners still contain historical workspace paths; inspect their
inputs/outputs before generating a new plan.
