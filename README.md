# Betfolio

MCP-native Small Bets OS for keeping portfolio apps tied to distribution, evidence, and decisions.

## Run Locally

```bash
uv sync --extra dev
uv run betfolio
```

The web UI runs at `http://127.0.0.1:8000`.
Auto-reload is off by default; run with `BETFOLIO_DEV=1 uv run betfolio`
when you want development reloads.

Useful runtime settings:

- `BETFOLIO_DB`: SQLite path; defaults to `.betfolio/betfolio.sqlite3` locally and
  `/data/betfolio.sqlite3` in LMStash mode
- `BETFOLIO_HOST` / `BETFOLIO_PORT`: bind address and port
- `BETFOLIO_PUBLIC_BASE_URL`: externally reachable base URL used for OAuth metadata
- `BETFOLIO_MCP_PATH`: MCP endpoint path, default `/mcp`
- `BETFOLIO_ALLOWED_HOSTS`: comma-separated Host header allowlist
- `BETFOLIO_CORS_ORIGINS`: comma-separated browser origins allowed to call MCP over HTTP
- `BETFOLIO_CSRF_SECRET`: stable CSRF signing secret for long-running or tunneled servers
- `BETFOLIO_SESSION_SECRET`: stable browser session signing secret
- `BETFOLIO_TOKEN_SECRET`: stable OAuth access-token signing secret
- `BETFOLIO_OAUTH_SCOPES`: comma-separated scopes, default `betfolio.read,betfolio.write`
- `BETFOLIO_LOG_LEVEL`: stdlib log level, default `INFO`
- `BETFOLIO_TRUST_MCP_EDGE_AUTH`: trust an MCP edge and skip Betfolio bearer verification;
  accepted only with a loopback `BETFOLIO_HOST`

LMStash supplies `LMSTASH_ALLOWED_HOSTS`, `LMSTASH_PUBLIC_URL`,
`LMSTASH_ORIGIN_TOKEN`, and `PORT`. Do not declare or override these values.

## ChatGPT MCP Setup

ChatGPT needs a registered Betfolio web account and a public HTTPS URL for the
MCP endpoint during connector setup.

1. Start Betfolio locally.
2. Register or log in through the Betfolio web UI.
3. Expose the local server with a tunnel such as ngrok or Cloudflare Tunnel.
4. Set `BETFOLIO_PUBLIC_BASE_URL` to the tunnel/deployment origin.
5. Open `/chatgpt/connect` and copy the MCP URL, issuer, resource, and scopes.
6. In ChatGPT developer mode, create a connector with the public URL ending in `/mcp`.

Example connector URL:

```text
https://example-tunnel.ngrok.app/mcp
```

ChatGPT discovers Betfolio OAuth metadata from:

- `/.well-known/oauth-protected-resource`
- `/.well-known/oauth-authorization-server`
- `/oauth/register`, `/oauth/authorize`, `/oauth/token`, and `/oauth/revoke`

Dynamic client registration accepts ChatGPT redirect hosts plus local development
redirects only. The authorization screen shows the redirect origin before consent.
MCP requests to `/mcp` require OAuth bearer tokens; read resources require
`betfolio.read`, while mutating tools require `betfolio.write`. Anonymous private
web routes redirect to login; public profile routes under `/u/{handle}` stay
anonymous.

ChatGPT can read portfolio context through plain MCP tools as well as resource
URIs. Use read tools for natural-language requests and resources when a caller
already knows the `betfolio://` URI:

- `list_bets`, `get_bet`, and `get_today_queue` read portfolio and triage context
- `list_tags`, `list_playbooks`, `list_assets`, and `get_asset` read reusable context
- `list_recommendations` and `get_flywheel` read reusable-learning suggestions
- mutating tools keep existing names such as `create_bet`, `log_exposure`,
  `record_signal`, `pivot_bet`, `create_playbook`, `create_asset`, and
  `apply_recommendation_nudge`

### Local OAuth/MCP Inspector Runbook

1. Run Betfolio with stable local secrets:

   ```bash
   BETFOLIO_CSRF_SECRET=local-csrf \
   BETFOLIO_SESSION_SECRET=local-session \
   BETFOLIO_TOKEN_SECRET=local-token \
   uv run betfolio
   ```

2. Register in the web UI and create a bet.
3. Start MCP Inspector against the public/tunneled `/mcp` URL.
4. Complete the OAuth authorization-code + PKCE flow in the browser.
5. Verify `betfolio://today` and `create_bet` use only the linked account.
6. Revoke the refresh token through `/oauth/revoke` or reconnect with a new flow.

## LMStash Deployment

`.mcpcloud/app.yaml` declares the Python ASGI entrypoint, Streamable HTTP `/mcp`,
minimal `/healthz`, and one 1 GB durable resource named `data` mounted at `/data`.

At runtime:

- `LMSTASH_ALLOWED_HOSTS` supplies provider and verified custom hosts.
- `LMSTASH_PUBLIC_URL` is the canonical public MCP resource URL.
- `LMSTASH_ORIGIN_TOKEN` authenticates gateway traffic through
  `X-LMStash-Origin-Token`; missing or incorrect values receive a generic `401`.
- Successful origin-authenticated MCP 2xx responses include exactly one
  `X-LMStash-Origin-Fingerprint`: `v1.` plus the unpadded base64url encoding of
  the first 16 bytes of the origin token's SHA-256 digest. It is absent from all
  non-2xx responses, including authentication failures.
- After verifying that token, Betfolio accepts only a nonempty, space-delimited
  `X-LMStash-OAuth-Scopes` header containing declared `betfolio.read` and
  `betfolio.write` grants; invalid values receive a generic `401`.
- `/healthz` stays unauthenticated and returns only `ok`.
- SQLite defaults to `/data/betfolio.sqlite3`.

Without LMStash runtime values, local storage and Betfolio's OAuth bearer-token
flow remain unchanged. The explicit loopback-only `BETFOLIO_TRUST_MCP_EDGE_AUTH`
option remains available for manual local-runner use.

The mounted database survives controlled restarts, redeployments, and runtime
replacement. This contract does not provide backup, replication, or multi-writer
support.

## Pivot Workflow

Each bet has one active hypothesis. Editing evidence refines the current hypothesis.
Use a pivot when audience, pain, price, or channel changes enough that the old
assumption should become history.

Pivoting a bet:

- archives the current hypothesis with a reason and optional outcome
- creates the next active hypothesis version
- keeps old exposure/signal entries attached to the archived hypothesis
- starts new exposure/signal tracking against the active hypothesis

## Taxonomy Tags

Audience and channel tags make bets comparable across the portfolio while keeping
the free-text audience and channel fields available for sharper notes.

- enter tags as comma-separated values, for example `solo founders, indie hackers`
- tags are normalized to reusable slugs such as `solo-founders`
- active hypothesis tags show on `/today`, `/bets`, and bet detail
- exposure and signal forms can carry event-specific tags
- MCP exposes tags through `betfolio://tags` and the `set_hypothesis_tags` tool

## Playbook Extraction

Playbooks turn a successful channel, offer, pricing test, or launch move into a
recipe that can be reused on another bet.

- seeded default playbooks stay read-only and available on fresh workspaces
- extracted playbooks link back to their source bet, active hypothesis, and
  optional exposure or signal
- extraction copies the active hypothesis tags unless replacement tags are
  provided
- applied playbooks are recorded as notes against the bet's active hypothesis
- the web UI exposes playbooks at `/playbooks` and from bet detail
- MCP exposes standalone creation through `create_playbook`, extraction through
  `extract_win`, application through `apply_playbook`, and read context through
  `betfolio://playbooks`

## Flywheel Dashboard

The flywheel dashboard turns portfolio memory into a reusable learning surface.

- `/flywheel` shows repeated audience/channel tags, strong signals, failed
  hypotheses, reusable playbooks, and recent playbook applications
- filters support tag, stage, status, decision, and signal weight
- recommendation nudges connect active/parked bets to reusable playbooks and failed
  hypothesis warnings based on overlapping audience/channel tags
- playbook nudges can be applied from `/today` or `/flywheel`
- low-value nudges can be dismissed so they stop appearing in daily triage
- MCP exposes the same bounded context through `betfolio://flywheel`

## Recommendation Nudges

Nudges turn flywheel memory into the next distribution move.

- playbook nudges suggest a proven or seeded playbook for a bet with shared tags
- warning nudges surface archived failed hypotheses with overlapping tags
- every nudge includes matched tags, a rationale, a score, and a next action
- MCP exposes nudges through `betfolio://recommendations`, includes them in
  `betfolio://today`, and supports `dismiss_recommendation_nudge` and
  `apply_recommendation_nudge`

## Money Signal Clocks

Money clocks keep paid evidence fresh instead of letting old revenue hide stale
pricing proof.

- accepted money signal kinds are `revenue`, `preorder`, `paid`, `paid-pilot`,
  `subscription`, and `paid-consulting`
- clocks are scoped to the active hypothesis, so a pivot starts a new paid
  evidence clock without deleting older signals
- `/today` and bet detail show `fresh`, `cooling`, `stale`, or `missing` clock
  status with rationale and next action
- `betfolio://today` and `betfolio://bets/{slug}` include the same bounded clock
  context for ChatGPT triage

## Build/Marketing Ratio

The ratio monitor makes builder bias visible before a bet drifts too far from
market contact.

- log build sessions from bet detail with minutes, summary, optional notes, and
  optional timestamp
- MCP exposes the same workflow through `log_build_session`
- build sessions stay linked to the active hypothesis at log time, so pivots reset
  the active ratio without deleting history
- `/today` and bet detail show recent build minutes, recent exposure count, and a
  warning when build work outpaces marketing
- `betfolio://today` and `betfolio://bets/{slug}` include the same ratio context
  for ChatGPT triage

## Asset Library

The asset library stores reusable material that should make the next bet faster.

- assets can be code, copy, pricing, launch, template, research, or other text/link
  material
- assets can link to source bets, hypotheses, playbooks, exposures, signals,
  decisions, and build-log entries without copying private notes by default
- audience and channel tags make assets discoverable by market context
- `/assets` lists, filters, creates, edits, and archives reusable assets
- bet detail can create assets linked to the current bet and active hypothesis
- `/flywheel` includes reusable assets alongside playbooks, signals, failures, and
  recommendations
- MCP exposes assets through `betfolio://assets`, `betfolio://assets/{slug}`,
  `create_asset`, `edit_asset`, and `archive_asset`
- list resources return bounded summaries; full asset content appears only on
  single-asset reads

## Public Portfolio

The public portfolio turns selected bets into a lightweight distribution surface.

- edit profile settings at `/profile`
- enable the profile before `/u/{handle}` is public
- create build-log drafts from bet detail manually or from recent exposure,
  signal, and decision events
- publish or unpublish build-log entries from bet detail without deleting history
- bet visibility controls what appears publicly:
  - `private` stays hidden
  - `teaser` shows a limited public card
  - `build-log` shows published build-log entries without exposing full evidence
  - `public` shows public-safe audience, pain, channel, price, tags, decision type,
    and published build-log entries
- exposure notes, signal notes, raw references, next actions, and archived pivot history
  stay private
- source-event drafts copy only safe summaries; user-written public title/body is
  the only copy shown publicly
- custom domains and social posting are not included yet

## Useful Commands

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
docker build -t betfolio:local .
uv export --extra dev --format requirements-txt --no-hashes --no-emit-project --locked --output-file /tmp/betfolio-requirements-audit.txt
uvx pip-audit --disable-pip --no-deps -r /tmp/betfolio-requirements-audit.txt
```
