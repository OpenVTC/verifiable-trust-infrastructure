# Website + admin UX

Phase 5 ships three operator-facing surfaces on the same VTC
process: the **JSON API** at `/v1/*`, the **admin SPA** at
`/admin/*`, and the **public community website** at `/`. Each has
its own cookie scope, body cap, and CSP. This page covers the
public-website and admin-UX surfaces; the routing infrastructure
that makes them coexist safely is shared.

## Surface map

```mermaid
graph TB
    subgraph DAEMON["vtc daemon — single process, single port"]
        HEALTH["/health<br/>Trust-Task exempt"]
        API["/v1/*<br/>JSON API"]
        ADMIN["/admin/*<br/>SPA + build-info"]
        MEMBERS["/members/*<br/>member portal"]
        WEB["/<br/>filesystem or default"]
    end

    OPSCLI[cnm-cli<br/>bearer JWT]
    SPA[Admin SPA<br/>session cookie + CSRF]
    MEM[Members<br/>member cookie + CSRF]
    PUB[Public site visitors<br/>browser]
    APP[Application<br/>bearer JWT]

    OPSCLI --> API
    SPA --> ADMIN
    SPA --> API
    MEM --> MEMBERS
    MEM --> API
    PUB --> WEB
    APP --> API
    PUB -. POST form .-> API

    classDef pub fill:#fff3e0,stroke:#c77a00,color:#5a3b00
    classDef priv fill:#e9d7f7,stroke:#7e3fa6,color:#3a0a5a
    class WEB,PUB pub
    class API,ADMIN,SPA,OPSCLI,APP,HEALTH,MEMBERS,MEM priv
```

The default routing assignment:

| Mount | Purpose | Body cap | CSP |
|---|---|---|---|
| `/health` | Health probe (Trust-Task exempt) | 1 MiB | — |
| `/livez`, `/readyz` | Liveness and readiness probes ([Health probes](../04-reference/health-probes.md)) | 1 MiB | — |
| `/v1/*` | JSON API | 1 MiB global, per-route override on website mgmt | — (JSON wire) |
| `/admin/*` | Admin SPA + `/admin/build-info.json` | 1 MiB | default-src 'self' |
| `/members/*` | Member portal (fixed mount; see [Member portal](#member-portal)) | 1 MiB | default-src 'self' |
| `/` (catch-all) | Public website | 1 MiB | default-src 'self' (overridable per site) |

Operators can rewrite these mounts via `routing.api.mount`,
`routing.admin_ui.mount`, `routing.website.mount`, or switch to
subdomain mode by setting per-surface `host = "..."`. Phase 5 path-
prefix mode is the default.

## Public website

### Deploy modes

```mermaid
graph TB
    subgraph Live["Live mode (default)"]
        root1[website.root_dir/]
        files1[index.html · assets · ...]
        root1 --> files1
        files1 -->|GET /| serve1[serve handler]
        deploy_l[POST /v1/website/deploy]
        deploy_l -.->|atomic rename| root1
    end

    subgraph Managed["Managed mode"]
        root2[website.root_dir/]
        gen1[gen-1/]
        gen2[gen-2/]
        gen3[gen-3/]
        current["current → gen-3<br/>(symlink)"]
        root2 --> gen1
        root2 --> gen2
        root2 --> gen3
        root2 --> current
        current -.points to.-> gen3
        gen3 -->|GET /| serve2[serve handler]

        deploy_m[POST /v1/website/deploy]
        deploy_m -.->|extract| gen4[gen-4 new]
        deploy_m -.->|symlink swap| current
        rollback[POST /v1/website/rollback/2]
        rollback -.->|symlink swap| current
    end
```

| Mode | Where served from | Bundle deploy | Operator workflow |
|---|---|---|---|
| **`live`** (default) | `website.root_dir/` directly | Extract to `<root>.staging.<ts>/` + atomic rename | `scp` / `rsync` / `git pull` directly into `root_dir`, OR `POST /v1/website/deploy` |
| **`managed`** | `website.root_dir/current/` via symlink to `gen-N/` | Extract to `gen-N+1/` + symlink swap + prune | `POST /v1/website/deploy` for new gen; `POST /v1/website/rollback/{gen}` for rollback |

In managed mode the `current` symlink swap is atomic via the
`symlink + rename` idiom — concurrent readers never see a broken
link. `managed_generations_keep` (default 5) prunes oldest gens.

### Which of these are Trust Tasks

Most of the `/v1/*` API requires a `Trust-Task` header naming the operation.
The website management surface is the exception, and deliberately so: a Trust
Task's payload is a JSON document, and three of these endpoints move **raw
file bytes**.

| Endpoint | `Trust-Task` header |
|---|---|
| `GET /v1/website/files` | `spec/vtc/website/files/list/0.3` |
| `GET /v1/website/files/{path}` | **none** — file bytes out |
| `PUT /v1/website/files/{path}` | **none** — file bytes in |
| `DELETE /v1/website/files/{path}` | `spec/vtc/website/files/delete/0.1` |
| `POST /v1/website/deploy` | **none** — bundle bytes in |
| `GET /v1/website/generations` | `spec/vtc/website/generations/list/0.1` |
| `POST /v1/website/rollback/{gen}` | `spec/vtc/website/rollback/0.1` |

`DELETE` carries a path rather than a payload, so it is a Trust Task like any
other. The three byte-moving endpoints are not, and no canonical spec will ever
supersede them — there is no document shape to write.

Sending no header on the three exempt endpoints is correct. Sending a stale one
is harmless there (nothing checks it) but **fails on `DELETE`** with
`TrustTaskMismatch` (415): it previously accepted
`openvtc/vtc/website/files/show/1.0`, which labelled a delete as a read.

Losing the header requirement is **not** losing an authorization gate — every
endpoint above still requires an admin bearer token or admin session cookie.

### Path safety

Every request walks through the same safety chain before hitting
the filesystem:

```mermaid
flowchart TD
    req([GET /some/path])
    ctrl{NUL or<br/>control chars?}
    nfc{NFC-normalised?}
    hidden{Any segment<br/>starts with .?}
    block{"Extension in<br/>blocklist?<br/>(.cgi/.php/.exe)"}
    canon{Canonicalises<br/>within root_dir?}
    exec{"Exec bit set?<br/>(Unix only)"}
    serve[Serve file]
    rej_400[400 / 403 / 404]

    req --> ctrl
    ctrl -- yes --> rej_400
    ctrl -- no --> nfc
    nfc -- no --> rej_400
    nfc -- yes --> hidden
    hidden -- yes --> rej_400
    hidden -- no --> block
    block -- yes --> rej_400
    block -- no --> canon
    canon -- no --> rej_400
    canon -- yes --> exec
    exec -- yes --> rej_400
    exec -- no --> serve

    classDef bad fill:#ffebee,stroke:#c62828,color:#5a0303
    classDef good fill:#e8f5e9,stroke:#3e8e41,color:#1b3a1f
    class rej_400 bad
    class serve good
```

Bundle uploads run the same chain on every entry **before**
extraction. A bundle containing a single forbidden entry is rejected
in toto.

### CSP override

Default CSP: `default-src 'self'; script-src 'self'; object-src
'none'; base-uri 'self'`.

Operators relax it by dropping a `.vtc-website.toml` at the root:

```toml
# vtc-service/website.example.com/.vtc-website.toml
csp = "default-src 'self'; script-src 'self' 'unsafe-inline'; img-src 'self' data:"
```

The file is read on every request (no daemon restart needed). Empty
or missing file → default CSP applies.

### Default landing page

When `website.root_dir` is **unset**, the daemon serves a small
in-tree landing page (HTML/CSS/JS at `vtc-service/website-default/`)
that fetches `/v1/community/public-profile` + `/health` and renders them.
The moment an operator sets `root_dir`, the filesystem handler
takes over and the default is unreachable.

It is written for a visitor who has never heard of a VTC: the main
call to action is **Join this community**, which opens the member
portal's join page (`/members/?join`, see *Joining from the browser*
under [Member portal](#member-portal)). Beside it is **Member sign-in**
(`/members/`), and under both a link to
[openvtc.net](https://openvtc.net), which explains what a community is
and how to get a wallet. The page then outlines
what the community runs on — git repositories governed across GitHub,
Forgejo/Codeberg and Gitea, verifiable data rooms, access management,
membership credentials, cross-community recognition — and ends with
the service status. The operator console is linked, deliberately
quietly. An operator site replacing the default should keep a link to
`/members/`.

### Your own landing page, from a directory

To give the community its own landing page without rebuilding the
daemon or standing up a second host, point `website.landing_dir` at a
directory:

```sh
vtc website export /var/lib/community/landing   # the built-in page, to start from
```

```toml
[website]
landing_dir = "/var/lib/community/landing"
```

Restart once. From then on the daemon serves that directory at the
website mount (`/` by default) and re-reads it on every request, so an
edit shows on the next page load: no rebuild, no restart. Responses are
`Cache-Control: no-cache`. A directory request or an unknown path
serves `index.html`. Every path goes through the same safety chain as a
filesystem website (no hidden files, no escaping the directory through
`..` or a symlink, no executables). The default CSP still applies, so
keep scripts and styles in files rather than inline, as the built-in
page does.

A landing directory may share an origin with the console and API, which
a `root_dir` website may not. That's because nothing over the network
writes it: the `/v1/website/*` deploy and file tasks act only on
`root_dir`. It is as trusted as the host operator who placed it, the
same footing as a console served with `admin_ui.mode = "directory"`. For
the same reason the daemon refuses to start if the directory has no
readable `index.html`, or if it or its `index.html` is world-writable.
Setting both `landing_dir` and `root_dir` is refused.

Choose `root_dir` when administrators should publish the site from the
console or a bundle upload; it then needs its own host (see the routing
section below). Choose `landing_dir` when the page is yours to edit on
the server.

### Colour theme

The default landing page, the member portal and the operator console
each have a **Match system / Light / Dark** switcher — in the landing
page's top bar (`website-default/theme.js`), at the end of the portal's
and the console sign-in page's top bar, and in the console's account
menu. All three store the choice in `localStorage` under one key,
`vtc-admin-theme`, so on one origin a choice made on any of them holds
on the others, and open tabs follow it. *Match system* stores nothing
and follows `prefers-color-scheme`. The landing page applies a stored
choice from `<head>`, before first paint; without JavaScript its
switcher stays hidden and the page follows the system. An operator site
under `website.root_dir` can do the same by setting `data-theme="light"`
or `"dark"` on `<html>` over the shared `tokens.css`.

### Community theme, and the theme preview

The console's **Community profile** page has a **Theme** card: the
colours, fonts and corners the console and the member portal are drawn
with. Start from a built-in theme (Default, Forest, Ocean, Slate,
Sunset, High contrast) or **Upload .css**, edit it in place, and
**Download** it to keep or share. A theme is one stylesheet in the
*theme profile* of `vtc/community/theme/update/0.1`
([dtgwg-trust-tasks-tf#811](https://github.com/trustoverip/dtgwg-trust-tasks-tf/pull/811)):

- design tokens (`--brand`, `--bg`, `--radius-md`, …, see
  `admin-ui/src/styles/tokens.css`) on `:root`, `:root[data-theme=…]`
  or inside `@media (prefers-color-scheme: light|dark)`;
- on elements, only colours, gradients, borders (at most 4px wide,
  32px round), font family / weight / style, letter-spacing (±0.2em),
  text decoration and case;
- nothing that loads a file (`url()`, `@import`, `@font-face`), no
  `!important`, no escapes or `<`, and nothing that moves, sizes, hides,
  overlays or adds content.

The card checks the draft as you type and names the line, column and
profile item of the first thing outside it
(`admin-ui/src/lib/theme-profile.ts`; the cases it must agree on with
the community's own check are `theme-profile.vectors.json`).

**Preview console** and **Preview member portal** open that surface in
a new tab drawn with the draft, under a bar that says nothing there is
saved. The preview follows the draft live as you edit. In a preview
tab:

- the console sends **reads only** — a Trust Task document goes only
  when its task is a read (`show`, `list`, `get`, …), a plain request
  only when it is a `GET`; every other action is refused in the
  browser before it is sent, and the bar says *Nothing was changed*
  (`admin-ui/src/lib/theme-preview.ts`, default-deny);
- the console loads no third-party plugin, since a plugin could send a
  write past that guard;
- the member portal answers its own routes from a sample member, so an
  administrator who is not a member can preview it; the bar switches
  between the signed-in home and the sign-in page. Public reads (the
  community's name and logo) are real. Rooms never reach the member's
  wallet.

Leave the preview with **Exit preview**; the flag lives in that tab
only. Preview first asks the community to check the draft without
storing it (`dryRun`), so the preview draws exactly what **Save theme**
would store.

**Save theme** stores it for everyone (`vtc/community/theme/update/0.1`,
`vtc.surface.admin`, audited as `CommunityThemeUpdated` with the
stylesheet's SHA-256, never its text); **Remove theme** goes back to the
standard look. The theme lives in the `community` keyspace beside the
profile and branding, so it is backed up with them. Every page — the
console, the portal and its sign-in page — reads it with
`vtc/community/theme/show/0.1`, which answers an unidentified caller,
checks it again, and draws it; a stored theme the daemon's check now
refuses is answered as none.

**What a theme never reaches.** Approvals, confirmations, step-ups and
warnings are drawn in a shadow tree with the standard tokens and their
own ground (`admin-ui/src/components/Protected.tsx`), so no theme can
recolour, hide or restyle them: the confirm dialogs, the action-list and
break-glass banners, the attention strip, the step-up page, the whole
Actions, Join requests, Members and Repos pages, and in the portal the
wallet sign-in number and identity choice. While a theme is drawn, the
console's top bar says **Custom theme**, out of the theme's reach too.

### Community logo

The same page has a **Logo** card. **Choose image** takes a PNG, JPEG,
WebP or SVG; the console draws it as a PNG at most 512 pixels on the
longer side and shows it, and **Save logo** sends it
(`vtc/community/logo/update/0.1`, `vtc.surface.admin`). An SVG is turned
into a PNG in the browser first; the community never stores or serves
one.

The community re-encodes what arrives (dropping every metadata block
and anything after the image data), stores it in the `community`
keyspace and serves it itself at `GET /v1/community/logo`: public, with
`Content-Type` from a fixed list, `X-Content-Type-Options: nosniff`,
`Content-Security-Policy: default-src 'none'; sandbox`, an `ETag` from
its digest and `Cache-Control: public, no-cache` — the URL stays the
same across updates, so a cache revalidates each use. Any client can
read it with `vtc/community/logo/show/0.1`, which names its absolute
`https` URL (under `public_url`) and, on `includeData`, carries the
bytes. Each change is audited as `CommunityLogoUpdated` with the stored
digest, never the image, and one administrator may make 20 changes an
hour.

The public profile and the portal's `/v1/member/me` name it as `logo`
(`url`, `sha256`, `mediaType`, `width`, `height`), and every page — the
console, the portal, both sign-in pages and the default landing page —
draws it in place of the **Logo URL** field. That field stays as it is:
an address in the public profile for readers elsewhere. The pages are
served with `img-src 'self' data:`, so they draw a Logo URL only when it
is on the VTC's own origin, and the form says so under the field when it
is not. **Remove logo** goes back to the Logo URL, or to the standard
mark. Why it works this way:
[A community logo the VTC stores and serves](../05-design-notes/vtc-community-logo.md).

### Community DID as a QR code

The default landing page shows the community DID as a QR code beside
the community name, so a wallet (Keyring first) can add the community
by scanning it instead of retyping the DID. The daemon renders it:

```console
$ curl -s https://community.example/v1/community/did-qr.svg -o did-qr.svg
```

`GET /v1/community/did-qr.svg` is public and unauthenticated, like
`public-profile`, and it encodes the **bare DID** and nothing else: the
same string the page's Copy button copies, and the profile's
`communityDid`. A DID is already a URI (scheme `did`), so no `did://`
or app-specific wrapper is added; a phone's camera hands the scan to
whichever app registers the `did` scheme. It returns 404 until the
community profile is initialised. An operator site under
`website.root_dir` can show the same code with
`<img src="/v1/community/did-qr.svg" alt="QR code of the community DID">`.

A phone cannot scan its own screen, so on a device with a touch screen
the page also shows **Join in Keyring**: a link to the same bare DID
(`<a href="did:webvh:…">`). The phone hands the tap to the app that
registers the `did` scheme, and Keyring routes it exactly as it routes a
scan, into joining the community. It is labeled *Join* so a member
does not take it for sign-in, and the note under it points members to
**Member sign-in**. The page sets the link only for a value of the form
`did:<method>:…`, and shows it as soon as the profile names the DID,
even if the code fails to load. A touch screen is any
coarse pointer (`any-pointer: coarse`), so an iPad with a keyboard or
trackpad counts, as does an iPad presenting itself as a Mac
(`maxTouchPoints`). Where touch is the only input (a phone, or a tablet
on its own), the link comes first and the code starts folded behind
"Show the code for another device". Without such an app installed, the
tap does nothing (Android) or reports an invalid address (iOS), so the
Copy button stays beside it. An operator site can offer the same link
with the DID from `public-profile`'s `communityDid`.

### Transport connectivity

`GET /v1/community/public-profile` (public, unauthenticated) carries a
`transports` array, and the default landing page renders it as a
**Transports** row. Anyone can use it to check how to reach the
community and whether each route currently answers:

```console
$ curl -s https://community.example/v1/community/public-profile | jq .transports
[
  { "protocol": "tsp",     "advertised": true,  "serviceable": true,
    "endpoint": "did:webvh:QmTS3…:mediator" },
  { "protocol": "didcomm", "advertised": false, "serviceable": true },
  { "protocol": "rest",    "advertised": true,  "serviceable": true,
    "endpoint": "https://community.example" }
]
```

Each transport carries **two** facts, and they mean different things:

| Field | Question it answers |
|---|---|
| `advertised` | Does the community's DID document offer this transport, so a resolving client will find it? |
| `serviceable` | Can this VTC answer on it *right now* — protocol compiled in, and the mediator connection live? |

A transport is genuinely reachable only when **both** are true. The
interesting combinations:

- `advertised: true, serviceable: false` — clients will choose this
  transport and get nothing. This is the state that silently broke a
  live deployment; the daemon also refuses to start if *no* advertised
  transport is serviceable (see `vtc status`).
- `advertised: false, serviceable: true` — the binary supports it but
  the DID document has not caught up. Normal mid-rollout; nothing
  routes to it yet.
- An **empty** array means the community's own DID could not be
  resolved, so the answer is *unknown* — not "offers nothing".

Because it is a plain unauthenticated GET, it works from a browser,
from `curl`, and from a monitoring check. Note the endpoint — not the
page — is the durable surface: an operator who replaces the website
with their own keeps the endpoint and can render it however they like.

> **The DID document stays authoritative.** This field is a *view* of
> it, resolved at request time, published so connectivity can be
> validated without resolving the DID by hand. A client selecting a
> transport must still match on the document's service `type`. If the
> two ever disagree, the document wins.

Deliberately **not** published here: build feature flags, version
strings, and the operator-facing remediation text. Those stay in
`vtc status` and the daemon log. Everything in `transports` is either
already public in the DID document or discoverable by attempting the
transport.

## Admin UX

```mermaid
graph LR
    src[vtc-service/admin-ui/<br/>React + TS + Vite source]
    dist["$OUT_DIR/admin-ui-dist/<br/>index.html · hashed JS · hashed CSS · IBM Plex Sans & Mono fonts"]
    binary[vtc binary]
    routes["/admin/* handler"]
    info["/admin/build-info.json"]

    src -- "build.rs runs<br/>npm run build --outDir $OUT_DIR" --> dist
    dist -- "include_dir!<br/>at compile time" --> binary
    binary --> routes
    binary --> info
```

The admin SPA source is **in-tree** (Phase 5 D1, refined after the
initial Phase-5 deviation note in `docs/05-design-notes/vtc-mvp.md`
§12.2): React + TypeScript + Vite source under
`vtc-service/admin-ui/`, with `build.rs` invoking
`npm install && npm run build` to produce a bundle which
`include_dir!` bakes into the binary. The end-to-end source-to-
binary path stays a single `cargo build`; operators on air-gapped
hosts opt out of the npm step with `VTC_SKIP_ADMIN_UI_BUILD=1` and
ship a pre-built `admin-ui/dist/` instead, which `build.rs` reads
and bakes.

The bundle lands under `$OUT_DIR`, **not** `admin-ui/dist`, and the
build script writes nothing into the source tree. That is load-
bearing rather than tidiness: `include_dir!` expands to one
`include_bytes!` per file, so all 312 baked files are compile
inputs of the lib. While the script regenerated them in-tree — and
`npm install` refreshed `package-lock.json`, one of the script's own
`rerun-if-changed` inputs — `cargo build -p vtc-service` was never a
no-op, and every local build, test, clippy run and rust-analyzer
check-on-save recompiled the crate from scratch (#1243). CI guards
it with a "vtc-service rebuild is a no-op" step, since a cold-cache
CI run cannot notice the problem on its own.

Why in-tree React rather than the original "plain HTML/CSS/JS
placeholder":

- **Plugin API** (in-tree React + framework-agnostic custom
  elements for third-party plugins, see
  `docs/03-vtc/admin-ui-plugins.md`) outgrew the placeholder.
- **Design language**
  (`docs/05-design-notes/admin-ui-design-language.md`) needed a
  component model the placeholder couldn't carry — toasts,
  modals, sortable tables, a session-expiry redirect.

### What the console shows at a glance

The console is framed by a top bar and a grouped sidebar. The top bar carries
the community's mark and name (from its public profile), an "Operator console"
pill, **Jump to… ⌘K** (below), the live indicator and an account menu holding
**My passkeys**, **Signing keys**, the colour theme and **Sign out**. The
sidebar groups the screens under **Overview** (Dashboard, Actions, Audit
trail), **Membership** (Join requests, Members, Invitations, Vetting,
Relationships), **Governance** (Policies, Roles, Access control, Sessions) and
**Community** (Profile, Recognition, Data rooms, Repos), with third-party
plugins that name no group under **More**
([`admin-ui-plugins.md`](admin-ui-plugins.md)). **Policies** is the screen
once labelled Ceremonies, and **Profile** the one labelled Community profile;
their routes, `/admin/ceremonies` and `/admin/profile`, are unchanged. The
look itself — tokens, type, components — is described in
[`admin-ui-design-language.md`](../05-design-notes/admin-ui-design-language.md).

Navigation follows the viewer's capabilities: a screen the viewer cannot use is
not listed, and nor is a group with nothing in it. Two entries carry a count
bubble while something waits:

- **Actions** — actions waiting for your decision (`vtc/admin/actions/list`
  `counts.waitingForMe`), with a notice in the attention strip after sign-in
  (dismissible for the session) and the count in the tab title. This includes the **queues** (`admin-access.md` §3.2a): break-glass
  ratifications (Ratify / Revoke), join requests referred for review (Approve
  / Reject) and withdrawn vetting statements a membership rests on (Keep
  member / Start removal). A queue item has no threshold and no expiry, and
  closes however its record is decided.
- **Join requests** — join requests awaiting an administrator's decision,
  for a viewer holding `vtc.join.decide`. Hidden at zero. Each is also a queue
  item in **Actions**; deciding it in either place closes it in both.

Both are fetched at sign-in, whenever the tab regains focus or becomes
visible, whenever the live channel says they moved (below), and on a poll —
every 60 s while the console is offline, every 5 minutes while it is live.

The dashboard reads "what needs me", then health. Under a greeting, with
**Invite a member** for a viewer holding `vtc.invitations.manage`, a row of
tiles counts **Members** (current members, for `vtc.members.manage`), **Join
requests** (the badge's pending count, for `vtc.join.decide`), **Awaiting a
vetting decision**, actions **Waiting for you** and **Withdrawn statements**,
each linking to its screen; a tile whose screen the viewer cannot use is hidden
and its count never read. Below them, **Waiting for you** lists the first five
actions from the same signed read as the Actions screen — each summary shown
only once the console has re-derived and checked it, a refused one saying so —
and **Service health** gives one row each to the daemon, the VTA, the mediator,
the trust registry, this browser's signing key, the build and hidden-vetting
support. The transport advertisement and the community's identifiers follow.

Each count is **one read**. `vtc/members/list/0.2` and
`vtc/join-requests/list/0.2` apply their filter (role, status) before paging,
so the cursor walks only matching rows and a page is never empty while a match
lies further on, and they fill `totalEstimate` with the exact number of
matches. Exact is cheap at a community's size: the page is already cut from
the whole keyspace held in memory. So the console asks for `limit: 1` and reads
the total. The **Join requests** page shows the same total for its status
filter, and the dashboard's **Awaiting a vetting decision** tile reads the
total pending from it and checks the first 50.

Every page size the console sends a signed listing is held to that listing's
specification maximum: `admin-ui/src/lib/list-limits.json` pins the maxima,
`vtc-service`'s `console_list_limits` test compares them to the generated
schemas, the console's `list-limits.test.ts` census checks every call site,
and the signer refuses an over-limit page before signing. A page size over
the maximum is refused by the VTC as `malformedRequest`; that is how the
admission-criteria page read nothing until #1921.

### Jump to anything: the command palette

**⌘K** (Ctrl+K off Apple platforms), or **Jump to…** in the top bar, opens
a palette. Type to filter every screen the viewer can see — the built-in
ones and any plugin registered with `registerPlugin`, whether or not it
names a nav `group` — and a short list of actions: review the actions
waiting for you, add or invite a member, decide join requests, add an
access-control entry, invite an administrator, renew this browser's
signing key, switch the theme, reload plugins and sign out. An action is
offered only when the screen it needs is visible, as in the nav; the VTC
still decides every operation. Whatever is typed is also offered as a
member search, and a DID opens that member.

Up and Down move, Enter opens, Escape (or a click outside) closes and
returns focus to where it was. It is a modal dialog with focus held on
its search field, announced as a combobox over a grouped list of
results. Actions that navigate use query strings the screens accept on
their existing routes — `/members?q=…`, `/members?add=1`,
`/acl?add=1`, `/acl?invite=1`, `/actions?tab=waitingForMe` — each applied
once and then dropped from the URL.

### Live updates, and polling as the fallback

A signed-in console holds **one live channel** per session:
`vtc/admin/events/subscribe` — at the newest version the VTC lists in
`trust-task-discovery` (**0.4**, 0.3, 0.2, else 0.1) — sent as a signed document to the ordinary
`POST /v1/trust-tasks` with `Accept: text/event-stream, application/json;q=0.5`
and answered as a **streamed response** (HTTPS binding 0.3 §2.1): `200
text/event-stream`, whose first event is the signed `#response` and whose later
events are `vtc/admin/events/event` **hints** of the same version. There is no
other route — no `GET`, no WebSocket — and nothing about the door changes for
any other task. The VTC serves all four versions; 0.2 adds the `rooms` topic,
0.3 the `directory` and `groups` topics and 0.4 the `communityRooms` topic, and
nothing else, so an older console (or `cnm actions watch`) is unchanged.

**A hint is never data.** It names a topic, when it changed, and for the three
badge topics the viewer's count:

| Topic | Re-reads | `count` | Who hears it |
|---|---|---|---|
| `actions` | the Actions page and its badge | `waitingForMe` | every administrator |
| `acknowledgements` | the operator-write banner (the badge read) | open acknowledge items owed | every administrator |
| `joinRequests` | the Join requests page, badge and tile | pending requests — the list's own `totalEstimate` | every administrator |
| `members` | the Members page and tile | — | every administrator |
| `singleAdminMode` | the single-administrator banner | — | every administrator |
| `config` | the configuration and profile screens | — | holders of `vtc.config.admin` |
| `rooms` (0.2) | the Data rooms page (its Rooms, Usage, Storage and Community rooms tabs) and a room's page | — | holders of `vtc.rooms.admin` |
| `directory` (0.3) | the Directory pages, and the member list and member page, which show each member's card | — | holders of `vtc.directory.admin` or `vtc.directory.notes` |
| `groups` (0.3) | the Groups page and a group's page | — | holders of `vtc.groups.manage`; a manager of one group hears only about that group |
| `communityRooms` (0.4) | the Community rooms tab, a community room's page and its members | — | holders of `vtc.rooms.manage` (`vtc.rooms.admin` alone does not qualify) |

`directory` is hinted when a field, a card or a value, an external card or an
administrators' note is written or removed, at most once every ten seconds, so
one member editing their card does not read as a rhythm. `groups` is hinted
when a group, a membership, a join request or a manager's appointment changes —
only for the groups the administrator may manage: the VTC digests each group
they manage, with its members, requests and managers, and hints when that
moves. Neither hint names an entry, a group or a member.

`rooms` is hinted when a room is registered (or removed), when a room's
lifecycle state changes — which happens with the clock, so the VTC wakes the
stream at the moment a room is due to lapse, go dormant or become reclaimable —
when a room's usage or a storage config's held bytes crosses 80, 95 or 100 % of
its limit or capacity in either direction, and when a storage config is
created, changed or changes state. Holdings moving inside a band, or a live
room renewing, send nothing: the VTC digests exactly those facts, as the rooms
reads report them, and hints only when the digest moves. The pages also poll
(60 s, 5 min while the stream carries `rooms`), so a 0.1 VTC or an
administrator without the topic still sees changes.

`communityRooms` is the rooms the community itself **owns**
([`community-rooms.md`](community-rooms.md)), as their owner sees them — a
separate topic from `rooms` because it is a separate authority over a separate
view: `rooms` is the host's (storage, limits, lifecycle) for
`vtc.rooms.admin`, `communityRooms` the owner's (details and who is admitted)
for `vtc.rooms.manage`. It is hinted when anything
`vtc/rooms/community/list`, `get` or `members/list` would show changes: a
community room created, or its label, description or tags changed; an
admission offered, withdrawn, accepted or renewed; a removal owed (including
one owed because a member left the community), retried, settled or failed;
the room's profile write going `pending` or `written`; and the renewal of the
community's own authority over the room. The VTC digests what those reads show
and hints only when the digest moves, so a host-side change the owner's reads
do not show — holdings moving on an upload — sends nothing; one they do show,
such as the embedded room's lifecycle, does. The hint names no room, member,
DID, offer or credential. The Community rooms pages poll at 60 s, and at 5 min
while the stream carries `communityRooms`; before 0.4 they poll at 60 s
whatever the stream carries.

The console reacts to a hint only by invalidating the react-query keys of that
topic's own signed read, so authorization stays on every read: a hint can
neither leak a record nor grant one, and a forged hint costs one unnecessary
request. A hint never carries a record, a record id or a DID — the community's
integration tests assert the shape of every one it sends. Within a count topic,
a change the viewer's read would not show them sends no hint (the VTC compares
a digest of what that read shows). Who hears a topic is decided by exactly the
check its read makes — one table in the VTC (`admin_events::read_capability`)
that the read handlers gate on too — so whoever the community would answer on
the read gets its hints, and nobody else.

**Live or offline.** The top bar shows **Live** only while bytes are arriving —
an event, or the heartbeat comment the VTC sends at least every
`heartbeatSeconds` (25 by default). Silence for twice that, an ended stream or
any failure shows **Polling** at once, re-reads every topic, and the badge and
tile polls go back to 60 s. The console re-subscribes with a **freshly signed**
document carrying `since` (the last resume token it saw), backing off
exponentially with jitter (1 s doubling to 60 s, any `retry:` the stream sent
as the floor). `resumed: true` means the VTC replayed a hint for every topic
that changed while it was away; `resumed: false` — an unknown, expired or
another caller's token, or a VTC that restarted — means the console re-reads
everything, and is never an error. A refusal that will not change this session
(`streamUnavailable`, `notAdministrator`, `permissionDenied`, `unsupportedType`)
leaves it polling; `tooManyStreams` backs off and tries again.

**What the VTC holds to.** A refusal is the ordinary JSON `trust-task-error`
and never opens a stream; once the `#response` is written nothing but hints
and heartbeats follow, and the stream simply ends (no reason, no error) when:
the client goes; the service stops; the authority it was opened on lapses — the
signer's ACL entry, the console key's delegation, or the document's own
`expiresAt`; an hour passes; a write stalls for twice the heartbeat; or the
viewer's readable topics shrink (re-checked on every ACL change, before every
hint, and at least once a heartbeat). Each end costs one freshly signed
subscribe, which re-authorizes everything. A subscribe is accepted only inside
a five-minute `issuedAt` window, and a replayed one opens nothing (`204`).
`Last-Event-ID` is only a cross-check: one that disagrees with `since` is
`malformedRequest`. Hints are coalesced to at most one per topic per second.

Limits: **5** concurrent streams per administrator (each console key counts
against the administrator it acts for — several tabs or devices) and **256**
in all; past either, `tooManyStreams` (retryable). Resumption history is kept
in memory for 10 minutes or 4096 changes, whichever is shorter.

Proxies in front of the VTC must not buffer `text/event-stream` responses (the
VTC sends `X-Accel-Buffering: no` for nginx) and must allow an idle read of at
least twice the heartbeat. `cnm actions watch` prints the same hints on a
terminal.

Operators wanting a different UX serve their own console from a
directory (below). The console cannot be hosted on another origin: it
reads the `__Host-csrf` cookie, calls the API by relative URL, and passkeys
are bound to the VTC's own origin. The former `admin_ui.mode =
"external"` and `external_origin`, which never served anything, are
refused at config load.

### Customising the console (`admin_ui.mode = "directory"`)

To change the console's look and feel without rebuilding the daemon,
serve it from a directory instead of from the binary:

```sh
vtc admin-ui export /var/lib/community/console   # the built-in console, as a starting point
# edit it there, then in config.toml:
#   [admin_ui]
#   mode = "directory"
#   dir  = "/var/lib/community/console"
# and restart the daemon
```

The daemon serves that directory at `/admin/*` exactly as it serves the
built-in console: `index.html` is the shell, extensionless paths fall
back to it (client-side routing), and `/assets/*` is cached for five
minutes. Files are read on every request, so an edit shows on the next
page load with no restart. Every path goes through the website's
[path-safety chain](#path-safety): hidden files, symlinks out of the
directory and files with the executable bit are never served.

Two ways to customise:

- **Restyle.** Add a stylesheet to the directory and link it from
  `index.html` (`<link rel="stylesheet" href="/admin/theme.css">`)
  after the bundled one. The bundled CSS is minified; override it
  rather than editing it.
- **Rebuild.** Change the source under `vtc-service/admin-ui/`, run
  `npm run build`, and point `admin_ui.dir` at the output. The build
  emits asset URLs under `/admin/`, so keep the default
  `routing.admin_ui.mount`.

The directory is a snapshot of the console it was exported from. Upgrading
the daemon does not touch it, so a console exported before an upgrade keeps
its old look and screens (for example, the layout before the top bar, grouped
sidebar and IBM Plex type) until you export again and re-apply your changes.
The same holds for a member portal served from `admin_ui.members_dir`.

The console's [security headers](#path-safety) still apply: the CSP
allows scripts only from the console's own origin, so a customised
console cannot load scripts from a CDN or run inline ones. Styles,
fonts and images may be inline or local.

**Whoever can write this directory can act as every administrator.**
The console's scripts run in the administrator's session and sign with
their console key, so treat the directory like the binary: owned by
the operator, not writable by the daemon's user if that can be
avoided. The daemon refuses to start if the directory has no
`index.html`, or if it or `index.html` is world-writable; it never
falls back to the built-in console. `admin_ui.dir` is host
configuration only — `config/patch` cannot set it.

The `AdminUiServed` audit row records `mode = "directory"` and the
SHA-256 of `index.html` **as it was at start-up**;
`/admin/build-info.json` reports the directory as it is now. If the two
differ, the console was edited after the daemon started.

The member portal (`/members/*`) is customised the same way, independently
of the console: `vtc admin-ui export --members <dir>`, then
`admin_ui.members_dir = "<dir>"`. It gets the same serving rules and the same
start-up checks, for the same reason: the portal's scripts run in members'
sessions. Its build emits asset URLs under `/members/`.

### `/admin/build-info.json`

Unauthenticated. Returns:

```json
{
  "version": "0.6.0",
  "indexSha256": "<sha256 of index.html>",
  "fileCount": 4,
  "mode": "embedded"
}
```

The `indexSha256` matches the `AdminUiServed` audit envelope emitted
exactly once at boot — operators who suspect compromise can pin the
running build against the audit record.

### Cookie session vs bearer

```mermaid
graph LR
    cli[cnm-cli] -->|Authorization: Bearer| api["/v1/*"]
    dc[DIDComm bridge] -->|authcrypt| api
    spa[Admin SPA<br/>browser] -->|Cookie: __Host-vtc_admin_session<br/>+ X-CSRF-Token| api
```

Three concurrent auth paths:

- **Bearer JWT** — `Authorization: Bearer <jwt>`. Used by
  `cnm-cli`, DIDComm bridges, programmatic clients.
- **Cookie session** — `Cookie: __Host-vtc_admin_session=<jwt>`. Used by
  the admin SPA. Scoped `Path=/` (the API lives at `/v1`, not under
  `/admin`, so the SPA→API call needs the cookie there — an earlier
  `Path=/admin` design was reverted). HttpOnly keeps JS from reading
  it on any path; Secure + SameSite=Strict prevent cross-site sends.
  **Path mode does not isolate a deployed website on `/` from this
  cookie** — same-origin website JS can still `fetch('/v1/...',
  {credentials})` and ride it. The posture that *does* isolate is a
  dedicated website host (see [Routing modes](#routing-modes)); a
  filesystem website now requires one.
- **CSRF double-submit** — `__Host-csrf=<random>` cookie (JS-readable) +
  `X-CSRF-Token` header. Required on every mutating call from the
  cookie session. Bearer-only callers don't carry CSRF — a bearer the
  extractor reads, that is: a malformed `Authorization` header leaves the
  request authenticating by its cookie, and is gated like one. The cookie
  refresh and sign-out routes (`/v1/auth/refresh`, `/v1/auth/sign-out` and
  the portal's `/v1/member/auth/refresh`, `/v1/member/sign-out`) read their
  cookie whatever else the request carries, so a bearer never exempts them.

Both flow through the same `AuthClaims` extractor in `vti-common`,
which tries bearer first then falls back to cookie. Bearer wins
when both are present.

The console's cookies, and the portal's CSRF cookie, carry the
[`__Host-` prefix](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis#section-4.1.3.2):
a browser accepts them only `Secure`, `Path=/` and without a `Domain`, so a
sibling subdomain can neither plant nor overwrite them. The names before the
prefix (`vtc_admin_session`, `vtc_admin_refresh`, `csrf`, `vtc_member_csrf`)
are still read for one release, so an upgrade signs nobody out; a refresh or
sign-out expires them. The portal's session and refresh cookies keep their
names: they are scoped to `Path=/v1/member`, which `__Host-` does not allow.

### HTTPS and HSTS

When `public_url` is `https`, every response carries
`Strict-Transport-Security: max-age=63072000; includeSubDomains`. The daemon
decides from `public_url`, not from the request: behind a TLS-terminating
proxy the request it receives is plain HTTP and names no scheme. With an
`http` (or no) `public_url` it sends none, so a local deployment leaves no
upgrade state in a browser.

### Admin login

The console's login page (`/admin/`) wears the community's sign-in look —
the member portal's top bar, card and footer, with "Not an operator? Go to
the member portal" and a "Back to <community>" link home — and offers, in
order:

1. **Sign in with your wallet** — the trigger-link key grant described under
   *Member portal* below, asking for the console's session (see *Wallet
   sign-in to the console*).
2. **Passkey.**
3. **Using an older wallet?** (deprecated) — the two SIOPv2 buttons, "Sign in
   with this browser's wallet" and "Sign in as a VTA identity", unchanged.

Every one of them ends in the same console session: audience `VTC`, the
`sessions` keyspace, the `vtc_admin_session` + `csrf` + refresh cookies, and
the same lifetimes and CSRF, for a DID whose ACL entry holds an
administrative role.

#### Wallet sign-in to the console

The page sends the same `auth/oob/request` the portal does, with one
VTC-namespaced extension:

```json
{ "purpose": "login", "mode": "scan",
  "ext": { "org.openvtc.session": { "audience": "admin" } } }
```

`purpose` stays `login` — `auth/oob/0.1`'s purpose is a closed enum and both
are logins. The VTC fixes the audience on the request when it is opened,
echoes it in the request's response (the page refuses to show a code if a VTC
ignored it), and repeats it under the same `ext` member in the signed step 1
and step 2 responses, so a wallet can say "operator console" and the grant's
`contextDigest` — the digest of the signed step 2 — covers it. An approval
given for the portal cannot be redeemed as a console session, or the other
way round: the grant names one request, its digest covers that request's
audience, and `redeem` issues only the session the record says, after
checking it is the one signed into step 1.

The console's gate is the ACL role, read now, by the same check passkey login
makes, and it is decided only **after the person approves**. A DID that is a
member but not an administrator passes `prove` like any member and is shown
step 2 — the requester, its location and the `sameNetwork` signal — before it
decides. If it declines, or never answers, the console sees only a plain
decline or an expiry. If it approves, `respond` (or `redeem`, if the entry
changed in between) declines the request, and `redeem/0.7` answers
`{ "state": "declined", "reason": "notAdministrator" }`, which the console shows as **"This
identity is not an administrator of this community."** No session of either
kind is issued, and the request is spent. Refusing at `prove` instead would
let anyone who relays a console sign-in code to a chosen person learn that
they are a member but not an administrator, without their approval
(VTI-OPS-035, `auth/oob/redeem/0.7` service item 3b). A page still on
`redeem/0.2` gets the reason in `details.reason`, which 0.2 does not declare:
the divergence recorded in the specification's Appendix F until 0.2 is
retired. The wallet's own
`notAuthorized` answers never carry a reason. A DID the community does not know at all is refused before
anything is resolved, as on the portal. Each step is audited as
`AdminWalletSignIn`.

A request without the extension, or with `"audience": "member"`, is a portal
sign-in exactly as before, and its responses carry no extension. The console
is served from the portal's origin (`/admin/` beside `/members/`), which is
what the wallet compares with the `SignInPortal` service; its HTML is served
with the same `no-referrer`, `no-store` and CSP as the portal's.

The SIOPv2 path is two calls, both on canonical Trust Tasks:

1. `POST /v1/auth/` (`spec/auth/authenticate/0.3`) — the DIDComm-packed or
   SIOP challenge response, returning `{ session, tokens }` with a bearer
   access token.
2. `spec/vtc/auth/admin-session/0.2`, a signed document on
   `POST /v1/trust-tasks` — post that access token back; the daemon validates
   it (signature, VTC audience, expiry), checks the document is **signed by
   the token's subject** (or by a console key that subject enrolled), and
   answers with `Set-Cookie` headers carrying the session JWT + CSRF token. The
   console has the wallet sign it as the identity that just signed in, or
   signs with this browser's console key when the wallet cannot. No privilege
   escalation: the caller already held a token it could have used as a bearer,
   so this only mirrors it into the cookie the browser SPA expects — and a
   token alone, without the subject's key, no longer does even that. The
   document also names a fresh browser key (`ext["org.openvtc"].sessionKey`)
   that the daemon binds to the session; the console signs `auth/whoami/0.1`
   with it, as it does with the key every other console sign-in binds. The
   bearer route `POST /v1/auth/admin-session` was removed (#1641): the task
   declares a proof REQUIRED. A wallet that cannot sign Trust Tasks, in a
   browser holding no signing key for that identity, cannot finish this
   sign-in; use the wallet sign-in above or a passkey.

Passkey login is a single call — `POST /v1/auth/passkey-login/finish` mints
the same cookie pair directly.

There was a one-shot `POST /v1/auth/admin-login` that fused step 1 and step 2;
it was removed in #710. It ran exactly the same mint as `POST /v1/auth/` and
differed only by appending the cookies, so it was a second way to
authenticate for no wire-visible gain.

### Signing keys — what the console signs with

Every admin verb is served as a **signed Trust Task document** at
`POST /v1/trust-tasks`; the bearer twins are gone (#1641, #1808). A document
carries its own authentication: the daemon verifies its `eddsa-jcs-2022`
proof, binds the proof to the document's `issuer`, requires the community as
`recipient`, bounds its age and records its `id` against replay — none of
which a cookie can supply. The console therefore needs a key before it can do
anything for an administrator.

**First sign-in on a browser.** After sign-in (passkey or VTA wallet), the console checks
whether this browser holds a key the community accepts (one signed
`auth/signing-key/list/0.1`). If it does not — a new browser, a first install,
a key that expired or was revoked, or a community restored from backup, which
drops every delegation by design — the operator sees **Set up signing**
instead of the dashboard: name the browser, approve in your wallet or confirm
with your passkey, done.
Nothing in the console signs until that has happened, so an unenrolled key
never spends the anonymous rate-limit budget that its enrolment needs. If a
signed document is later refused outright, the console checks again and
returns to that page when the key has stopped being accepted.

- **What it is.** A non-extractable WebCrypto Ed25519 key, generated in the
  browser and kept in that profile's IndexedDB as a `CryptoKey` — never as
  bytes, and not readable by script in the origin. Its public half becomes a
  `did:key:z6Mk…`.
- **What it authorises.** Nothing on its own. The daemon records a
  *delegation* — "this key may act as that admin DID" — and authority stays
  the admin's ACL row, read afresh each time a document executes. Revoking
  the row, or the key, stops it.
- **Enrolling one** needs proof that you control your identity, so a stolen
  session cannot leave a signing key behind (the key signs with no gesture
  at use time). Either:
  - **your VTA wallet** — signed in with the VTA browser wallet, you approve
    once in the wallet and your VTA signs the enrolment's terms as your
    identity (`auth/signing-key/authorize/0.1`, carried in
    `auth/signing-key/enroll/0.2`). No passkey is needed, and this is the
    default for a wallet sign-in; or
  - **a passkey** — a live gesture bound to this one enrolment (the same
    step-up `acl/grant` uses). The default for a passkey sign-in.
- **Per browser, not per operator.** Each profile, machine and private
  window enrols its own, listed and individually revocable, exactly as
  passkeys are. The key is per **origin**: `https://vtc.example` and
  `https://vtc.example:8443` — or `localhost` and `127.0.0.1` — hold
  different keys, so reach the console at one address.
- **Always a fresh key.** The daemon never enrols a key twice: a revoked
  key is tombstoned, and an *expired* delegation still answers
  `alreadyEnrolled`. So every enrolment — first setup, re-setup and renewal —
  generates a new key, stores it only once the daemon has accepted it, and
  then revokes the key it replaced.
- **Lifetime.** A delegation lasts at most 30 days. Five days before it ends
  the console puts a renewal reminder in the attention strip; renewing is one
  passkey confirmation on the Signing keys screen.
- **Durability.** The key survives signing out and restarting the browser,
  the OS or the VTC. It ends when the browser deletes the origin's storage:
  clearing site data, a private window closing, eviction under disk pressure
  (the console asks for persistent storage to avoid this), or Safari's
  seven-day limit on storage for sites not visited. Losing it costs one
  re-setup, not access.
- **Required.** A browser without WebCrypto Ed25519 (below Chrome 137 /
  Firefox 130 / Safari 17) cannot administer the community; the console
  says so at sign-in.
- **At most five active per administrator.** Each lost browser leaves its
  delegation live until it expires, so an operator who loses browser storage
  repeatedly can reach the cap. Setup then lists your active keys (only after
  your wallet or passkey has been accepted), least recently used first; pick
  one to **replace** and confirm once more — it is revoked in the same step
  the new key is enrolled (`replaces`). No working browser is needed.

Design note: `docs/05-design-notes/vtc-console-signing.md`.

### The attention strip, and what it never hides

What the operator must know sits in one **attention strip** above every console
page, most severe first, with the rest folded behind **Show N more**. Three
conditions put an item there that is always shown, has no dismiss button and
goes away only when the condition does. All three are read from the same signed
`vtc/admin/actions/list` the Actions badge makes (`ext["org.openvtc"]`), so
they cost no request of their own:

- **An offline change waits for your acknowledgement** (`Critical`) — the
  operator wrote the ACL with the daemon stopped; it clears when you
  acknowledge the item in **Actions** (VTI-VTC-023).
- **A reduction of your authority is cooling off** (`Critical`) — another
  administrator asked to remove or narrow you with nobody else to approve; it
  names who and when it lands, and clears when it lands or is cancelled
  (VTI-APV-019).
- **SINGLE ADMIN MODE** — the host runs the community in
  single-administrator mode; shown to every administrator for as long as it is
  on, with a dashboard tile (VTI-APV-022).

A self-granted break-glass right awaiting ratification is pinned in the same
way. What each means, and what to do, is in
[`admin-access.md`](admin-access.md) §2.1a, §3.4 and §3.5.

## Member portal

`/members/` is where a community's **members** sign in. It is a
separate application from the operator console, not the console with
fewer menus, and the separation is enforced by the daemon rather than
by what the page chooses to show:

| | Console (`/admin/`) | Member portal (`/members/`) |
|---|---|---|
| Who may sign in | An administrator (any administrative role) | An **active member** |
| Sign-in methods | Passkey, wallet (SIOPv2), VTA identity | Wallet sign-in by trigger link (`auth/oob/*`, the default), a portal passkey, or — deprecated — SIOPv2 issued by the member's VTA |
| Token audience | `VTC` | `VTC-member` |
| Session store | `sessions` | `member_sessions` |
| Passkey store | `passkey` | `member_passkeys` |
| Cookies | `vtc_admin_session`, `vtc_admin_refresh` (`Path=/`), `csrf` | `vtc_member_session`, `vtc_member_refresh` (`Path=/v1/member`), `vtc_member_csrf` |
| Bundle | console shell + plugins | its own; loads no console code |

The portal's top bar carries the same colour-theme switcher as the
console and the landing page, sharing their stored choice (*Colour
theme*, above); it is a small dependency-free component, not console
code.

**Active member** means a live ACL entry — not expired, not suspended,
not an `application` entry — and a member record that has not been
removed. It is checked at the challenge (a non-member gets an unusable
challenge that looks like any other, VTI-SES-006/007), at
authentication, at every refresh and on **every request**: a member
removed or suspended mid-session is refused on their next call
(VTI-SES-020–022). An administrator with no member record cannot sign
in here — the bootstrap administrator is the usual case; its wallet
sign-in is declined `notAuthorized`, and the service log says
`wallet sign-in declined … reason="not an active member"`. Make its
entry a membership (**Make this a membership** on **Access control**,
or under *Access without a membership* on **Members**;
`vtc/members/make-membership/0.1`, see
[community-lifecycle.md](community-lifecycle.md#admitting-a-member-directly)).
An administrator who is also a member can sign in, and gets a member
session that the console refuses.

**Why the token classes cannot cross.** Every console route validates
`aud = VTC`, so a portal token is refused there exactly as a VTA token
is. Portal sessions live in their own keyspace, so a portal refresh
token presented at `/v1/auth/refresh` is simply not found — which
matters most for a member who is also an administrator, whose console
backend would otherwise accept the subject. Portal passkeys live in
their own keyspace too, so one can never open a console session or
answer a step-up.

**Signing in with your wallet** (the default, first option). The page
shows a sign-in code as soon as it loads, with no click: a QR code that
is also a link, so a wallet on the same device can be clicked instead of
scanned. Its text is a **trigger
link** (VTI spec §7a, flow `/vti/flow/sign-in/0.1`):

```
https://link.trustoverip.org/t#_from=<VTC DID>&_id=<requestId>&_exp=<claim deadline>&_type=/vti/flow/sign-in/0.1
```

The link host is `admin_ui.sign_in_link_host` (default
`link.trustoverip.org`), and must not be on the portal's own domain —
a universal link tapped on a page of the same domain opens in the
browser, not the wallet (VTI-LNK-084). `GET /v1/member/sign-in/config`
hands the page the DID, host and flow, and refuses with the fix when
the host breaks those rules.

The exchange is the **key grant** of `auth/oob/*`, every step a signed
Trust Task document on `POST /v1/trust-tasks`.

**Which versions.** The browser's tasks are `request/0.2`, `redeem/0.7`
and `cancel/0.1`; `redeem/0.2` is still served for pages loaded before the
move. Under 0.7 "not yet" is a `trust-task-next-step/0.1` asking the page to
poll again, and a declined or cancelled request is a response, not an
error. The wallet's come in two exchanges, which differ in how
the VTC signs step 1 and step 2:

| Exchange | Wallet sends | Step 1 and step 2 signed | Served at |
|---|---|---|---|
| Operational | `claim/0.4`, `prove/0.6` (carrying `identify/0.2`), `respond/0.4` (carrying `grant/0.4`) | for `authentication`, addressed to the wallet's lock key `K_a`, by the community's `operational` key (level 2 or 3) or its one key (level 1) | every key assurance level |
| Attested | `claim/0.2`, `prove/0.3` (carrying `identify/0.1`), `respond/0.3` (carrying `grant/0.3`) | for `assertionMethod` by the community's one key | level 1 only |

A community at key assurance level 2 or 3 holds no `attestation` key in
the service process, and VTI-KEY-087 forbids it to serve a version whose
specification requires those responses under `assertionMethod`: it answers
`claim/0.2`, `prove/0.3` and `respond/0.3` with `unsupportedVersion`,
naming the versions it serves (`claim/0.4`, `prove/0.6`, `respond/0.4`),
and changes nothing. A wallet that predates the operational exchange still
signs in to a level-1 community. A sign-in the wallet began with
`claim/0.2` while the community was at level 1 cannot finish once the
community reads its level as 2 (the level is cached for up to five minutes,
`LEVEL_CACHE_TTL`, so for that long after the DID moves to level 2 the
attested exchange is still served): its next attested step is refused, a
`prove/0.6` or `respond/0.4` as its next step ends it, anything else is
refused, and it expires. It is never accepted; the wallet starts sign-in
again. The `respond` and `cancel`
replies are signed as the request's steps were, or for `authentication` at
level 2 or 3. A wallet verifies the operational exchange's replies against
the community's `authentication` keys and takes step 2 as evidence to
itself only — never as the community's attestation that the identity is a
member (VTI-KEY-088). The VTA is never asked to sign a sign-in reply.
`purpose` is always `login`; the 4-digit `deviceEnrol` of the newer
versions is a VTA's to serve, not a community's.

1. The browser generates a non-extractable WebCrypto Ed25519 key `K_b`
   and signs `auth/oob/request`. Accepted only from the portal's own
   `Origin`; at most five open codes per address. The code lives 120 s.
2. The wallet, which knows this community, signs `auth/oob/claim` with a
   throwaway key `K_a` (`parentThreadId` = the request id, VTI-LNK-054).
   The first claim locks the request; the VTC answers step 1 (community,
   portal origin, purpose, decision deadline), signed as the claim's
   version requires (see *Which versions* above). A claim starts a fresh
   120 s decision window.
3. The browser's long poll (`auth/oob/redeem`, 25 s, one open poll per
   request) now shows **"Your number is 47"** — only to the holder of
   `K_b`. The number's element carries `data-oob-request-id` and
   `data-oob-match-number` (sign-in contract C11): when the person
   clicked the code on this page, the browser plugin reads them and
   fills the number in, so only a phone wallet asks for it to be typed.
   The page posts nothing to the plugin and learns nothing back.
4. The wallet sends `auth/oob/prove` carrying `auth/oob/identify`, signed
   by the member's DID for `authentication`, with the typed number. The
   VTC checks the DID against the ACL **before** resolving anything, then
   the proof, then the number, and answers step 2 (the requester's
   browser, OS, approximate location and whether it is on the phone's
   network — never an address), signed like step 1. Any failure — a
   non-member, a bad signature, a wrong number — ends the request.
5. The member approves; their VTA signs `auth/oob/grant` for
   `assertionMethod` (after a user-verification gesture on the device),
   naming `K_b`, `K_a`, the origin, `sessionEndsAt` and the digest of step
   2 — `grant/0.3` after `prove/0.3`, `grant/0.4` (which adds `purpose`)
   after `prove/0.6`. The wallet sends it in `auth/oob/respond` of the
   matching version; any other is refused and ends the request.
6. The browser's next poll redeems: the VTC creates a member session
   bound to `K_b` (`amr = ["did","oob","uv"]`, ending no later than the
   grant's `notAfter`), sets the usual portal cookies, and the page asks
   **"Continue as Alice?"** before using it. *Not me* signs out. A browser
   that last continued as the same identity (for the same portal or
   console) is let straight in; a new or different identity is always
   asked. The
   grant's `notAfter` is the session's absolute end, not just its first
   window: each refresh renews the tokens inside it, and once it has passed
   refresh is refused and the member signs in again. The console's wallet
   sign-in is bounded the same way.

The page hides the code when the tab is hidden (the request keeps
running). An unclaimed code is replaced with a fresh one when its 120 s
run out, but only while the tab is in view: a page left in a background
tab makes no requests, and gets a new code when it comes back. A code
that ends within 10 s of being made is shown as expired instead, so a
skewed clock cannot make the page request code after code. A claimed
code that expires is shown as expired: someone scanned it. It is served with `Referrer-Policy: no-referrer`,
`Cache-Control: no-store` and a CSP with `frame-ancestors 'none'`, and
every `auth/oob` response is `no-store`. Each step is audited as
`MemberWalletSignIn` (city and country, never the address). The city and
country come from a local GeoIP database the operator configures
(`[geoip] database`, see [GeoIP: sign-in locations](geoip.md)); without
one they are `unknown`.

Every document the portal then signs with the browser's sign-in key and
the community accepts as the member's — a directory read, a card edit, a
group join, a repository view — is audited as `MemberPortalKeyUsed`
against the member, naming the key (`startKeyDid`), the grant that delegated
to it (`grantId`, the `id` of the approved `auth/oob/grant/0.3` or
`grant/0.4`), the
task type and the document's id (grant 0.2 consumer item 7). The row is
written before the document takes effect, and a community without an
audit writer refuses the document rather than accept it unaudited. The
admission budget and the size limit also ask whether a key stands for a
member, but they accept nothing and audit nothing.

**Wallets find this portal in the community's DID document.** A wallet
refuses a sign-in link unless the VTC's DID document lists a
`SignInPortal` service whose origin is the portal's
(`{"id":"<did>#sign-in-portal","type":"SignInPortal","serviceEndpoint":"<public_url>/members/"}`),
and sends the trust tasks to its trust-task HTTPS service
(`{"id":"<did>#trust-tasks","type":"TrustTaskHTTPS","serviceEndpoint":"<public_url>/v1"}`).
That endpoint is the Trust-Task base (HTTPS binding 0.2 §6): a client posts
to `<base>/trust-tasks`, which is `POST /v1/trust-tasks`. `vtc status`
reports whether both services are there. Adding it is a VTA-side
`dids edit`, then `cnm did-log install` for a VTC that serves its own
`did.jsonl`.

The running VTC checks this itself. A few seconds after start, and then
lazily with a five-minute cache, it resolves its own DID and checks the
**published** document for both entries. When one is missing or names
another origin it logs one warning listing what is missing, the exact JSON
entries to add, and the fix (`pnm did-mgmt dids edit --did <vtc-did>`,
then `cnm did-log install` if the VTC serves its own log; see
[community lifecycle](community-lifecycle.md#changing-the-communitys-transports-after-mint)).
`GET /v1/member/sign-in/config` carries the result as `didDocument`
(`{"status":"ok"}`, `{"status":"unknown"}`, or
`{"status":"missing","missing":["SignInPortal"]}`): only the service types
the public document lacks. When it is `missing`, the member portal's and
the console's sign-in pages replace the sign-in code with a short note
naming them, and the other options are unchanged. The check never blocks
start-up, and a DID that does not resolve is `unknown`, not `missing`, so
the page keeps offering wallet sign-in.

**Using an older wallet? (deprecated).** The SIOPv2 sign-in below is
kept for wallets that cannot do the above, behind a link on the
sign-in page. It will be removed; a date has not been set.

A member signs in as their **VTA identity**: the
portal asks the wallet extension which VTA persona this community
knows them as (`walletProfile`, which binds one on first use), takes a
challenge for that DID from `<origin>/v1/member/wallet/auth/challenge`,
has the VTA mint the SIOPv2 `id_token` with the challenge as nonce
(`proxyLogin` — the key never leaves the VTA), and posts it to
`wallet/auth/` — the same header-less shapes as the console's
`/v1/wallet`, with a different audience at the end. The portal then
mirrors the bearer into its cookies via `POST /v1/member/session`.
There is no button for the extension's own `login()`: it self-issues
with the extension's holder `did:key` unless a persona is bound, and a
community admits members by their VTA identity, so it would present a
DID no community admitted. When the daemon refuses a sign-in, the page
names the DID the VTA presented.
**Sign in as a different identity…** is for a member whose wallet holds
more than one VTA identity for this community: it lists the wallet's
`did-self-issued` entries pinned to this community's DID (`vaultList`,
which asks the member's consent because it discloses those entries to
the page), shows each by its label and abbreviated DID, and runs the
same round-trip as the chosen one. A refused sign-in offers it too.
A **portal passkey** signs in without going through the VTA; a member
adds one from the portal after a VTA sign-in. Adding or removing a
passkey requires a session established by DID proof (`amr` contains
`did`) — the DID is the anchor, so a stolen passkey cannot enrol more
or remove the member's others. Changes are audited as
`MemberPasskeyChanged`.

**The browser wallet** is the VTA Wallet extension
([OpenVTC/vta-browser-plugin](https://github.com/OpenVTC/vta-browser-plugin)).
It is not in a browser store yet; the sign-in page carries the manual
install steps (build with Node 24+, load `packages/extension/dist/`
unpacked in a Chromium browser, finish its setup) and opens them when
no wallet that can sign in as a VTA identity is detected.

**Routes** (all under `/v1/member/`): `sign-in/config`,
`wallet/auth/{challenge,,refresh}` (deprecated),
`session`, `auth/refresh`, `sign-out`, `passkey-login/{start,finish}`
— unauthenticated, behind the per-IP governor — and `me`, `passkeys`,
`passkeys/register/{start,finish}`, `passkeys/{credentialId}` (DELETE)
— member-session only. They carry no Trust Task binding for the reason
the console's wallet aliases and sign-out carry none: they are a
WebAuthn ceremony, the wallet's header-less SIOP exchange, and cookie
plumbing. Anything a member *does* in the portal beyond signing in
belongs on the Trust Task surface, signed by the member's own DID.

**Data rooms** (`/members/#/rooms`, `#/rooms/<roomId>`). A member's
rooms open through their wallet extension, never through the portal's
server: the pages call `window.vtaWallet.rooms`, and the wallet acts in
the room as the member's own identity through their VTA, so this page
holds no key and the daemon adds no route. The wallet answers only the
portal this community's DID document names (`SignInPortal`), shows the
page only the rooms the member shared with it in the wallet's own
window, and confirms every note and file before it is written. A
`private` room is never shared with the portal, because the portal is
the host's own page. The pages show the room's tier, the member's and
the room's storage against their limits, the records (each sealed one
opened through the wallet for its title), a note as plain text, a
file's download (decrypted in the wallet and checked against what its
author signed before the page receives it), and adding a note or a
file. A file is also **previewed**, from those verified bytes and never
from the type its record claims: PNG, JPEG, GIF and WebP pictures
recognised by their signature, drawn in an `<img>` from a `data:` URL
(which the default CSP's `img-src 'self' data:` already allows), and
plain UTF-8 text with no control characters, shown as text in a
scrollable box and cut at 20,000 characters. Nothing else is previewed
— SVG, PDF and HTML included — and nothing is framed: this page is the
community's own origin, so an author's markup drawn here would run with
its sessions. Pictures up to 2 MB get a thumbnail in the record list
without a click, two fetched at a time so a big room does not send
dozens of reads to the member's agent at once; any other file has a
**Preview** button. One fetch serves the thumbnail, the preview and the
download, all through the wallet's `getFile` — reads of a shared room
do not prompt. Running a room as its owner, curating and direct-to-storage
transfer from the browser come later
([`data-rooms-files.md`](../05-design-notes/data-rooms-files.md) §8.5).

**Repositories** (`/members/#/repos`). What the member may do on the
community's repositories: their own git rights, grouped by repository or
namespace, with who gave each and any expiry; on the repositories they
own or administer, what every other member holds there, with the
granter's reason; every repository the community governs, with its
owners; and the forge accounts linked to them. The page reads
`git-ns/view/0.7` and `git-ns/account/link-status/0.1`, signed by the
portal's sign-in key: a wallet sign-in offers `git-ns/view` and
`git-ns/account/link-status` in its `signingScope` beside the directory
and groups, and nothing else under `git-ns`. The view is the member's
own, never the administrator's (a community administrator sees what the
console shows in the console).

**Linking or unlinking a forge account** is not signed by the portal key.
It binds the account the forge then gives the member's roles to, so
`auth/oob/grant/0.3` consumer item 6 excludes it from a delegated key,
as it does every right change. The page asks the member's wallet instead
(`window.vtaWallet.git.linkAccount` / `unlinkAccount`), which asks the
member, signs `git-ns/account/link` or `git-ns/account/unlink` as their
DID, and shows the forge's authorisation page and any device code in its
own window; the page follows the link with `link-status` until it is
`linked`, `expired` or `failed`. A link is offered only on a forge with a
bridge-mode namespace, since the bridge is what gives the account its
roles. A member whose wallet has no `git` channel is shown
`cnm git link --forge <forge>`. Granting and revoking stay in `cnm git`
and the console.

**Elections** (`/members/#/elections`, `#/elections/<electionId>`). The
elections the community lets the member vote in, each with what it asks,
its schedule and how it is run (the disclosure members are shown before a
ticket, VTI-VOT-090), and buttons to take a ticket and to vote. Everything
goes through the member's wallet (`window.vtaWallet.elections`), never the
portal key and never a portal route: this page is the community's own code
and knows who is signed in, and the community is never trusted to learn how
anyone voted. So the ballot is filled in the **wallet's own window**, the
member's VTA builds and signs the cast under a key made for that cast alone,
and the wallet sends it to the ballot box itself after a random pause —
never through the community. After a vote the page is told only that the
wallet's window closed (and whether a ticket had to be taken first), never
whether a vote was cast; the wallet shows the outcome. Voting with no
ticket held takes one and stops, so the two are apart in time. The wallet
must be allowed to reach the ballot box's address from its popup. Elections
the member was notified of are listed beside the community's own, showing only
what the notification says (VTI-NTF-063), and are opened as a member of the
party the notification names (`memberOf`), the wallet asking before it shows
that membership. The home page's *Needs your attention* lists those of them
whose notice still stands and whose voting has not closed, by identifier,
linked as the Elections page links them, so `memberOf` always comes from the
standing notice and never from the link. See
[Community elections](elections.md#voting-from-the-member-portal).

**Routing.** The mount is fixed at `/members` and takes precedence
over an operator website's own `/members` path. In subdomain mode it
is served on the **API's** host, since its calls go to `/v1/member/*`
on its own origin. WebAuthn accepts the single origin derived from
`public_url`, so portal passkeys work where that origin serves the
portal — the default path mode does.

### Joining from the browser

`/members/?join` is the sign-in page worded for someone who is not a
member yet: the same wallet code, headed **Join with your wallet**, the
browser wallet's install guide, and none of the options that need a
membership (portal passkeys, the older SIOPv2 sign-in). The page asks
the daemon for nothing the sign-in page does not; the difference is
what the wallet does with the code. A wallet holding no identity for
this community offers to join it instead of signing in: it reads the
join manifest (`vtc/join-requests/manifest/0.4`) as a throwaway key,
lets the person join as a **new identity for the community** — the
VTA Wallet browser extension sets up a context of its own at the
person's VTA (`vtc-<portal host>`) and one new DID in it — or as one
they already have, and sends `vtc/join-requests/submit/0.3` signed by
that identity. Under the default join criteria the request is referred
to an administrator, who decides it on **Join requests**; once it is
approved, the person signs in on the ordinary page with the same
wallet. Joining this way needs a Verifiable Trust Agent the wallet
administers, with at least one DID hosting server for the new identity.

A request from a DID that is already a current member (one in the
community's ACL; a departed member may apply again) is refused at once
with `vtc/join-requests/submit:alreadyMember` and nothing is queued, so
no administrator reviews a request that could never be admitted. The
browser wallet takes that answer to the ordinary sign-in for the same
code.

The join page's code carries `data-oob-intent="join"` on its link. A
browser wallet that already signs in to this community reads it as "the
person asked to join": instead of signing straight in, it says they are
already a member and offers to join with a new identity, made in a context
of its own (`vtc-<portal host>-2`, …), so a person can hold a second,
unlinked membership. The attribute changes only what the wallet offers;
the code and the protocol are the sign-in page's. The join page shows
even in a browser already signed in to the portal — it says as whom, and
links to the member pages — since that is where a second identity starts.

## Routing modes

```mermaid
graph TB
    subgraph PathMode["Path mode (default)"]
        host_p[example.com]
        v1["/v1/*"]
        admin_p["/admin/*"]
        web_p["/<br/>catch-all"]
        host_p --> v1
        host_p --> admin_p
        host_p --> web_p
    end

    subgraph SubdomainMode["Subdomain mode"]
        api_h[api.example.com]
        admin_h[admin.example.com]
        web_h[example.com]
        api_h --> v1b["/v1/*"]
        admin_h --> admin_b["/admin/*"]
        web_h --> web_b["/"]
    end
```

Subdomain mode is enabled by setting per-surface `host = "..."` in
the routing config. A tower middleware (`routing::host_dispatch`)
enforces two things in strict mode (default):

1. **Host membership** — an unrecognised `Host` header 404s
   (`HostNotRecognised`). Set `routing.subdomain_mode_strict = false`
   to fall back to path matching for unknown hosts — debug aid only,
   and it disables (2).
2. **Surface isolation** — a recognised host serves **only** the
   surface bound to it. The request path is routed to its owning
   surface (`/v1…`→api, `/admin…`→admin, else website) and 404s
   (`SurfaceNotOnHost`) unless that surface is the one on this host.
   So `admin.example.com/v1/acl` and `api.example.com/admin` both
   404 — the API and SPA are reachable only on their own hosts.
   (Parent-root infra routes — `/health`, `/openapi.json`,
   `/.well-known/did.jsonl` — answer on every recognised host.)

This is what actually isolates a deployed website origin from the
admin session: on its own host the website has no `/v1`/`/admin`
route to hit, and the admin cookie (host-only, `SameSite=Strict`) is
never sent there. **Because path mode can't provide this, a
filesystem website (`website.root_dir`) requires its own
`routing.website.host`, distinct from the api/admin host — the
daemon refuses to start otherwise.** The admin SPA and API may (and
should) share a host. The in-tree default landing page (no
`root_dir`) is trusted and may stay co-resident.

**WebAuthn `RP ID`** must be set correctly per mode:

| Mode | `admin_ui.rp_id` |
|---|---|
| Path mode | Base host (e.g. `example.com`) |
| Subdomain mode | Base **domain** so passkeys remain valid across `api.` + `admin.` (e.g. `example.com`, not `admin.example.com`) |

Migrating the admin UX to a different base domain forces every
passkey to re-register. Operator runbook.

## Quick reference

`cnm` has no website commands. The website is managed from the console, or
over the admin-gated `/v1/website/*` endpoints in the table under
[Which of these are Trust Tasks](#which-of-these-are-trust-tasks) above (an admin bearer token or
session cookie on each):

```sh
# Files, deploy and (managed mode) generations: the /v1/website/* endpoints
curl -H "Authorization: Bearer $TOKEN" -H 'Trust-Task: spec/vtc/website/files/list/0.3' \
  https://community.example.com/v1/website/files
curl -H "Authorization: Bearer $TOKEN" --data-binary @site.tar.gz \
  https://community.example.com/v1/website/deploy

# Admin UX
curl https://community.example.com/admin/build-info.json
vtc admin-ui export <dir>             # write the built-in console out to customise
vtc admin-ui export --members <dir>   # the same for the member portal
vtc website export <dir>              # the built-in landing page, for website.landing_dir
```

## Configuration

```toml
[website]
root_dir = "/var/lib/community/site"      # unset → default landing page
# landing_dir = "/var/lib/community/landing"  # instead of root_dir: your own landing
#                                             # page, read from disk, same origin
deploy_mode = "live"                       # or "managed"
live_cache_ttl_seconds = 5
managed_generations_keep = 5
cache_control = "public, max-age=300"
executable_blocklist = [".cgi", ".php", ".exe"]
max_bundle_size_mb = 50
max_file_size_mb = 10
csp_override_file = ".vtc-website.toml"

[admin_ui]
mode = "embedded"                          # or "directory"
dir = "/var/lib/community/console"         # only (and required) when mode=directory
members_dir = "/var/lib/community/portal"  # optional: serve /members from here
rp_id = "example.com"                      # WebAuthn RP ID

[routing]
subdomain_mode_strict = true

# Host mode with an isolated filesystem website. The API + admin SPA
# share one host (the Path=/ admin cookie needs them co-resident); the
# website gets its own host so deployed content can't ride that cookie.
# Required whenever website.root_dir is set.
[routing.api]
mount = "/v1"
host = "app.example.com"

[routing.admin_ui]
mount = "/admin"
host = "app.example.com"                    # same host as the API

[routing.website]
mount = "/"
host = "www.example.com"                     # dedicated host (distinct)

[cors]
allowed_origins = []                       # add SPA origin for external mode

# Optional. How much `rooms/*` traffic POST /v1/trust-tasks admits; absent,
# these defaults. Each is a burst, then one document every *_interval_ms
# milliseconds (larger = tighter). See docs/02-vta/data-rooms.md §8.2.
[rooms.rate_limits]
address_burst = 400                        # per address, before verification
address_interval_ms = 10
presenter_burst = 120                      # per (room, presenter), once authorized
presenter_interval_ms = 100
transfer_burst = 200                       # per (room, presenter), file chunks
transfer_interval_ms = 20
```

In pure **path mode** (omit every `host`), all three surfaces share
one origin. That's fine for the trusted built-in landing page and for
a `website.landing_dir`, but `website.root_dir` is then refused at
startup — point the website at its own host as above, or drop
`root_dir` to serve the default page (or your own, from `landing_dir`).

## See also

- [VTC MVP spec §9, §12](../05-design-notes/vtc-mvp.md) — routing
  + website + admin UX surface.
- [Community lifecycle](community-lifecycle.md) — the public form
  POST to `/v1/join-requests` originates from the public website.
- [Architecture](architecture.md) — how the routing middleware
  composes.
