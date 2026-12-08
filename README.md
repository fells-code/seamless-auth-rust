# seamless-auth-rust

A [Seamless Auth](https://github.com/fells-code/seamless-auth-api) server adapter for Rust and
[Axum](https://github.com/tokio-rs/axum).

The adapter sits in your backend between your users and the Seamless Auth API:

- **Browsers** talk to it over `HttpOnly` cookies on your own domain. The API's tokens never
  reach page scripts.
- **Native clients** (mobile, CLIs) talk to it over bearer tokens, sending
  `x-seamless-auth-transport: bearer`.
- **The auth API** sees bearer tokens plus a service token that lets it trust the client
  address and user agent the adapter forwards.

Which routes the adapter serves, and what each does to the session, comes from the adapter
manifest the auth API publishes, so a new API route works without a new release of this crate.

A service that only checks OpenID Provider access tokens can use [verify-only mode](#verify-only-mode)
instead, with no cookies, secrets or auth routes.

It is held to the same [conformance suite](https://github.com/fells-code/seamless-cli/blob/main/verify/CONFORMANCE.md)
as the Express, Fastify and Go adapters, in CI on every change.

## Install

```bash
cargo add seamless-auth
```

Rust 1.88 or later, Axum 0.8.

## Use

```rust
use std::net::SocketAddr;

use axum::{Json, Router, routing::get};
use seamless_auth::{Adapter, User};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let auth = Adapter::builder(std::env::var("AUTH_SERVER_URL")?)
        .cookie_secret(std::env::var("COOKIE_SECRET")?) // at least 32 bytes
        .service_secret(std::env::var("SEAMLESS_SERVICE_TOKEN")?) // same value as the API's API_SERVICE_TOKEN
        .jwks_kid(std::env::var("JWKS_KID")?)
        .build()?;

    let app = Router::new()
        // Your own routes, behind the adapter's guard.
        .route(
            "/api/me",
            get(|user: User| async move { Json(json!({ "id": user.id })) })
                .route_layer(auth.require_auth()),
        )
        // The auth routes, at /auth, which is where the client SDKs call.
        .nest("/auth", auth.router());

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    // Connect info gives the adapter the peer address to forward.
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
```

The auth server reads the service token from `API_SERVICE_TOKEN` and your app reads it from
`SEAMLESS_SERVICE_TOKEN`; both hold the same value.

Serve with `into_make_service_with_connect_info::<SocketAddr>()`. Without it the adapter has no
peer address and forwards no client address to the auth API (unless `resolve_client_ip` finds one
in a header), and it logs a warning once.

### The guard

`require_auth()` is a tower layer. It answers 401 `{"error":"unauthenticated"}` unless the
request carries a session, and puts a `User` in the request extensions, which handlers take as an
extractor. It accepts the adapter's session cookie, or an auth API access token in
`Authorization: Bearer` for clients with no cookie jar. The cookie wins when both are present. It
reads the `Cookie` header itself, so it works on any route. It does not refresh: the auth routes
refresh a browser session silently, and a bearer client calls `POST /auth/refresh` itself.
`Adapter::authenticate(&HeaderMap)` does the same check without answering.

The cookie is signed with the cookie secret, and the auth API access token inside it is verified
again against the API's JWKS, exactly as a bearer token is: RS256 under a key published for it
(the key's `use` and `alg`, when present, must be `sig` and `RS256`), the expected issuer and
audience, in date, of type `access`, and for the cookie's subject. The user's roles and recovery
state come from that verified token, so a cookie forged with a leaked cookie secret carries no
claims of its own. The key set is fetched again after 10 minutes. While the API cannot be reached
the last one keeps verifying for up to an hour, then sessions are refused until a fetch succeeds.

A request the guard admits on the session cookie also gets the auth routes' cross-site check. It
applies whatever the cookies' `SameSite` setting (a sibling subdomain is same-site, so `Lax` and
`Strict` cookies still reach it), and only to state-changing methods (not `GET`, `HEAD` or
`OPTIONS`); a refused request answers 403 `cross_site_request_blocked`:

- A `null` `Origin` (in any case) is refused first, whatever `Sec-Fetch-Site` and
  `allowed_origins` say.
- `Sec-Fetch-Site: same-origin` (or `none`) passes. `cross-site`, and any value this check does
  not know, is refused.
- `Sec-Fetch-Site: same-site` also covers a sibling subdomain, so the `Origin` must be trusted, and
  a request with no `Origin` is refused.
- With no `Sec-Fetch-Site` (an older browser or a server), a request with no `Origin` passes, and
  one with an `Origin` needs it trusted.
- A trusted `Origin` is one on `allowed_origins` when that is set. Without it, only the request's
  own host is trusted: the `Origin`'s `host[:port]` must equal the `Host` header (or the HTTP/2
  authority), a default port aside. Behind a proxy that rewrites `Host`, set `allowed_origins`.
- An empty `allowed_origins` is still set: it allows no cross-origin caller.

A bearer token is never attached by a browser, so it is not checked.

`User` carries `id`, `roles`, `email`, `phone`, `token`, `recovery`, `organization_id`,
`permissions`, `organization_roles`, `organization_permissions` and `permissions_omitted`. The
organization is the `org_id` claim of the verified access token, `None` when the session has
none; the cookie's own copy is never read. The permission fields come from the same token, and
when `permissions_omitted` is true the lists are empty because the token left them out, which means
"ask", not "none".

### Roles

`require_role([...])` does what `require_auth()` does, then answers 403
`{"error":"insufficient_role"}` unless one of the user's roles grants any one of the listed roles.
The body never names the user's roles or the required ones. Matching is scoped, as in
`@seamless-auth/types`: `orders:*` grants `orders` and `orders:...`, an unscoped `orders` grants
`orders:...`, and `orders:write` grants `orders:read`. Roles come from the verified access token.
An empty list, or an empty role, is refused with `BuildError::EmptyGuard`, since a guard that
requires nothing would let every session through.

```rust
let admin = auth.require_role(["admin", "orders:write"])?;
let app: Router = Router::new()
    .route("/api/orders", post(refund).route_layer(admin));
```

`User::has_role("orders:read")` applies the same matching inside a handler. A recovery session
still answers 403 `enrollment_required` unless the layer is built with `.allow_recovery(true)`.

### Permissions

Permissions need the auth API at v0.23, which issues them in the access token.

`require_permission([...])` does what `require_auth()` does, then answers 403
`{"error":"insufficient_permission"}` unless the user holds at least one of the listed permissions.
`require_all_permissions([...])` needs every one of them, and each may come from either claim. The
body never names a permission.

```rust
use seamless_auth::PermissionRule;

// Lead with this form for a route that names an organization. Without it, a token for
// organization A passes on /orgs/B/projects.
let in_org = auth.require_permission_rule(
    PermissionRule::any(["projects:write"]).organization_from_path("organizationId"),
)?;
let app: Router = Router::new()
    .route("/orgs/{organizationId}/projects", post(create).route_layer(in_org))
    .route(
        "/reports",
        get(reports).route_layer(auth.require_permission(["reports:read", "reports:admin"])?),
    )
    .route(
        "/invoices",
        post(invoice).route_layer(auth.require_all_permissions(["invoices:read", "invoices:write"])?),
    );
```

Matching is exact and case-sensitive, unlike a role: no trimming, no wildcards, and no implied
grants, so `invoices:write` does not satisfy `invoices:read`. Which claims count depends on the
scope, given by a `PermissionRule` (`any` or `all`) passed to `require_permission_rule`:

| Rule | A permission counts from | Also requires |
| --- | --- | --- |
| Default | `permissions` or `org_permissions` | |
| `.organization()` | `org_permissions` only | A non-empty `org_id` |
| `.organization_from_path("organizationId")` | `org_permissions` only | The route parameter equals `org_id` exactly |

The bound form reads the matched route's parameters, so the guard goes on the route with
`route_layer` (or `Router::layer`). A route without that parameter, or a guard wrapped around the
whole router, refuses everyone. Organization roles never count for `require_role`.

An empty list, or an empty permission, is refused at setup with `BuildError::EmptyGuard`, in any
mode and scope, so an empty list can never open a route. A claim that is not an array reads as
empty, and non-string entries are ignored.

A token that would not fit its permissions carries `permissions_omitted: true` instead. The guard
then reads `GET {auth_server_url}/users/me/permissions` with the caller's token on every request,
with no cache and no retry, using the adapter's HTTP client and its timeout, and applies the same
rules to the answer. `User` keeps what the token said.

| Outcome | Status | Body |
| --- | --- | --- |
| No valid session, or the live read answers 401 | 401 | `{"error":"unauthenticated"}` |
| Recovery session | 403 | `{"error":"enrollment_required"}` |
| Requirement not met | 403 | `{"error":"insufficient_permission"}` |
| Live read fails: another non-2xx, a timeout, or a malformed body | 503 | `{"error":"permissions_unavailable"}` |

### Optional user

`Option<User>` is an extractor that never rejects. It yields the user exactly when
`require_auth()` with default options would let the request through, and `None` otherwise,
including for a recovery session. On a route with no guard, add `optional_auth()`, a layer that
looks up the session and never answers itself:

```rust
get(|user: Option<User>| async move { /* signed in or not */ })
    .route_layer(auth.optional_auth())
```

### Request bodies

The auth routes forward a request body to the auth API as JSON, so a body must be sent as
`application/json` (or a `+json` type). Anything else answers 415 `unsupported_media_type`: a
cross-site form can post a `text/plain` body shaped like JSON with no CORS preflight, and read as
JSON it would be a sign-in the user never made. A state-changing request with no body (`POST`,
`PUT`, `PATCH` or `DELETE`) to any auth route must still send `Content-Type: application/json` or the
`x-seamless-auth-transport` header, or it answers 415 too: either one forces a CORS preflight,
which an HTML form on another site, sibling subdomains included, cannot send. This is checked
before routing, so an unknown route answers 415 rather than 404 when the headers are missing. The header may
carry any value; only `bearer` selects bearer transport. `POST /refresh`, `DELETE /logout` and
`DELETE /logout/all` are exempt from this rule, since the client SDKs send them with no body and no
header, but they still get the cross-site check. Routes behind `require_auth` get the cross-site
check only.

### Refresh

In cookie transport the auth routes refresh an expired access cookie from the refresh cookie on
their own, and a browser can also call `POST /auth/refresh`. Parallel requests presenting one
refresh token share a single rotation, and a request presenting the same refresh cookie within 5
seconds of a successful rotation gets that rotated session, so several tabs with one expired
session all succeed. A bearer client presenting a spent refresh token always reaches the auth API.

Only a successful rotation is shared for those 5 seconds, and only a refresh the auth API refuses
ends a browser session. Both the silent refresh and `POST /auth/refresh` clear the session cookies
only when the auth API answers the refresh with 401 (the silent refresh answers 401
`Refresh failed`, `POST /auth/refresh` answers 401 `invalid_refresh_token`) or when the refresh
cookie cannot be read. Any other failure keeps the cookies, so the next request tries again:

| The refresh | The answer |
| --- | --- |
| does not reach the auth API | 502 `upstream_unavailable` |
| gets another non-2xx answer (a 503 during maintenance, a 429) | that status, body and `Retry-After` |
| gets a 2xx other than 200, a 200 with no session, or a session that fails verification | 502 `upstream_unavailable` |
| does not settle within 30 seconds, or its task panics | 502 `upstream_unavailable` |

#### Running several instances

The sharing above lives in one process. Several adapter instances (replicas, or a rolling deploy)
share nothing with each other, so two of them can present the same refresh token to the auth API at
once. The auth API covers this with a short replay window: for 5 seconds after a refresh token
rotates (`REFRESH_REPLAY_WINDOW_SECONDS` on the API, 0 disables it, capped at 60), up to 3 further
presentations of that token each get a 200 with the same successor refresh token, session id and
claims, and an access token of their own for the same session. Every instance then sets the same
refresh cookie, so no instance loses the race and no user is logged out.

No shared lock or cache between instances is needed while the spread between the requests and any
clock skew between the hosts stay well under the window. A refresh token presented after the window,
past the replay count, or after it has been rotated twice is `refresh_token_reused`: the API revokes
the chain and answers 401, and the adapter clears the session cookies and never retries it.

This needs the auth API release that ships the replay window (seamless-auth-api#613). Against an
earlier API, the instance that loses the rotation race gets `refresh_token_reused` and its user is
logged out.

### Errors and logout

An error from the auth API goes back with its status, its JSON body and its `Retry-After` header,
so a client that hit a rate limit knows when to try again. Every response carries
`X-Content-Type-Options: nosniff`, so a download passed through from the API keeps the content
type the API gave it.

`DELETE /auth/logout` (and `/auth/logout/all`) clears the access, refresh, registration and
pre-auth cookies whatever the outcome. When the access cookie is present but fails verification,
the refresh cookie is spent for an access token so the auth API still ends the session. It answers 204 when the auth API ends the session, the
API's status when it refuses, 401 when the request carries no readable session, and 502 when the
API cannot be reached.

## Options

| Builder method | Default | Purpose |
| --- | --- | --- |
| `Adapter::builder(url)` | required | Where the adapter reaches the auth API |
| `auth_server_issuer` | the URL | Expected `iss` of the API's tokens, when it differs from the URL you reach it at |
| `audience` | the issuer | Expected `aud` of the API's tokens |
| `cookie_secret` | required | Signs the session cookies (32 bytes or more, and not an example value) |
| `service_secret` | required | The service token, read from `SEAMLESS_SERVICE_TOKEN` in the examples; the same value as the API's `API_SERVICE_TOKEN` (32 bytes or more, and not an example value) |
| `jwks_kid` | `dev-main` | `kid` header on service tokens |
| `cookie_domain` | none | Cookie `Domain` |
| `insecure_cookies` | `false` | Drops `Secure`, for local development over HTTP, and allows example secrets and an `http://` auth server URL |
| `allow_insecure_auth_server` | `false` | Accepts an `http://` auth server URL that is not a loopback address, for an API on a private network you trust. Without it (or `insecure_cookies`) such a URL is refused, since the service token travels on it. A loopback URL is exempt, but an `HTTP_PROXY` or `ALL_PROXY` in the environment (or a proxy set in `configure_http_client`) still carries its requests off the machine unless `NO_PROXY` names the host |
| `same_site` | `Lax` | Cookie `SameSite`; a frontend on another site needs `None` |
| `allowed_origins` | none (only the request's own `Host`) | The only cross-origin (including same-site) callers allowed to change state; an empty list allows none |
| `session_cookie_names` | `seamless-access`, `seamless-refresh` | Session cookie names |
| `flow_cookie_names` | `seamless-ephemeral` | Sign-in flow cookie names |
| `deliver` | none | Sends OTP codes and magic links through your own transports |
| `deliver_account_notices` | `false` | Your `deliver` also sends account notices (see Delivery) |
| `trusted_proxies`, `resolve_client_ip` | the connecting peer | The end user's address. See below |
| `disable_manifest_fetch` | `false` | Use only the manifest bundled with this version |
| `http_timeout` | 15 seconds | Limit on each call to the auth API, set per request |
| `configure_http_client` | none | Adjusts the outbound `reqwest::ClientBuilder` (proxy, TLS roots, DNS) |

The outbound client never follows redirects: a followed redirect would carry the service token,
and the refresh token inside it, to the redirect target. The adapter builds the client itself and
applies `redirect::Policy::none()` after your hook, so a finished `reqwest::Client` is not
accepted (its redirect policy cannot be changed once built):

```rust
let auth = Adapter::builder(url)
    // ...
    .configure_http_client(|b| b.proxy(reqwest::Proxy::https("http://proxy:3128").unwrap()))
    .build()?;
```

### Client IP

The adapter forwards the end user's address and user agent so the auth API rate limits and
audits against the user, not your server. Behind a proxy, name it:

```rust
use seamless_auth::TrustedProxies;

let auth = Adapter::builder(url)
    // ...
    .trusted_proxies(TrustedProxies::new(["10.0.0.0/8"])?)
    .build()?;
```

`TrustedProxies` walks `X-Forwarded-For` from the right, skipping trusted proxies. There is
deliberately no hop-count option: a hop count cannot tell a proxy from a client that sent its
own header.

### Delivery

Without `deliver`, the auth API sends OTP codes and magic links itself. With it, the adapter
asks the API for the message and hands it to you:

```rust
.deliver(move |d: seamless_auth::Delivery| {
    let mailer = mailer.clone();
    async move { mailer.send(&d.to, &d.kind, d.token.as_deref(), d.magic_link_url.as_deref()).await }
})
```

A delivery error answers the request with 502 `delivery_failed`. A kind this version does not
know is logged and skipped.

An OTP code with `purpose` `account_recovery` (`d.is_account_recovery()`) was sent because someone
is recovering the account: word it as a recovery code rather than a sign-in code, so an owner who
did not ask for it knows something is happening.

An `enrollment_invite_email` carries `sign_in_url`, the `signInUrl` of
`SendEnrollmentInviteEmailInput` in `@seamless-auth/types`: the sign-in page, which signs nobody
in on its own.

#### Account notices

The auth API tells an account's owner when something happens to the account, such as a recovery
being opened. Those notices are `account_notice_email` (`to`, `subject`, `text`, `notice`) and
`account_notice_sms` (`to`, `text`, `notice`), and either may carry `cancel_url`. The API counts a
notice it hands back as the owner being told, so the adapter asks for them only when you say your
`deliver` sends both kinds:

```rust
.deliver(deliver)
.deliver_account_notices(true)
```

Then, on the routes the manifest marks `notices` (today `POST /recovery/verify`), the adapter sends
`x-seamless-auth-delivery-kinds: account_notice_email,account_notice_sms`, hands each notice in the
response to `deliver`, and strips them from what the client sees. Every notice is tried, and one
that reaches the owner is enough. If none does, the API has already opened the recovery, so the
adapter cancels it with the token from the notice's cancel link and answers 503
`recovery_notice_failed`. Without the option the API sends
notices itself. `cancel_url` (and `text`, which can hold it) is a credential: send it only to `to`
and never log it.

#### Unsubscribe headers

The adapter hands you what the auth API asked for; your mailer builds and sends the email. So
custom headers, such as the one-click unsubscribe pair from
[RFC 8058](https://www.rfc-editor.org/rfc/rfc8058), are set in your own sender, not passed through
the adapter. Sign-in codes, magic links and enrollment invites are transactional and do not need
them; mail your application sends on its own, such as release notes, does:

```rust
let headers = [
    ("List-Unsubscribe", format!("<https://app.example.com/unsubscribe?t={token}>")),
    ("List-Unsubscribe-Post", "List-Unsubscribe=One-Click".to_string()),
];
mailer.send(&user.email, "What's new", &body, &headers).await?;
```

The unsubscribe URL must be HTTPS and accept a POST with no further confirmation. Refuse header
values that contain a CR or LF, and never let a caller set From, To, Cc, Bcc, Subject or
Content-Type through custom headers, as `@seamless-auth/messaging` does.

### Magic links

The auth API signs a user in from a magic link only on the device that asked for it. On
`GET /magic-link/verify/{token}` the adapter forwards that device's pre-auth token when it has
one: the client's own bearer token in bearer transport, or the pre-auth cookie in cookie
transport if it verifies. Without one it sends none, and never answers 401, because the API
falls back to the client address and user agent the adapter forwards.

Opened anywhere else, the link answers 409 `confirmation_required`, with `requestedFrom`
(`deviceClass`, `requestedAt`) describing the request, and is not consumed. Once the user
approves it, `POST /magic-link/verify/{token}/confirm` consumes it. The requesting attempt's
first `GET /magic-link/check` after that issues the session; later checks answer
`{ "message": "Success" }` with no tokens, and the adapter then leaves the cookies as they are.

### Recovery sessions

Signing in with a recovery code, or completing self-service recovery, issues a recovery session:
its access token carries `recovery: true`, and the auth API lets it do little but enroll a new
passkey or authenticator app. `require_auth()` answers such a session with 403
`{"error":"enrollment_required"}`, so a half-recovered account is not taken for signed in. Let one
through on the screens that guide the user to enroll, and tell it apart by `User::recovery`:

```rust
get(enroll_page).route_layer(auth.require_auth().allow_recovery(true))
```

`authenticate()` accepts a recovery session, so check `user.recovery` yourself when you use it.

When a recovery session finishes passkey registration (`POST /webauthn/register/finish`) or TOTP
enrollment (`POST /totp/enroll/verify`) in cookie transport, the adapter refreshes the session in
the same response, so the access cookie drops the claim. A bearer client holds its own tokens and
should call `POST /auth/refresh` after enrolling.

### The admin console

`console_router()` serves the Seamless admin dashboard from your API, proxied from the auth API, so
it shares the origin and cookie scope of the `/auth` routes. It serves `/console`, the path the
dashboard is built against, so merge it (a router nested at `/console` never sees `/console/`):

```rust
let app = Router::new()
    .nest("/auth", auth.router())
    .merge(auth.console_router());
```

It serves `GET` and `HEAD` only and forwards nothing but the method and path, so the browser's
cookies never reach the upstream. It refuses any path that could leave the console (dot segments,
encoded separators), and follows a redirect only while it stays inside the console on the auth API.
When you serve it, add your API's origin to the auth server's `ORIGINS` so passkey ceremonies
started in the console verify.

## Verify-only mode

A service that only receives access tokens from the Seamless OpenID Provider (RFC 9068 JWTs in
`Authorization: Bearer`) needs no cookies, no service secret and no auth routes. `Verifier` checks
those tokens with only the issuer and this API's resource identifier:

```rust
use axum::{Json, Router, routing::get};
use seamless_auth::{StepUp, TokenUser, Verifier};

let verifier = Verifier::builder("https://login.example.com")
    .audience("https://api.example.com")
    .build()?;

let app: Router = Router::new()
    .route(
        "/orders",
        get(|user: TokenUser| async move { Json(serde_json::json!({ "sub": user.sub })) })
            .route_layer(verifier.require_scope(["orders:write"])?)
            .route_layer(verifier.require_auth()),
    )
    .route(
        "/admin",
        get(admin)
            .route_layer(verifier.require_role(["admin"])?)
            .route_layer(verifier.require_auth()),
    )
    .route(
        "/payouts",
        get(payouts)
            .route_layer(verifier.require_step_up(StepUp::new().acr_values(["phr"]).max_age(300))?)
            .route_layer(verifier.require_auth()),
    );
```

In axum the last `route_layer` runs first, so add `require_auth()` last. A guard reached without a
verified token answers as if no token was sent.

The verifier finds the provider's JWKS from `<issuer>/.well-known/openid-configuration` on the
first request (the document's `issuer` must equal yours, and its `jwks_uri` must be https under an
https issuer), or uses `jwks_uri(...)` when you set one, which must also be https under an https
issuer unless it names `localhost` or a loopback address. If discovery or the key fetch fails, the
request answers 401 and discovery is tried again at most every 5 seconds. Discovery and key fetches
follow no redirects and time out after 5 seconds; `configure_http_client` adjusts their client the
same way it does the adapter's.

A token is accepted only when it is RS256 under a published signing key (`kid` required, the key's
`use` and `alg` when present must be `sig` and `RS256`), with header `typ` `at+jwt`, no `crit`,
`iss` equal to the issuer, `aud` naming the audience, in date (5 seconds of clock skew), and with
`sub` and `client_id`. A first-party session token (one with a `typ` claim) is refused.
`TokenUser` carries `sub`, `client_id`, `scopes`, `roles`, `sid`, `org_id`, `acr`, `amr`,
`auth_time` and `is_client`. `is_client` is true for a client-credentials token (`sub` equal to
`client_id`): a machine acting for itself, whose `sub` is a client id rather than a user id. Such a
token has no user claims, so it passes scope guards only.

A route that must act for a user can refuse client-credentials tokens outright with
`require_auth().allow_clients(false)` (the default is `true`). The token is still verified first, so
a missing or invalid token answers 401 as usual, and the scope, role and step-up guards behind it
run only for a user's token:

```rust
get(my_orders).route_layer(verifier.require_auth().allow_clients(false))
```

| Outcome | Status | `WWW-Authenticate` | Body |
| --- | --- | --- | --- |
| No bearer token | 401 | `Bearer` | `{"error":"missing_token"}` |
| Token refused | 401 | `Bearer error="invalid_token"` | `{"error":"invalid_token"}` |
| `allow_clients(false)`: client-credentials token | 403 | none | `{"error":"user_required"}` |
| `require_scope`: not every scope granted | 403 | `Bearer error="insufficient_scope", scope="..."` | `{"error":"insufficient_scope","scope":"..."}` |
| `require_role`: no listed role granted | 403 | none | `{"error":"insufficient_role"}` |
| `require_permission`: not met | 403 | none | `{"error":"insufficient_permission"}` |
| `require_step_up`: not met | 401 | `Bearer error="insufficient_user_authentication", ...` (RFC 9470) | `{"error":"insufficient_user_authentication",...}` |

`require_role` uses the same scoped matching as the JS adapters: `orders:write` grants
`orders:read`, and `orders` or `orders:*` grant every `orders:...` role. `require_step_up` takes any
of `acr_values` (listing `phr` also accepts `phrh`), `amr` (all required) and `max_age` in seconds
since `auth_time`.

`require_permission`, `require_all_permissions` and `require_permission_rule` are the same guards
as the adapter's, with exact matching, and the same `PermissionRule`. They need the auth API at
v0.23, and they deny today: provider tokens do not carry these claims until
fells-code/seamless-auth-oidc-provider#47. A token with `permissions_omitted` also answers 403, not
a live read, because the first-party endpoint refuses provider tokens. `TokenUser` exposes
`permissions`, `org_roles`, `org_permissions` and `permissions_omitted`.

The guards return an error at setup when they would require nothing: `require_scope`,
`require_role` or a permission guard with no values or an empty value, or `require_step_up` with
none of its three settings.

A token bound to a key (a `cnf` claim) is refused unless you add a `confirmation` hook. It gets the
claim and the request, so a DPoP proof can be checked against `cnf.jkt`:

```rust
let verifier = Verifier::builder(issuer)
    .audience(audience)
    .confirmation(|c: seamless_auth::Confirmation| async move { check_dpop(&c.cnf, &c.headers) })
    .build()?;
```

## Features

| Feature | Default | Purpose |
| --- | --- | --- |
| `rustls` | yes | TLS to the auth API with rustls |
| `native-tls` | no | TLS to the auth API with the platform's TLS library |

With neither, the adapter reaches the auth API over plain HTTP only.

## The manifest

On its first request the adapter fetches `/.well-known/seamless-adapter.json` from the auth API
(5 second timeout) and keeps it for the life of the process. If the API serves none, it uses the
copy embedded in this crate and tries again a minute later. A manifest with anything this version
does not understand is refused whole, rather than following a route with the wrong token. Refresh
the embedded copy with `scripts/sync-manifest.sh`.

## Conformance

`conformance/refapp` is the reference app the conformance suite drives. To run it locally you need
Docker, a checkout of `seamless-auth-api` and the `seamless` CLI:

```bash
PORT=8080 AUTH_SERVER_URL=http://localhost:5312 AUTH_SERVER_ISSUER=http://auth-api:5312 \
  SEAMLESS_SERVICE_TOKEN=verify-dev-service-token-not-a-real-secret \
  COOKIE_SIGNING_KEY=verify-dev-service-token-not-a-real-secret JWKS_KID=dev-main \
  cargo run --example refapp &

SEAMLESS_API_DIR=../seamless-auth-api seamless verify --adapter-url=http://localhost:8080
```

With `VERIFY_ONLY_ISSUER` and `VERIFY_ONLY_AUDIENCE` set (and `VERIFY_ONLY_JWKS_URI` to skip
discovery), the reference app also serves verify-only routes under `/verify-only`: `/me`,
`/orders` (scope `orders:write`), `/admin` (role `admin`) and `/step-up` (`acr` `phr` within 300
seconds).

The permission specs need the auth API at v0.23 and are a pending contract in the suite, so turn
them on with `SEAMLESS_VERIFY_CONTRACTS=permission-guards`. They drive `/api/permissions/any`,
`/all`, `/org` and `/org/{organizationId}` on the reference app.

## Status

Pre-1.0. The public API may change between minor versions until 1.0.

## License

Apache-2.0

Project governance, including the
[Seamless Auth License Pledge](https://github.com/fells-code/.github/blob/main/GOVERNANCE.md#the-seamless-auth-license-pledge),
is in the fells-code [GOVERNANCE.md](https://github.com/fells-code/.github/blob/main/GOVERNANCE.md).
