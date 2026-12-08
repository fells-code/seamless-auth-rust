# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.1](https://github.com/fells-code/seamless-auth-rust/compare/v0.8.0...v0.8.1) - 2026-12-08

### Fixed

- *(manifest)* sync the bundled adapter manifest with the API ([#56](https://github.com/fells-code/seamless-auth-rust/pull/56))

## [0.8.0](https://github.com/fells-code/seamless-auth-rust/compare/v0.7.0...v0.8.0) - 2026-12-08

### Fixed

- end the session on logout past an unreadable access cookie, add nosniff, gate content type before routing ([#53](https://github.com/fells-code/seamless-auth-rust/pull/53))
- [**breaking**] refuse a plain http auth server URL outside loopback ([#54](https://github.com/fells-code/seamless-auth-rust/pull/54))
- *(jwks)* refuse http JWKS URIs under https issuers, cap stale key sets and check JWK use and alg ([#52](https://github.com/fells-code/seamless-auth-rust/pull/52))
- [**breaking**] refuse redirects and set a timeout on every outbound request ([#50](https://github.com/fells-code/seamless-auth-rust/pull/50))

## [0.7.0](https://github.com/fells-code/seamless-auth-rust/compare/v0.6.0...v0.7.0) - 2026-11-21

### Fixed

- *(csrf)* [**breaking**] require Origin to match Host without an allow-list and default to SameSite=Lax ([#49](https://github.com/fells-code/seamless-auth-rust/pull/49))
- cover concurrent refreshes across adapter instances ([#46](https://github.com/fells-code/seamless-auth-rust/pull/46))
- *(manifest)* sync the bundled adapter manifest with the API ([#47](https://github.com/fells-code/seamless-auth-rust/pull/47))

## [0.6.0](https://github.com/fells-code/seamless-auth-rust/compare/v0.5.0...v0.6.0) - 2026-11-06

### Added

- *(guard)* add an organization aware permission guard ([#40](https://github.com/fells-code/seamless-auth-rust/pull/40))
- let verify-only resource servers require a user ([#37](https://github.com/fells-code/seamless-auth-rust/pull/37))

### Fixed

- keep the session cookies when a refresh fails transiently ([#39](https://github.com/fells-code/seamless-auth-rust/pull/39))
- origin check whatever the SameSite setting, no JWKS lock across the fetch, no refresh replay ([#34](https://github.com/fells-code/seamless-auth-rust/pull/34))
- sync the bundled adapter manifest with API 0.22.0

## [0.5.0](https://github.com/fells-code/seamless-auth-rust/compare/v0.4.0...v0.5.0) - 2026-11-01

### Added

- first-party role layer, optional User extractor and organization on User

### Fixed

- forward Retry-After on upstream errors and clear a custom pre-auth cookie on logout
- sync the bundled adapter manifest with API 0.21.1

## [0.4.0](https://github.com/fells-code/seamless-auth-rust/compare/v0.3.0...v0.4.0) - 2026-11-01

### Added

- verify-only resource server mode with audience, scope, role and step-up guards

### Documentation

- show unsubscribe headers from your own sender and the invite's signInUrl

### Fixed

- refuse scope and role guards that require nothing
- Origin allowlist with Sec-Fetch-Site, and verify the cookie's inner access token

## [0.3.0](https://github.com/fells-code/seamless-auth-rust/compare/v0.2.1...v0.3.0) - 2026-10-25

### Added

- deliver account recovery notices and pass through the v0.20 recovery routes
- refuse recovery sessions in require_auth and refresh them after enrollment

### Documentation

- link the governance document and license pledge

### Fixed

- cancel a recovery request when no owner notice was delivered
- refuse known placeholder secrets at startup
- *(console)* keep the API's framing and content-type headers on the console proxy

## [0.2.1](https://github.com/fells-code/seamless-auth-rust/compare/v0.2.0...v0.2.1) - 2026-10-18

### Documentation

- name the app-side service token SEAMLESS_SERVICE_TOKEN

### Fixed

- forward the pre-auth token on magic link verify and serve the confirm route ([#8](https://github.com/fells-code/seamless-auth-rust/pull/8))

## [0.2.0](https://github.com/fells-code/seamless-auth-rust/compare/v0.1.0...v0.2.0) - 2026-10-08

### Added

- serve the admin console through console_router

## [0.1.0](https://github.com/fells-code/seamless-auth-rust/releases/tag/v0.1.0) - 2026-10-08

### Added

- Seamless Auth server adapter for Axum, driven by the auth API's adapter manifest: cookie and
  bearer transports, silent refresh shared for 5 seconds per refresh token, session tokens verified
  against the API's JWKS before any cookie is issued, kind-bound cookies, a `require_auth` tower
  layer and `User` extractor, `TrustedProxies`, and external delivery
- Passes the seamless-cli adapter conformance suite (25 of 25)
