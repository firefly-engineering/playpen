# The broker answers a refresh grant that presents the phantom

*Amends [ADR 0018](0018-playpen-authenticates-outside-the-boundary.md) and
[ADR 0033](0033-a-kind-with-no-phantom-path-keeps-a-real-credential-inside-the-boundary.md).*

A credential route may carry **`answer: oauth-refresh`**. On such a route, a request that is an
OAuth 2.0 refresh grant ([RFC 6749 §6](https://www.rfc-editor.org/rfc/rfc6749#section-6)) whose
`refresh_token` is the **session phantom** is **answered by the broker itself** and never goes
upstream. The answer hands the phantom back as the access token. The real access token is minted
outside, by the route's minter, exactly as for any other route.

With it, and with the phantom written into the agent's own login file by a launch wrapper, an
agent that refreshes its own OAuth token has a phantom path. `agy` is the first: it **leaves
ADR 0033's exception**, and no real credential of its sits inside the boundary.

## The rule

- **Declared in policy, on an ordinary credential route.** There is no new kind of route. The
  operator names the token endpoint's host and path prefix, a minter and a delivery, and adds
  `answer: oauth-refresh`.
- **What is answered.** A request on that route whose body is `application/x-www-form-urlencoded`,
  no larger than 64 KiB, with `grant_type=refresh_token` and a `refresh_token` equal to the session
  phantom.
- **The answer.** `200`, JSON: `access_token` is the session phantom, `token_type` is `Bearer`,
  and `expires_in` is the remaining lifetime of the route's minted credential, in seconds. Nothing
  else is returned.
- **A lapsed credential is still answered**, with `expires_in` of 60. A failed re-mint is not a
  refusal ([spec §7.2](../spec.md#72-minters)): the agent keeps the phantom, and the provider's
  `401` on the API host stands. The broker does not invent the provider's verdict.
- **Everything else on the route is forwarded untouched**: another grant type, a refresh token
  that is not the phantom, another content type, a larger body. That is what every route does with
  a request that carries no phantom.
- **Nothing is captured.** The broker reads one request body and writes one response. It holds no
  token it did not get from a minter, and it never reads a response from the token endpoint.

## Why

**The alternative is a real login inside the boundary.** agy's login is granted
`https://www.googleapis.com/auth/cloud-platform` with offline access
([#189](https://github.com/firefly-engineering/playpen/issues/189#issuecomment-7957495111)). Under
ADR 0033 the whole confined tree can read a refresh token that acts on every Google Cloud resource
of the account, outlives the run and works from any machine.

**A header-only path exists, and it is brittle.** Measured on agy 1.6.0 with playpen at 10c6954: a
confined agy whose login file holds only the phantom, with a far expiry, completes a real prompt
through ordinary routes on its API hosts, and never calls the token endpoint. But a `401` makes agy
refresh. One host without a route answers `401`, agy presents the phantom to the token endpoint,
the provider answers `invalid_grant`, and every later request of the run fails. The phantom has
also gone upstream in that request body. With the answer in place, that refresh gets the phantom
back and only the unrouted host stays unauthenticated.

**Minting stays outside.** Two shapes were possible. In the other, the broker forwards the agent's
own refresh, swaps the refresh token in the body, reads the response and keeps the real access
token. That makes the broker a token store that the agent drives. Here the minter still mints, the
supervisor still renews, and the broker's new surface is one synthesized response.

**It is a protocol, not a provider.** The broker already acts on HTTP's own meaning of
`Authorization` ([spec §7.3](../spec.md#73-session-phantom)). A refresh grant and its response are
RFC 6749's, the same at every provider. The broker knows no provider's fields, and a provider that
needs one is a finding to bring back, not a quirk to build in.

**The request must present the phantom.** The broker's port is on the host's shared loopback. An
answer given to any caller would hand the phantom, and with it every route of the run, to any
process on the host.

## Considered Options

- **Forward the refresh and capture the response.** Rejected: see *Why*. Its one advantage is that
  the minter needs no client secret; a minter that has the host's own agent refresh gets the same.
- **Header-only, with no answer.** Rejected as the whole solution: one missing route ends the run
  and sends the phantom upstream.
- **Answer any refresh on the route, phantom or not.** Rejected: it gives up the outward half of
  the phantom.
- **Built into the kind table for agy.** Rejected: routes and minters are per provider, never per
  kind ([ADR 0018](0018-playpen-authenticates-outside-the-boundary.md)), and the next agent that
  refreshes for itself reuses the route field.
- **playpen writes the agent's login file.** Rejected for now: it needs the file's format, and two
  measurements of one agy version already disagreed on a file name. A launch wrapper inside the
  boundary reads the phantom from the delivery variable and writes the file; the recipe is the
  operator's, documented and exercised by the liveness suite.

## Consequences

- **ADR 0018's "no interception of a token endpoint" no longer holds without exception.** A token
  endpoint named by an `answer` route is answered for a request that presents the phantom. "No
  capture" and "no playpen-owned token store" still hold.
- **playpen ships a refreshing minter for agy.** ADR 0018 and [spec §7.5](../spec.md#75-subscription-logins)
  ship none because Anthropic's refresh tokens are single-use. Google's are not, so the rule
  narrows to single-use refresh tokens. The minter has the host's own `agy` refresh its login, then
  reads the host's store; it holds no client secret.
- **ADR 0033's rule stays, with no member.** A kind with no phantom path may still keep its login
  inside. agy is no longer one.
- **The real login is the host's own**, made natively outside. A confined run acts as that Google
  account; which account that is stays the operator's choice.
- **Two launches of one profile and kind can race on the login file**, which they share
  ([ADR 0021](0021-agent-state-belongs-to-the-profile.md)). The later write can reach the earlier
  agent before it has read the file. That run then presents another run's phantom and gets the
  provider's `401`. It fails closed, and it is a named residual. After start there is no race: agy
  reads the file once.
- **A phantom in a request body still goes upstream where no `answer` route claims it.** The broker
  forwards a body verbatim everywhere else. It is a named residual.
- **A confined `agy login` still works**, and would put a real login inside. playpen confines no
  network, so it cannot prevent it; the launch wrapper overwrites that file at the next launch.
