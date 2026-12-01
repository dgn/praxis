# Exchange Core

`crates/protocol/src/http/exchange/` holds the rules about one proxied HTTP
exchange that do not depend on the network backend. The
[Pingora handler](pingora-handler-lifecycle.md) and the
[hyper backend](hyper-backend.md) translate their own types into plain
`http` values, ask this module, and carry out the answer.

## The rule

A decision about an exchange is written once, in `exchange`, as a function
of plain values. An adapter hook does three things: translate, ask, act.

- A rule takes `http` types and small enums, never a session or a backend
  error. That makes it testable with a table of cases, without a proxy.
- Consumers ask a value what to do; they do not compare its variants. A
  match inside `exchange` is exhaustive, so a new variant must state its
  policy there and no consumer changes.
- An adapter keeps only what is specific to its transport: reading and
  writing heads and bodies, its error type, its connection handling.

## Modules

| Module | Decides |
| ------ | ------- |
| `fault` | `ExchangeFault`: why an exchange that reached an upstream did not end as that upstream's answer, and what retry, passive health and the attempt spans do about it. Recorded once on the request context with `fail_exchange`. |
| `response_head` | Whether a body follows a response head, and the framing an HTTP/1.1 client needs after response filters ran. |
| `switch` | Admission of a `101 Switching Protocols` response, as the upstream sent it and again after response filters. Pingora only until the hyper backend tunnels upgrades. |
| `passive_health` | What a finished exchange says about its endpoint: skip, success or failure. |

## Adding a rule

1. Write the decision in `exchange` with a table test of its cases.
2. Call it from each adapter hook that reaches that point of the exchange.
3. Test each adapter only for carrying the decision out, not for the cases.

A new way for the proxy to fail an exchange is a new `ExchangeFault`
variant. Its policy methods are the only place that names it besides the
site that raises it.

## Not yet moved

The handler modules below are still shared from
`http::pingora::handler` and mix rules with Pingora calls. Each is a
candidate for the same split:

- `retry_util`, `retry`: retry eligibility and replay safety.
- `fail_to_proxy`: the client reply for a proxy error.
- `request_filter`, `request_body_filter`, `response_body_filter`: body
  mode and pipeline result handling.
- `hop_by_hop`, `via`, `response_trailers`: header rules, already free of
  Pingora types in most of their functions.
- `PingoraRequestCtx`: the per-request state both backends share. Its
  outcome fields (`pending_rejection`, `rejection_cleanup_pending`,
  `error_type`, `ended_by_client`) belong behind `ExchangeFault` and a
  single outcome value.

## Related

- [Pingora Handler Lifecycle](pingora-handler-lifecycle.md): the hooks that
  call into this module.
- [Hyper Backend](hyper-backend.md): the second adapter.
