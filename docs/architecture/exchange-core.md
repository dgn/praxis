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

Decisions, each a function of plain values with a table test:

| Module | Decides |
| ------ | ------- |
| `fault` | `ExchangeFault`: why an exchange that reached an upstream did not end as that upstream's answer, and what retry, passive health and the attempt spans do about it. Recorded once on the request context with `fail_exchange`. |
| `response_head` | Whether a body follows a response head, and the framing an HTTP/1.1 client needs after response filters ran. |
| `switch` | Admission of a `101 Switching Protocols` response, as the upstream sent it and again after response filters. Pingora only until the hyper backend tunnels upgrades. |
| `passive_health` | What a finished exchange says about its endpoint (skip, success or failure), and recording it. |
| `via` | The `Via` field to forward. |
| `headers` | Hop-by-hop and reserved-header stripping on plain header maps. |
| `reply` | The client reply for a classified proxy error, and the gRPC answers that stand in for one. |

Shared machinery both backends run over the request context:

| Module | Does |
| ------ | ---- |
| `context` | `RequestCtx`, the per-request state. `pingora::context::PingoraRequestCtx` is the same type under its original name. |
| `inbound_admission`, `max_forwards`, `path_traversal` | Admit or refuse an inbound request. |
| `request_utils`, `request_head`, `pre_read`, `header_mutations`, `request_pipeline`, `body_handling` | The request phases: span, head filters, `StreamBuffer` pre-read, header mutations, the pipeline run. |
| `request_body`, `response_body`, `response_filters`, `response_trailer_filter`, `body_util` | The body and response pipelines. |
| `terminal_responses` | Prepare a response the proxy itself answers with. |
| `upstream_attempt`, `upstream_request`, `retry` | Prepare an upstream attempt, and the retry engine. |
| `response_trailers` | Capture how a gRPC call ended. |
| `attempt_spans`, `spans`, `request_metrics`, `logging_util` | Spans, metrics and completion observers for one request. |

## The boundary

- The hyper backend imports nothing from `http::pingora`. It uses
  `http::exchange`, `http::metrics` and `http::health`.
- `http::exchange` imports nothing from `http::pingora` and names no
  Pingora library type. A few items in it are compiled only for Pingora
  because only that backend uses them yet (the upgrade faults, `switch`,
  event-stream reframing, some context fields).
- A handler module that keeps the name of a moved one (`retry_util`,
  `health_util`, `via`, `request_body_filter`, `request_filter::pipeline`,
  ...) holds the Pingora side only: functions that take a Pingora session,
  error or header, and the tests that drive them. It re-exports the moved
  rules so the hooks read as before.
- Under a hyper build `http::pingora::handler` still exists, for one public
  path: the upstream retry gate that integration tests arm.

## Adding a rule

1. Write the decision in `exchange` with a table test of its cases.
2. Call it from each adapter hook that reaches that point of the exchange.
3. Test each adapter only for carrying the decision out, not for the cases.

A new way for the proxy to fail an exchange is a new `ExchangeFault`
variant. Its policy methods are the only place that names it besides the
site that raises it.

## Not yet done

Moving code behind the boundary did not by itself turn every hook into
translate, ask, act. What remains:

- Most moved modules still take the whole `RequestCtx`. Only `fault`,
  `response_head`, `switch`, `passive_health::observe`, `via` and `reply`
  are decisions over plain values with table tests.
- `RequestCtx` still carries Pingora's way of passing a rejection across
  its error boundary (`pending_rejection`, `rejection_cleanup_pending`).
- The error tables. Each backend maps its own error type to a client
  reply, a span label, a metric label and a retry outcome; a shared failure
  kind would let those four tables exist once.
- The sub-request client in `praxis-core`, which hedged attempts and
  callouts use, applies its own copy of some of these rules.
- Unit tests of the moved rules mostly stayed with the Pingora modules
  they were written in, and run through Pingora types.

## Related

- [Pingora Handler Lifecycle](pingora-handler-lifecycle.md): the hooks that
  call into this module.
- [Hyper Backend](hyper-backend.md): the second adapter.
