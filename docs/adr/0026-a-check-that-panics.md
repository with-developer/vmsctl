# 0026. A check whose evaluation panics is an ERROR that nothing hides

- Status: Accepted (amends [0006](0006-rule-format-evaluation-results.md), §5 and §6)
- Date: 2026-12-24

## Context

A collector that panics gives failed facts, but a panic in the evaluation of one check ended the scan of every other one (#563,
#566). ADR 0006 does not say what such a check is. cel-go recovers from a panic inside an expression itself and gives an error with
what the panic said, which can hold a value of the host; in the `show` of a manual check, that error left the check `MANUAL`.

## Decision

- A panic while a check is evaluated, inside CEL or in our code, makes that check `ERROR`, and the scan goes on. The reason names
  the check and says that it is a bug of vmsctl to report. It never has what the panic said.
- That holds for a `violations` check where another element already matched, too. An *error* of an expression leaves that `FAIL`
  (ADR 0006 §3); after a panic, nothing the evaluation gave is relied on.
- No waiver covers such a check, `errors: true` included: that accepts that a check cannot run on a host, not a bug of vmsctl. An
  attestation applies to `MANUAL` results only, and a control waiver never applies with a check that is `ERROR`, as before.
- A rule test whose evaluation panics fails, whatever it wants.

## Consequences

- One bad rule of a policy pack costs its own check and no other.
- Until the bug is fixed, the way around such an `ERROR` is a profile without the check.
- A collector that panics is as before: the checks that read it are `ERROR`, and `errors: true` covers them.
  Its error names the collector and, like the reason above, never has what the panic said. Nor does the error of the image
  loader, or the server's log of a request whose handler panicked (#569).
