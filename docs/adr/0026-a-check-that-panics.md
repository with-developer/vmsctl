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

## Amendment: where the panic was, and the server's background work (2026-12-25, issue #596)

A report of such an error could not be acted on: it named the check or the collector, not the place in the code.

- The reason of the check, the errors of a collector and of the image loader, and the server's log now end with the innermost functions
  of vmsctl on the stack, at most five, with their files and lines. They are read from the program, not from the panic or the arguments of
  the functions, so they hold no value of a host. Of a panic inside CEL, which cel-go recovers from itself, the place is the evaluation of
  the expression.
- A panic in the background work of the server (pruning, reading the trend, the webhook) ended the server, with the panic's text on standard
  error. It is now logged like that of a request, and the server goes on. Receiving and showing results is what the server is for, and
  none of that work is needed for it. Ending would not repair anything: the same data makes the work panic again after a restart, so one row
  could keep the whole fleet from reporting. After a panic in vmsctl's own code, going on is as after an *error* of that work: what it
  writes is in transactions, which are rolled back, and it is tried again when it is due. An event that was delivered is remembered at
  once, so it is not sent again. The price is that work which panics every time is not done, and only the log says so.
- A panic inside the database driver is the exception: `database/sql` does not give the connection back, and the server has only one, so it
  would stay up and answer nothing. The server then ends with an error, and the service manager starts it again.
- A stored result whose reading panics during an upgrade stays as it was, and the database opens: waivers of the server do not apply to it,
  and the next start reads it again. To refuse to start would lock the fleet out until a fixed release, since an earlier one does not
  open the upgraded database; to take its facts for unreadable would last beyond the fix.
- `vmsctl server verify` goes on after a panic over one stored result, too (issue #627). It says which results it could not check and where
  the panic was, and ends with an error: such a result is not verified, and nothing is said against it either. A panic anywhere else in its
  checks, or one of the driver that loses the connection, ends that check with an error of the same kind, after what it found until then.
