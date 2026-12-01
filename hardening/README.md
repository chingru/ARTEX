# hardening — operator approval for third-party code

Opt-in intercept rules that pause the agent and ask the operator before it
**acquires** third-party code — downloads from code/exploit hosts, `git clone`,
and package installs — plus a `third-party-code-review` skill that tells the
agent to hash, blocklist-check, read and summarize the code before running it.

These rules are **not** seeded by the application; nothing changes until you
apply them. Code the agent writes itself is not gated — only the point where
untrusted code enters.

> **Already default-on, not in this pack:** two rules that used to live here —
> **remote content piped straight into a shell** (`curl | bash`, `sh -c
> "$(curl …)"`, `base64 -d | sh`) and **reading the server keys / DSN**
> (`/app/keys/`, `/proc/<pid>/environ`, `ARTEX_PG_DSN`, `ARTEX_SECRET_KEY`) —
> now ship as enforced `[built-in]` **deny** rules on every deployment
> (`db.seedDefaultInterceptRulesV4`). The pipe-to-shell rule was an `ask` here;
> as a built-in it is a hard `deny`, because a decoy page or fake error message
> that tells the agent to pipe a script into a shell is prompt injection, not a
> request an operator should be nudged into approving. The legitimate path
> (download to a file → review → run the file) is unaffected.

The agent guard applies the direct-execution deny before configurable intercept
rules, the model judge and target approval. It applies to `Bash`, `shell_open`
and the text and paste fields of `shell_send`, even if the corresponding database
rule is disabled.

Every `shell_send` also requires a separate operator approval. A persistent terminal
can carry state between calls, and keys and raw bytes are evaluated in that state.
The approval covers one write, and the guard denies it after 60 seconds without a
decision. The approval record contains the submitted terminal input. These controls
cover recognizable execution patterns and interactive writes. Downloaded files and
programs launched by Bash still depend on execution isolation.

Apply (idempotent; restarts the `artex` service so the interceptor reloads its
rule cache):

    ./hardening/apply-intercept-rules.sh

Requests from the opt-in pack show up under Intercept → pending in the console.
With no decision in 30 minutes the request is denied (the agent gets the refusal and takes another
path). Change the timeout or action in the console or in `intercept-rules.sql`.

## What this is and is not

- **Priority.** The rules are priority 70, **below** the built-in destructive
  denies (80/90/100). `intercept.Match` returns the first rule in priority-DESC
  order, so a command that is also destructive (e.g. `pip install x && curl -X
  DELETE ...`) still hits the built-in DELETE deny first instead of being
  downgraded to an approval.
- **Tripwire, not a boundary.** The regexes match the raw `tool_input` JSON on a
  best effort. They have bypasses and false positives — listed in
  `skills/third-party-code-review/SKILL.md`. The real control is the human
  decision on what they catch; the skill is what makes the agent behave when they
  do not.
- **Enforced denies live in the app now.** Reading `/app/keys/*`,
  `/proc/<pid>/environ` or the DSN, and piping remote content into a shell, are
  default-on `[built-in]` denies (see the note above), not part of this pack.
  The SHA-256 blocklist and the acquisition asks here are agent discipline plus
  a human decision.
- **Target-only mode.** These runs apply the mandatory shell policy, built-in
  denies and the target gate. The acquisition approvals in this pack apply in
  full intercept mode.

## Tests

`hardening/rulecheck_test.go` parses the `[hardening]` rules straight from
`intercept-rules.sql`, runs them through `intercept.Match` (Go RE2), and
asserts the positive matches, closed bypasses, documented open bypasses/false
positives, and priority precedence below the built-in destructive denies:

    go test -v ./hardening
