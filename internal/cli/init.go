package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
)

//go:generate true

// exampleConfig is written by `sulayi init`. It is deliberately commented, because
// a security tool's configuration is where a user decides what may be attacked.
const exampleConfig = `# sulayi.yaml — Sulayi assessment configuration
#
# Sulayi assesses applications you own or are explicitly
# authorized to test.
apiVersion: sulayi/v1alpha2

target:
  # The application under assessment. Its origin is always in scope.
  baseURL: http://localhost:3000
  name: my-application

scope:
  # Scope is an allowlist. Nothing outside it is ever contacted; anything
  # discovered outside it is recorded and left alone.
  include: []
  #  - scheme: https
  #    host: api.example.com
  #    ports: [443]
  #    pathPrefix: /v2/

  # Required to assess a loopback or RFC1918 target. Sulayi sets
  # this automatically when the target you pass on the command line is
  # loopback.
  allowPrivateAddresses: true

assessment:
  # safe       — reconnaissance and read-only checks; nothing state-changing
  # standard   — also state-changing requests, but only against the exact
  #              fixtures registered below with disposable: true (default)
  # aggressive — may change or destroy any in-scope data; requires
  #              target.disposable: true and a confirmation naming the target
  profile: standard

  # Hard limits on the whole assessment. A small allowance above maxRequests is
  # reserved for restoring fixtures; restoration is attempted, never guaranteed.
  maxRequests: 1000
  maxDurationMinutes: 30

  # Operations that change state despite a read-only method (GET /logout is the
  # usual one). They are treated as state-changing whatever their method.
  # stateChangingOperations: ["GET /logout"]

  concurrency: 4
  requestsPerSecond: 10
  timeoutSeconds: 20

  # Operations that must never be exercised, by operation id ("POST /orders").
  excludeOperations: []

  # Skip routes that look like authentication. Sweeping these with
  # unauthenticated requests can lock real accounts.
  excludeAuthEndpoints: true

identities:
  # A security principal Sulayi may act as. An identity is not a
  # credential: only a reference to where the credential lives is configured
  # here, so that this file can be committed and reviewed safely.
  #
  # With an identity, the declared-auth check can compare an anonymous response
  # against what a legitimate caller receives, which is the only way a finding
  # reaches "confirmed". Without one, findings stay "suspected" and say so.
  #
  # Types are login (sign in through the application's own login), bearer and
  # apiKey (a token you supply). OAuth2 authorization flows, OIDC, MFA and
  # browser login are not supported. Credentials can live in a git-ignored file
  # passed with --env; only the names referenced here are read from it.
  []
  # - id: alice
  #   role: member                    # reported only; grants nothing
  #   authentication:
  #     type: login
  #     login:
  #       path: /api/auth/login       # a path on the target, never a URL
  #       # form: true                # send a URL-encoded form instead of JSON
  #       body:
  #         identifier: { env: ALICE_EMAIL }
  #         password: { env: ALICE_PASSWORD }
  #       session:
  #         bearer: /accessToken      # JSON pointer to the token; or: cookies: true
  #       # For a cookie session with a CSRF cookie:
  #       # preflight: { method: GET, path: /csrf-cookie }
  #       # csrf: { cookie: XSRF-TOKEN, header: X-XSRF-TOKEN }
  #   # Needed to notice an expired session and sign in again (on 401 or 419,
  #   # at most three times a run; the failed request is never replayed).
  #   liveness:
  #     method: GET
  #     path: /api/users/me
  #
  # - id: admin
  #   label: Administrator
  #   authentication:
  #     type: bearer
  #     credential:
  #       env: SULAYI_ADMIN_TOKEN     # or: file: /run/secrets/admin-token
  #   # A safe, authentication-requiring operation used to check that the
  #   # credential is still valid. Strongly recommended: without it, a token
  #   # expiring mid-run cannot be detected, and every result that depended on
  #   # it would silently rest on a dead credential.
  #   liveness:
  #     method: GET
  #     path: /api/me
  #     expectStatus: [200]
  #
  # - id: service
  #   authentication:
  #     type: apiKey
  #     header: X-API-Key            # validated as an HTTP header name
  #     credential:
  #       env: SULAYI_SERVICE_KEY


access:
  # The declared access policy: which routes require authentication and which
  # are public, as path patterns (* is one segment, a trailing ** any number).
  # It is the oracle for routes no specification describes, and lets findings
  # against them be confirmed — by the usual verification, never by the policy
  # itself. Public patterns are exceptions to protected ones.
  {}
  # protected: ["/api/**", "/dashboard"]
  # public: ["/api/health", "/api/auth/**"]
resources:
  # Concrete resources known to belong to an identity, used to test whether a
  # non-owner can reach or change them. Without a fixture, addressing
  # /api/orders/{orderId} means inventing an identifier and reading a 404 that
  # says nothing about authorization.
  #
  # A cross-owner test needs two identities: the owner and somebody who is not.
  []
  # - id: order-alice
  #   type: order
  #   owner: alice                 # must be an identities[].id
  #
  #   # Required. "denied" means non-owners must not reach it, which is the
  #   # boundary to test. "allowed" means it is legitimately shared, so a
  #   # non-owner reaching it is expected and is never reported.
  #   #
  #   # There is no default: whether a resource is private is a statement about
  #   # your application, and assuming it would report every deliberately
  #   # shared record as a broken access control.
  #   crossOwnerAccess: denied
  #
  #   # Values that fill the operation's declared path parameters. Each fills
  #   # one path segment; separators and URL delimiters are refused.
  #   values:
  #     orderId: "abc123"
  #
  #   # Optional. Narrow which operations and which non-owners are used.
  #   # operations: ["GET /api/orders/{orderId}"]
  #   # nonOwners: [bob]
  #
  #   # Optional. Enables cross-owner write testing. Under the default standard
  #   # profile it runs only when this exact record is declared disposable test
  #   # data, and only the exact bound request, changing only these fields, is
  #   # permitted. Otherwise it needs the aggressive profile. A write is confirmed
  #   # only by re-reading as the owner: an HTTP success never confirms one. The
  #   # changed fields are restored afterwards; restoration is attempted, not
  #   # guaranteed, and the report says whether it worked.
  #   # disposable: true
  #   # mutation:
  #   #   values:
  #   #     status: "sulayi-marker"

adapters:
  # Framework adapters read your application's own source and report what it
  # expects to enforce — which operations require authentication, which have an
  # authorization control. That gives the oracle information OpenAPI cannot
  # express, and makes operations testable that were previously untestable.
  #
  # An adapter fact is an expectation, never evidence. Whether a control
  # actually works is established by the runtime checks, not by reading source.
  #
  # Adapters are opt-in. Nothing runs unless you name it here.
  use: []
  # sourceRoot: ../my-application
  #
  # "none" (the default) permits only adapters that do not execute your
  # application's code. "execute-target-code" authorises framework-native
  # introspection — 'artisan route:list' boots the whole framework and runs
  # every service provider; importing a NestJS module executes it. Higher
  # fidelity, and a real decision.
  # trust: none
  #
  # use:
  #   - name: laravel
  #     path: ./dist/sulayi-adapter-laravel
  #   - name: nestjs
  #     path: ./dist/sulayi-adapter-nestjs
  #     # The adapter's environment is built from nothing. Name a variable here
  #     # to forward it; this tool's own credentials can never be forwarded.
  #     # passEnv: [HOME]

engines:
  # External scanning engines. Sulayi does not reimplement Nuclei's
  # templates, ZAP's active scanner or Trivy's vulnerability database; it runs
  # them inside your authorization boundary, records where every result came
  # from, and is explicit about what did not run.
  #
  # Every engine result is recorded as OBSERVED. A scanner saying "critical" is
  # that scanner's opinion of its own rule, not evidence that your application
  # is exploitable, and two scanners agreeing is not evidence either. Nothing
  # here can fail your build on its own.
  #
  # Engines run as containers pinned by digest, with no network of their own,
  # on Docker or Podman. They are installed only when you ask:
  #   sulayi engines list            what exists and what each one adds
  #   sulayi engines install trivy   pull, download and verify one
  # An installed engine runs when the assessment can use it (Trivy and Gitleaks
  # need sourceRoot; source analysis also needs rules). enabled: false keeps
  # one off; enabled: true requires it, so its absence is reported as blocked.
  # An engine that is missing, crashes or times out is reported in the run,
  # never as a clean result.
  #
  # Nuclei, ZAP and Schemathesis reach the target only through Sulayi's own
  # gateway, a container with no network that hands each request to Sulayi's
  # client, so scope, the profile and the request log apply to them as to every
  # check. Together they may use at most half of maxRequests, so the native
  # checks keep the rest. Sulayi starts the gateway for the run and checks its
  # isolation first; a build without a gateway image, or a machine where
  # isolation is not shown, does not run them. They send as an anonymous visitor.
  {}
  #
  # sourceRoot: ../my-application   # for engines that read code
  #
  # trivy:                          # dependencies and infrastructure-as-code
  #   severity: [high, critical]
  #
  # gitleaks:                       # secrets in the checkout and its history
  #   enabled: false
  #
  # sast:
  #   engine: opengrep              # or semgrep
  #   # Must be a local path. Sulayi ships no rules and will not pull them
  #   # from a registry.
  #   rules: ./sast-rules
  #
  # nuclei:
  #   # Optional. Without it, the registry's pinned template corpus is used.
  #   templates: ./nuclei-templates
  #   rateLimit: 50
  #
  # zap:
  #   # "active" runs the active scanner, which sends attack payloads, and
  #   # needs profile: aggressive.
  #   mode: passive
  #
  # schemathesis:                   # needs discovery.openAPIFile
  #   enabled: false

discovery:
  # Sulayi derives expectations from the application's own
  # specification. Give it one, or let it probe the usual locations on the
  # target's origin.
  openAPIFile: ""
  openAPIURL: ""
  probeWellKnownPaths: true

  # The crawler finds routes without a specification: GET only, on the
  # target's own origin, as the anonymous caller and as each identity. It
  # never submits a form, runs no script and never requests a sign-out or
  # other authentication route. A route reached only while signed in is
  # given an inferred expectation, whose findings stay suspected.
  crawl:
    enabled: true
    # maxPages: 50     # per identity
    # maxDepth: 3      # links followed from the root

outcome:
  # Real applications rarely follow textbook status codes. If yours publishes a
  # stable machine-readable error code, point Sulayi at it: it is
  # a far more reliable signal than the status, and it prevents both false
  # positives and false negatives.
  errorCodePointer: ""      # e.g. "/errorCode"
  deniedCodes: []           # e.g. ["PERMISSION_DENIED", "FORBIDDEN"]
  notFoundCodes: []         # e.g. ["RESOURCE_NOT_FOUND"]

policy:
  # When a run fails the build. Severity thresholds; empty disables a rule.
  #
  # Suspected findings count by default. A suspected finding is unverified by
  # definition, but Sulayi cannot reach "confirmed" without
  # credentials, so gating only on confirmed findings would exit 0 on a real
  # bypass.
  failOnConfirmed: low
  failOnSuspected: high

environment:
  # State how this environment differs from production. These are recorded as
  # facts on the report; Sulayi does not invent a fidelity score.
  name: local
  differences:
    - "rate limiting: relaxed for assessment"
    - "data: synthetic"

output:
  dir: .sulayi
`

func newInitCommand(stdout, stderr io.Writer) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Write a commented sulayi.yaml",
		RunE: func(cmd *cobra.Command, args []string) error {
			const path = "sulayi.yaml"
			if _, err := os.Stat(path); err == nil && !force {
				return fail(ExitUsage, "%s already exists; pass --force to overwrite", path)
			}
			if err := os.WriteFile(path, []byte(exampleConfig), 0o600); err != nil {
				return fail(ExitInternal, "cannot write %s: %v", path, err)
			}
			fmt.Fprintf(stdout, "Wrote %s\n\nNext:  sulayi attack http://localhost:3000\n", path)
			return nil
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "overwrite an existing sulayi.yaml")
	return cmd
}
