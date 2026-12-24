# Running Sulayi in CI

Sulayi is a command-line tool with exit codes, so any CI system can run it. This page
shows GitHub Actions; the same steps apply elsewhere.

A CI job assesses an instance of **your** application that the job itself starts. Never
point it at an environment you do not own, and never at production.

Start from a `sulayi.yaml` that already works on your machine: the
[assessment guide](assessment-guide.md) shows how to write one. Sulayi reads it from the
directory the job runs in.

## What a run leaves behind

Each run writes a directory under `.sulayi/runs/<run-id>/` (or `-o <dir>`):

| File | For |
|---|---|
| `report.json` | the authoritative report; everything else is derived from it |
| `report.sarif` | code-scanning upload (SARIF 2.1.0) |
| `report.md` | a job summary or a pull-request comment |
| `report.html` | one self-contained page with no script and no external resource |
| `requests.jsonl` | every request sent, including those from external engines |

The exit code decides the job (see [Exit codes](../README.md#exit-codes)): `1` means a
finding exceeded the policy in `sulayi.yaml`; `3` and `4` mean the run established
nothing or did not finish, and should fail a job as surely as a finding does.

Two problems do not change the exit code, so a job that uses test accounts should check for
them in the report. An account that could not sign in takes its checks with it, and the run
can still exit `0`. A record that was not removed, or a fixture not restored, is reported
as incomplete cleanup:

```sh
jq -e 'all(.identities[]; .usable and .liveness == "good") and
       (.cleanupIncomplete | length == 0)' .sulayi/runs/*/report.json
```

This expects one run in the directory, and a `liveness` route on every account.

## Only new findings fail the build

Pass the `report.json` of an accepted run as a baseline. A finding with the same id is
reported again, marked `inBaseline`, and does not fail the run; any other finding still
does. Ids are compared only between reports of the same format version, so a baseline
from an older Sulayi is refused rather than read as empty, which would make every
finding new.

```sh
sulayi attack http://127.0.0.1:8000 --profile safe --baseline .sulayi-baseline/report.json
```

Commit the baseline, or keep it as an artifact of your default branch, and replace it
deliberately when you accept what it contains. A baseline lists weaknesses you have not
fixed: in a public repository, both of those would publish them.

## GitHub Actions

Pin every action by commit SHA in your own workflow; a tag can be moved.

```yaml
name: sulayi
on: [pull_request]
permissions:
  contents: read
  security-events: write   # only for the SARIF upload
jobs:
  assess:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@<sha>
      - uses: actions/setup-go@<sha>
        with:
          go-version: stable
      - name: start the application
        run: docker compose up -d --wait        # however your application starts
      - name: install sulayi
        run: go install github.com/jaylordibe/sulayi/cmd/sulayi@<version>
      - name: assess
        run: |
          sulayi attack http://127.0.0.1:8000 --profile safe -o "$RUNNER_TEMP/sulayi" \
            --baseline .sulayi-baseline/report.json
      - name: summary
        if: always()
        run: cat "$RUNNER_TEMP"/sulayi/runs/*/report.md >> "$GITHUB_STEP_SUMMARY"
      - uses: github/codeql-action/upload-sarif@<sha>
        if: always()
        with:
          sarif_file: ${{ runner.temp }}/sulayi/runs
      - uses: actions/upload-artifact@<sha>
        if: always()
        with:
          name: sulayi
          path: ${{ runner.temp }}/sulayi/runs
```

To test with accounts, store each credential as a repository secret and give it to the
`assess` step under the name `sulayi.yaml` references. No `--env` file is needed:

```yaml
        env:
          ALICE_EMAIL: ${{ secrets.ALICE_EMAIL }}
          ALICE_PASSWORD: ${{ secrets.ALICE_PASSWORD }}
```

The example's `--profile safe` creates no `records`; if you declare them, use `standard`
against the instance the job started. GitHub does not pass secrets to workflows from forks, so those runs lose every check that
needs an account. The uploaded run directory holds evidence and the request log, and anyone
who can read the repository's workflow runs can download it: upload only `report.sarif` and
`report.md` if that is too many people.

External engines run on a GitHub-hosted runner, which has Docker: add
`sulayi engines install <engine>` before the assessment for each one you want. They run
only as containers pinned by digest, behind Sulayi's own gateway (ADR-0030).

`--profile safe` sends nothing that changes state. `standard` and `aggressive` need an
application whose data the job can afford to change; read [Safety](../README.md#safety)
first.
