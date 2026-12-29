# Hardware, network and shared HSMs

The action tests a PKCS#11 module on the runner; the module may talk to a server.

- **A server that runs in a container** (NetHSM's test image, other KMS emulators): run it as a
  [service container](https://docs.github.com/actions/using-containerized-services), provision
  it in one step, point the provider's client configuration at it through `env`, then call the
  action. See [network-hsm.yml](../examples/network-hsm.yml).
- **A real shared server** (a team HSM, a cloud KMS):
  - Reach it from a self-hosted runner if it is not on the internet.
  - Keep credentials in secrets and write them to a client config file at run time.
  - Serialize runs against one server with a workflow `concurrency` group.
  - Start with `marker: smoke` and review the test list first (see
    [Profiles](../README.md#profiles) for what each marker runs). Destructive tests (for example token
    re-initialization) need `--destructive` in `args`. Never add it for a shared token. If such a
    test cannot set the old PIN again, the log shows the new one, so that you can still log in.
    Some tests log in with a wrong PIN on purpose: on a token with a low retry limit, use
    a dedicated test token.
  - Allow longer timeouts and prefer report-only comparisons (`fail-on-findings: false`).
  - A run creates objects on the token and removes them. If one is left after a crash,
    `pkcs11-check cleanup` lists it and removes it with `--remove`.

**Time limits:** a composite action cannot time out its own steps, so bound the run from the
workflow: set `timeout-minutes` on the job, pass a per-test timeout with `--timeout` in
`args` (seconds, 180 by default), and serialize runs against one server with a `concurrency`
group whose `cancel-in-progress` is `false`, so a running test is never cancelled; at most
one run waits, and a newer run replaces the waiting one. Both HSM examples show the three
together.
