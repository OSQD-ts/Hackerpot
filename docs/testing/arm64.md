# The arm64 image

The linux/arm64 image built and run on an amd64 machine under QEMU, with every check the amd64 image
gets.

← [Documentation](../index.md) · [Testing](index.md)

---

Every release publishes the image for linux/amd64 and linux/arm64, but the arm64 half is otherwise
only ever built, never run, before somebody pulls it onto a Graviton instance or a Raspberry Pi. A
native module that failed to build, a base image digest that names the wrong architecture, or a
healthcheck that never passes would first show there.

## Running it

```bash
docker run --privileged --rm tonistiigi/binfmt --install arm64   # once per boot, if QEMU is not registered
bash scripts/arm64-it.sh
HP_IT_IMAGE=hackerpot:arm64 bash scripts/arm64-it.sh             # an arm64 image already built
```

[`scripts/arm64-it.sh`](../../scripts/arm64-it.sh) needs Docker with buildx and a QEMU aarch64
interpreter registered with `binfmt_misc` (the `tonistiigi/binfmt` line above, or the
`qemu-user-static` package on Debian and Ubuntu). Without them it prints `skipped:` and what is
missing, and exits 0. On an arm64 machine it runs natively.

It builds the image with `docker buildx build --platform linux/arm64 --load`, checks that the image
says `arm64` and that Node inside it reports `process.arch` as `arm64`, and then runs
[`scripts/image-it.sh`](../../scripts/image-it.sh) against it with `HP_IT_PLATFORM=linux/arm64`:
the decoy answers and its hit reaches `/data`, the SSH honeypot greets, `/ready` and the management
API answer, `hackerpot healthcheck` passes and Docker reports the container healthy, the process
runs as uid 65532, the root filesystem refuses writes, there is no shell and no setuid file, and the
capability and seccomp state is as the deployment docs promise.

Emulation is slow: an arm64 build takes several times longer than a native one, and the service
needs tens of seconds to start. `HP_IT_WAIT` (default 180 here, 30 natively) is how long the checks
wait. If the shipped seccomp profile refuses a system call QEMU itself makes, the container dies at
start; `HP_IT_SECCOMP=unconfined` separates that from a real problem, since the profile is written
for the service, not for an emulator translating it.

## In CI

The Integration workflow's `arm64` job runs it nightly and on demand, after
`docker/setup-qemu-action` and `docker/setup-buildx-action`, with `HP_IT_WAIT=240`.

## Related

- [Integration tests](integration.md#the-image-the-release-steps-fips-and-the-browsers) — the native image checks
- [Supply chain](../operations/supply-chain.md) — how the multi-platform image is built and signed
