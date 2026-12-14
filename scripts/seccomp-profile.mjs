#!/usr/bin/env node
// Derives deploy/security/seccomp-hackerpot.json from the container runtime's default seccomp
// profile (moby/profiles seccomp/default.json, the one Docker, containerd and Kubernetes'
// RuntimeDefault use), minus what a Node.js service that drops every capability never calls.
//
//   node scripts/seccomp-profile.mjs <path to upstream default.json> [--check]
//
// The upstream file is fetched by hand and checked against the SHA-256 below (see
// docs/operations/supply-chain.md, "Seccomp profile"): this script never downloads anything.
// --check exits non-zero when the committed profile differs from what it would write.
//
// What it changes, and why each is safe for this service:
//
// - Flat, not conditional. The upstream file grants some syscalls only with a capability
//   (`includes.caps`) or above a kernel version. Kubernetes runtimes read a Localhost profile
//   with differing support for those conditions, so the output has none: the capability-gated
//   groups are left out, because the container runs with every capability dropped and could
//   not use them anyway (NET_BIND_SERVICE, the only one the chart may add, gates no syscall).
// - x86_64 and aarch64 only, without their 32-bit compat ABIs (x86, x32, arm). The image is
//   built for linux/amd64 and linux/arm64; a 32-bit syscall from inside it is never Node's.
// - socket(2) for AF_UNIX, AF_INET, AF_INET6 and AF_NETLINK (getifaddrs, behind
//   os.networkInterfaces) only; socketpair(2) for AF_UNIX only. Upstream also admits two
//   dozen rarer families (AF_RDS, AF_TIPC, AF_X25, AF_CAN, …) whose kernel code has had its
//   share of privilege-escalation bugs and which nothing here opens.
// - Not allowed at all: ptrace and process_vm_readv/writev (upstream allows them unprivileged
//   on kernels >= 4.8), System V IPC and POSIX message queues, Linux AIO (libuv uses its own
//   thread pool, not io_submit), vmsplice, remap_file_pages, name_to_handle_at, fanotify_mark
//   and modify_ldt.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";

// moby/profiles seccomp/default.json as fetched on 2026-12-13 (matches Docker 29.8's built-in profile).
export const UPSTREAM_SHA256 = "3320527d4568265ac97a077609b1bfd4cfd0d789eeb9239b7e094b1526675406";
const OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "deploy", "security", "seccomp-hackerpot.json");

const REMOVED = new Set([
  "ipc",
  "msgctl", "msgget", "msgrcv", "msgsnd",
  "semctl", "semget", "semop", "semtimedop", "semtimedop_time64",
  "shmat", "shmctl", "shmdt", "shmget",
  "mq_getsetattr", "mq_notify", "mq_open", "mq_timedreceive", "mq_timedreceive_time64",
  "mq_timedsend", "mq_timedsend_time64", "mq_unlink",
  "io_cancel", "io_destroy", "io_getevents", "io_pgetevents", "io_pgetevents_time64", "io_setup", "io_submit",
  "vmsplice", "remap_file_pages", "name_to_handle_at", "fanotify_mark",
]);
const SOCKET_FAMILIES = [1, 2, 10, 16]; // AF_UNIX, AF_INET, AF_INET6, AF_NETLINK
const ARCHES = new Set(["amd64", "arm64"]);

export function derive(upstream) {
  const allowed = new Set();
  for (const rule of upstream.syscalls) {
    const inc = rule.includes ?? {};
    const exc = rule.excludes ?? {};
    if (rule.action !== "SCMP_ACT_ALLOW" || rule.args?.length) continue;
    if (inc.caps || inc.minKernel || exc.caps) continue;
    if (inc.arches && !inc.arches.some((a) => ARCHES.has(a))) continue;
    for (const name of rule.names) if (!REMOVED.has(name) && name !== "modify_ldt") allowed.add(name);
  }
  // clone(2) without namespace flags, exactly as upstream grants it to a container without
  // CAP_SYS_ADMIN (the non-s390 rule), and clone3 answered with ENOSYS so glibc falls back to it.
  const clone = upstream.syscalls.find(
    (r) => r.names.length === 1 && r.names[0] === "clone" && r.excludes?.caps?.includes("CAP_SYS_ADMIN") && !r.includes?.arches,
  );
  const clone3 = upstream.syscalls.find((r) => r.names.length === 1 && r.names[0] === "clone3" && r.action === "SCMP_ACT_ERRNO");
  if (!clone || !clone3) throw new Error("upstream profile no longer has the clone/clone3 rules this script expects");
  const personality = upstream.syscalls.filter((r) => r.names.length === 1 && r.names[0] === "personality");
  return {
    defaultAction: "SCMP_ACT_ERRNO",
    defaultErrnoRet: 1,
    architectures: ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
    syscalls: [
      { names: [...allowed].sort(), action: "SCMP_ACT_ALLOW" },
      ...SOCKET_FAMILIES.map((family) => ({
        names: ["socket"],
        action: "SCMP_ACT_ALLOW",
        args: [{ index: 0, value: family, op: "SCMP_CMP_EQ" }],
      })),
      { names: ["socketpair"], action: "SCMP_ACT_ALLOW", args: [{ index: 0, value: 1, op: "SCMP_CMP_EQ" }] },
      ...personality.map((r) => ({ names: ["personality"], action: "SCMP_ACT_ALLOW", args: r.args })),
      { names: ["clone"], action: "SCMP_ACT_ALLOW", args: clone.args },
      { names: ["clone3"], action: "SCMP_ACT_ERRNO", errnoRet: clone3.errnoRet ?? 38 },
    ],
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [source, flag] = process.argv.slice(2);
  if (!source) {
    console.error("usage: node scripts/seccomp-profile.mjs <upstream default.json> [--check]");
    process.exit(2);
  }
  const raw = readFileSync(source);
  const sum = createHash("sha256").update(raw).digest("hex");
  if (sum !== UPSTREAM_SHA256) {
    console.error(`upstream profile SHA-256 is ${sum}, expected ${UPSTREAM_SHA256}: review the upstream change, then update UPSTREAM_SHA256`);
    process.exit(1);
  }
  const text = `${JSON.stringify(derive(JSON.parse(raw.toString("utf8"))), null, 2)}\n`;
  if (flag === "--check") {
    const current = readFileSync(OUT, "utf8");
    if (current !== text) {
      console.error(`${OUT} is out of date: run node scripts/seccomp-profile.mjs ${source}`);
      process.exit(1);
    }
    console.log("seccomp profile is up to date");
  } else {
    writeFileSync(OUT, text);
    console.log(`wrote ${OUT}`);
  }
}
