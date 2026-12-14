// Loaded into each soak replica with `--import` (scripts/soak.ts): reports what only the process
// itself can see, over the IPC channel the harness opened, once every HACKERPOT_SOAK_PROBE_MS.
//
//   event-loop delay   p50 / p99 / max since the last report (perf_hooks histogram, reset each time)
//   heap               used and total, from process.memoryUsage()
//   handles            process.getActiveResourcesInfo(): sockets, timers, servers still referenced
//   fds                entries in /proc/self/fd (Linux; -1 elsewhere)
//
// Nothing here touches the service: the timer and the channel are unreferenced, so the probe
// never keeps a replica alive or delays its shutdown, and a harness that goes away only stops the
// reports.
import { readdirSync } from "node:fs";
import { monitorEventLoopDelay } from "node:perf_hooks";

const every = Number(process.env.HACKERPOT_SOAK_PROBE_MS) || 1000;
const started = Date.now();
const delay = monitorEventLoopDelay({ resolution: 10 });
delay.enable();

function fds() {
  try {
    return readdirSync("/proc/self/fd").length;
  } catch {
    return -1;
  }
}

const ms = (ns) => (Number.isFinite(ns) ? ns / 1e6 : 0);

const timer = setInterval(() => {
  if (typeof process.send !== "function" || !process.connected) return;
  const memory = process.memoryUsage();
  try {
    process.send({
      soakProbe: 1,
      uptimeS: (Date.now() - started) / 1000,
      heapUsedMb: memory.heapUsed / 1048576,
      heapTotalMb: memory.heapTotal / 1048576,
      rssMb: memory.rss / 1048576,
      lagP50Ms: ms(delay.percentile(50)),
      lagP99Ms: ms(delay.percentile(99)),
      lagMaxMs: ms(delay.max),
      handles: process.getActiveResourcesInfo().length,
      fds: fds(),
    });
  } catch {
    // The harness went away; the replica carries on.
  }
  delay.reset();
}, every);
timer.unref();
process.channel?.unref();
