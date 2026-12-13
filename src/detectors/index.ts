import { decoyPathDetector } from "./decoy-paths.js";
import { pathBruteforceDetector } from "./path-bruteforce.js";
import { credentialBruteforceDetector } from "./credential-bruteforce.js";
import { rateSpikeDetector } from "./rate-spike.js";
import { scannerSignatureDetector } from "./scanner-signature.js";
import { payloadInjectionDetector } from "./payload-injection.js";
import { suspiciousMethodDetector } from "./suspicious-method.js";
import { sensitiveFileDetector } from "./sensitive-file.js";
import { headerAnomalyDetector } from "./header-anomaly.js";
import { headerIntegrityDetector } from "./header-integrity.js";
import { targetIntegrityDetector } from "./target-integrity.js";
import { ssrfProbeDetector } from "./ssrf-probe.js";
import { openRedirectDetector } from "./open-redirect.js";
import { crlfInjectionDetector } from "./crlf-injection.js";
import { webShellDetector } from "./web-shell.js";
import { nosqlInjectionDetector } from "./nosql-injection.js";
import { graphqlAbuseDetector } from "./graphql-abuse.js";
import { jwtWeaknessDetector } from "./jwt-weakness.js";
import { clientAnomalyDetector } from "./client-anomaly.js";
import { prototypePollutionDetector } from "./prototype-pollution.js";
import { insecureDeserializationDetector } from "./insecure-deserialization.js";
import { hostHeaderInjectionDetector } from "./host-header-injection.js";
import { repeatActorDetector } from "./repeat-actor.js";
import type { Detector } from "./types.js";
import { DEFAULT_DECOY_SEED, decoyHoneytokens } from "./decoy-paths.js";
import { honeytokenDetector } from "./honeytoken.js";

export type { Detection, DetectionContext, Detector, RequestFacts } from "./types.js";
export type { LegacyDetection } from "./legacy.js";
export { DEFAULT_DECOY_SEED, decoyHoneytokens, decoyPathDetector, decoyPathsFor, decoySecrets, defaultDecoyPaths } from "./decoy-paths.js";
export type { DecoyPath, DecoySecrets } from "./decoy-paths.js";
export { pathBruteforceDetector } from "./path-bruteforce.js";
export type { PathBruteforceOptions } from "./path-bruteforce.js";
export { credentialBruteforceDetector } from "./credential-bruteforce.js";
export type { CredentialBruteforceOptions } from "./credential-bruteforce.js";
export { rateSpikeDetector } from "./rate-spike.js";
export type { RateSpikeOptions } from "./rate-spike.js";
export { attackToolUserAgentPatterns, scannerSignatureDetector, scannerUserAgentPatterns, scriptingClientUserAgentPatterns, surveyScannerUserAgentPatterns } from "./scanner-signature.js";
export type { ScannerSignatureOptions } from "./scanner-signature.js";
export { payloadInjectionDetector, injectionSignatures } from "./payload-injection.js";
export type { PayloadInjectionOptions, InjectionSignature } from "./payload-injection.js";
export { suspiciousMethodDetector, defaultSuspiciousMethods } from "./suspicious-method.js";
export type { SuspiciousMethodOptions } from "./suspicious-method.js";
export { sensitiveFileDetector, sensitiveFilePatterns } from "./sensitive-file.js";
export type { SensitiveFileOptions } from "./sensitive-file.js";
export { headerAnomalyDetector } from "./header-anomaly.js";
export type { HeaderAnomalyOptions } from "./header-anomaly.js";
export { headerIntegrityDetector } from "./header-integrity.js";
export type { HeaderIntegrityOptions } from "./header-integrity.js";
export { targetIntegrityDetector } from "./target-integrity.js";
export type { TargetIntegrityOptions } from "./target-integrity.js";
export { ssrfProbeDetector } from "./ssrf-probe.js";
export type { SsrfProbeOptions } from "./ssrf-probe.js";
export { openRedirectDetector } from "./open-redirect.js";
export type { OpenRedirectOptions } from "./open-redirect.js";
export { crlfInjectionDetector } from "./crlf-injection.js";
export type { CrlfInjectionOptions } from "./crlf-injection.js";
export { webShellDetector, webShellPatterns } from "./web-shell.js";
export type { WebShellOptions } from "./web-shell.js";
export { nosqlInjectionDetector } from "./nosql-injection.js";
export type { NosqlInjectionOptions } from "./nosql-injection.js";
export { graphqlAbuseDetector } from "./graphql-abuse.js";
export type { GraphqlAbuseOptions } from "./graphql-abuse.js";
export { jwtWeaknessDetector } from "./jwt-weakness.js";
export type { JwtWeaknessOptions } from "./jwt-weakness.js";
export { clientAnomalyDetector } from "./client-anomaly.js";
export type { ClientAnomalyOptions } from "./client-anomaly.js";
export { prototypePollutionDetector } from "./prototype-pollution.js";
export type { PrototypePollutionOptions } from "./prototype-pollution.js";
export { insecureDeserializationDetector } from "./insecure-deserialization.js";
export type { InsecureDeserializationOptions } from "./insecure-deserialization.js";
export { hostHeaderInjectionDetector } from "./host-header-injection.js";
export type { HostHeaderInjectionOptions } from "./host-header-injection.js";
export { repeatActorDetector } from "./repeat-actor.js";
export type { RepeatActorOptions } from "./repeat-actor.js";
// Off by default: a shared address in front of real users carries several browsers at once.
export { uaRotationDetector } from "./ua-rotation.js";
export type { UaRotationOptions } from "./ua-rotation.js";
// Off by default: it reads the site baseline, which only exists where outcomes are reported.
export { pathNoveltyDetector } from "./path-novelty.js";
export type { PathNoveltyOptions } from "./path-novelty.js";
// Off by default too: it needs markers, which exist only in middleware mode.
export { markerDriftDetector } from "./marker-drift.js";
export type { MarkerDriftOptions } from "./marker-drift.js";
export { crawlerVerificationDetector, verifiableCrawlers } from "./crawler-verification.js";
export type { CrawlerVerificationOptions, VerifiableCrawler } from "./crawler-verification.js";
export { cachingResolver, forwardConfirmedReverseDns, nodeDnsResolver } from "../internal/dns.js";
export type { CachingResolverOptions, DnsResolver, VerificationOutcome } from "../internal/dns.js";
import type { VerificationOutcome } from "../internal/dns.js";
/** @deprecated Renamed `VerificationOutcome`, bothandlerjs's name for it. */
export type DnsVerification = VerificationOutcome;
export { DEFAULT_TRAP_PATHS, renderTrapField, renderTrapLink, trapDetector, trapRobotsEntries } from "./trap.js";
export type { TrapOptions } from "./trap.js";
export { honeytokenDetector, honeytokenHitInfo } from "./honeytoken.js";
export type { HoneytokenOptions, Honeytoken } from "./honeytoken.js";
export { PortScanSentinel } from "./port-scan.js";
export type { PortScanEvent, PortScanSentinelOptions } from "./port-scan.js";

/**
 * The detector set used when none is configured explicitly. Its honeytoken detector watches
 * only the secrets the built-in decoys hand out; for tokens you planted yourself, pass your own
 * `honeytokenDetector` in `extraDetectors`, which replaces this one (keep
 * `decoyHoneytokens(DEFAULT_DECOY_SEED)` in its list to go on watching those).
 */
export function defaultDetectors(): Detector[] {
  return [
    decoyPathDetector(),
    payloadInjectionDetector(),
    ssrfProbeDetector(),
    nosqlInjectionDetector(),
    prototypePollutionDetector(),
    insecureDeserializationDetector(),
    graphqlAbuseDetector(),
    jwtWeaknessDetector(),
    crlfInjectionDetector(),
    webShellDetector(),
    headerAnomalyDetector(),
    headerIntegrityDetector(),
    targetIntegrityDetector(),
    hostHeaderInjectionDetector(),
    sensitiveFileDetector(),
    openRedirectDetector(),
    suspiciousMethodDetector(),
    credentialBruteforceDetector(),
    pathBruteforceDetector(),
    scannerSignatureDetector(),
    clientAnomalyDetector(),
    rateSpikeDetector(),
    repeatActorDetector(),
    // The built-in decoys' planted secrets: only ever handed out by those decoys, so one coming
    // back is somebody using what they harvested.
    honeytokenDetector({ tokens: decoyHoneytokens(DEFAULT_DECOY_SEED) }),
  ];
}
