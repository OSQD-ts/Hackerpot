import { ladderPolicy } from "./rules.js";
import type { PolicyContext, ResponseDecision, ResponsePolicy } from "./types.js";

// The policy as data: rules, the ladder they fall back to, and the presets to start from. The
// actions a policy chooses between live in `actions/`, the split bothandlerjs's source makes.
export type { PolicyContext, ResponseDecision, ResponsePolicy } from "./types.js";
export { compileMatch, ladderPolicy, rulePolicy } from "./rules.js";
export type { MatchSpec, Rule, RulePolicyOptions } from "./rules.js";
export { PRESET_NAMES, PRESET_THRESHOLDS, PRESETS, observe, protectApp, standalone } from "./presets.js";
export type { PresetName, PresetThresholds } from "./presets.js";
// Controlled changes: every applied policy as a version, four-eyes approval, and the shadow
// comparison of a proposal against live traffic. See changes.ts.
export { DEFAULT_PROPOSAL_TTL_MS, PolicyChangeError, PolicyChanges } from "./changes.js";
export type { PolicyActor, PolicyChangeSettings, PolicyChangesOptions, ProposalStatus, ProposalView, SubmitResult } from "./changes.js";
export {
  DEFAULT_MAX_VERSIONS,
  FilePolicyHistory,
  MAX_APPROVERS,
  MAX_KEPT_PROPOSALS,
  MAX_PENDING_PROPOSALS,
  MAX_POLICY_VERSIONS,
  MemoryPolicyHistory,
  RedisPolicyHistory,
} from "./history.js";
export type { PolicyHistoryBackend, PolicyHistoryRedis, PolicyProposal, PolicySource, PolicyVersion, ProposalApproval, ProposalDecision, ProposalOutcome, StoredProposal } from "./history.js";
export { MAX_SHADOW_QUEUE, MAX_SHADOW_SAMPLES, MAX_SHADOW_SECONDS, PolicyShadow } from "./shadow.js";
export type { HitSource, PolicyShadowOptions, ShadowReport, ShadowSample } from "./shadow.js";
export { DRAFT_DEFAULTS, diffPolicies, draftRules, draftSpec, formatPolicyDiff, normalizeSpec, policyHash } from "./spec.js";
export type { PolicyDiff, PolicyFieldChange, PolicySpec } from "./spec.js";

/**
 * Default escalation policy. A confirmed persistent attacker (cumulative score
 * past the block threshold) is blocked regardless of what any single detector
 * requested. Below that, a detector's explicit `respondWith` is honored (so
 * decoys keep serving convincing bait); otherwise middling scores are
 * tarpitted and first-touch probes get a plain 404.
 *
 * This returns a bare action id, and keeps doing so: wrapping it and comparing the result to
 * an id (`if (ladder(ctx) === "block")`) is the documented way to write a policy on top of
 * the default, and that must keep working. {@link ladderPolicy} is the same ladder returning
 * a {@link ResponseDecision} instead, which is what the engine and `rulePolicy` use so that an
 * incident can say which rung decided it.
 */
export function defaultResponsePolicy(blockThreshold = 40, tarpitThreshold = 15): ResponsePolicy {
  const ladder = ladderPolicy(blockThreshold, tarpitThreshold);
  return (ctx: PolicyContext): string => (ladder(ctx) as ResponseDecision).actionId;
}
