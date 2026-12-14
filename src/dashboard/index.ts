export { DashboardConfigError, createDashboardHandler, maskIp, startDashboard } from "./server.js";
// One access event as a flat log line, so the service's own log and an embedder's agree.
export { dashboardAccessLine } from "./access.js";
export { brokerSource, emptySource, engineSource, managementApiSource, managementServerSource, storeSource, toDashboardSource } from "./source.js";
// Tenant-bound viewers: groups to tenants, for single sign-on and forward auth.
export { mapTenants } from "./roles.js";
// SCIM provisioning: where the directory of people who may sign in is kept.
export { FileScimStore, MemoryScimStore, RedisScimStore } from "./scim.js";
export type { RedisScimStoreOptions } from "./scim.js";
export type { DashboardSource, DashboardSourceLike, ManagementApiSourceOptions, StoreSourceOptions } from "./source.js";
// Several sensors read as one, and the Fleet screen's status and drift.
export { DOWN_AFTER_MS, MAX_MERGED_ROWS, MAX_MERGED_TIMELINE, detectDrift, mergeActors, mergeExpositions, mergeIoc, mergeSessions, mergeStats, mergedSource } from "./merged.js";
export type { DriftFinding, FleetMember, FleetReport, MergedSourceMember, MergedSourceOptions, SensorHealth } from "./merged.js";
export { DASHBOARD_CSS, DASHBOARD_MARKUP, renderDashboardPage } from "./page.js";
// Replaying a candidate rule set over recorded incidents, and reading a posted draft.
export { candidatePolicy, parseRules, previewPolicy, replayDecision } from "./preview.js";
export type { PreviewChange, PreviewOptions, PreviewResult, ReplayedDecision } from "./preview.js";
// Counting what happened, apart from the incidents a page is holding.
export { FeedCounts } from "./counts.js";
export type { CountsSnapshot, FeedCountsOptions } from "./counts.js";
export type {
  DashboardAccessEvent,
  DashboardAuth,
  DashboardAuthorizeAnswer,
  DashboardBootstrap,
  DashboardForwardAuthOptions,
  DashboardIdentity,
  DashboardOidcOptions,
  DashboardRole,
  DashboardRoleMap,
  DashboardSamlOptions,
  DashboardScimOptions,
  ScimDirectoryStore,
  ScimGroupRecord,
  ScimUserRecord,
  DashboardControls,
  DashboardHandlerOptions,
  DashboardOptions,
  DashboardRedaction,
  DashboardRefusal,
  DashboardRequestHandler,
  DashboardSections,
  DashboardServer,
  DashboardTenantMap,
} from "./types.js";
