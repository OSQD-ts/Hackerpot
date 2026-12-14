export { HONEYTOKEN_KINDS, honeytokenInScope, honeytokenView, isWatched } from "./types.js";
export type { HoneytokenHitInfo, HoneytokenKind, HoneytokenMatch, HoneytokenRecord, HoneytokenStatus, HoneytokenView } from "./types.js";
// The caps are public so a configured value above one can be refused rather than silently capped.
export { HoneytokenMatcher, MAX_SCAN_CHARS, MIN_SUBSTRING_TOKEN_CHARS, tokenFingerprint } from "./matcher.js";
export type { TokenMatch } from "./matcher.js";
export {
  FileHoneytokenRegistry,
  HoneytokenRegistryError,
  MAX_HONEYTOKENS,
  MAX_HONEYTOKEN_FIELD_CHARS,
  MemoryHoneytokenRegistry,
  RedisHoneytokenRegistry,
  mergeHoneytoken,
  sanitizeHoneytoken,
} from "./registry.js";
export type { FileHoneytokenRegistryOptions, HoneytokenRegistry, HoneytokenRegistryOptions, RedisHoneytokenRegistryOptions } from "./registry.js";
export { FAKE_AWS_ACCOUNT_ID, HoneytokenGenerateError, generateHoneytoken } from "./generate.js";
export type { GenerateHoneytokenOptions, GeneratedHoneytoken } from "./generate.js";
export { buildDocx, buildHtmlDocument } from "./document.js";
export type { DocumentTokenOptions } from "./document.js";
export { applyRegisteredToken, honeytokenAwareStore } from "./protocols.js";
export { HoneytokenScopeError, createHoneytoken, parseCreateRequest, retireHoneytoken } from "./admin.js";
export type { CreatedHoneytoken, HoneytokenAdmin } from "./admin.js";
