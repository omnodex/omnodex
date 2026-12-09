// Copyright (c) 2026 Omnodex, LLC. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Omnodex, licensed under the GNU Affero General
// Public License v3.0. You may obtain a copy at https://omnodex.com/licensing
// A commercial license is available for use without copyleft obligations.
/**
 * @omnodex/analyzer -- public API.
 *
 * Primary entry points:
 *   createEvaluator({ host, newEventId }) -- judge events one at a time
 *   detectRisks(events, newEventId)       -- batch risk detection for a session
 *   detectEventLogs({ roots })            -- detection over event logs on disk
 *
 * For custom use (e.g. streaming detection or custom integrations):
 *   RuleEngine       -- evaluate rules against individual events
 *   RuleRegistry     -- manage active rule sets (community + advanced)
 *   COMMUNITY_RULES  -- the bundled open-source rule definitions
 *
 * Types (re-exported for consumers that need them):
 *   RuleDefinition, Condition, RiskFinding, DetectionResult, MatchContext
 *   PathMatchCondition, CredentialMatchCondition, OutboundCallCondition
 */

// Core detection function
export { detectRisks } from "./detect.js";

// Detection over event logs on disk (omnodex detect, background pass)
export {
  detectEventLogs,
  runBackgroundDetect,
  runBackgroundDetection,
  DETECT_STATE_FILE,
} from "./detect-log.js";
export type {
  BackgroundDetection,
  DetectLogOptions,
  DetectLogResult,
  SessionDetectReport,
} from "./detect-log.js";

// The evaluator: the one place risk.detected events are made. Hot paths
// import it from "@omnodex/analyzer/evaluator" instead of this index.
export {
  createEvaluator,
  classifyRule,
  loadRegistry,
  registryForHost,
  HOST_CLASSES,
  HOST_TIERS,
  classesLeftAfterCapture,
} from "./evaluator.js";
export {
  loadAdvancedRules,
  openBundle,
  bundlePath,
  licensedKey,
  canonicalManifest,
  describeRules,
  RULES_DIR,
  CURRENT_BUNDLE_FILE,
  RULES_KEY_ENV,
  RULES_PUBLIC_KEY_ENV,
  TRUSTED_PUBLISHING_KEYS,
} from "./bundle.js";
export {
  canonicalEndorsement,
  checkRenewal,
  readTrustFloor,
  RENEWAL_ENDORSEMENT_KIND,
  TRUST_STATE_FILE,
} from "./renewal.js";
export type {
  EndorsementStatement,
  RenewalEndorsement,
  RenewalProof,
  RenewableKind,
  TrustFloor,
} from "./renewal.js";
export type {
  BundleManifest,
  SealedBundle,
  BundleSkipReason,
  AdvancedRulesResult,
  LoadAdvancedOptions,
} from "./bundle.js";
export {
  judgeCaptured,
  captureDetectEnabled,
  captureTimeoutMs,
  CAPTURE_HOSTS,
  CAPTURE_DETECT_ENV,
  CAPTURE_TIMEOUT_ENV,
  DEFAULT_CAPTURE_TIMEOUT_MS,
  CaptureTimeoutError,
  OUTPUT_SCAN_LIMIT,
  outputScanText,
  attachOutputScan,
  judgedForm,
} from "./capture.js";
export type { JudgeCapturedOptions } from "./capture.js";
export { createWorkspaceResolver, gitRoots, configuredRoots } from "./workspace.js";
export { openMachineState, memoryMachineState, reachedHosts, KNOWN_MCP_SERVERS_FILE, KNOWN_DESTINATIONS_FILE } from "./machine-state.js";
export type { MachineState, SeenResult } from "./machine-state.js";
export { maskEventSecrets, maskSecretsInText, outputCredentialMarkers, MAX_OUTPUT_CREDENTIALS } from "./mask-secrets.js";
export { SECRET_MARKER_PREFIX, findSecretMarkers, parseSecretMarker, displayHint, secretMarker, secretHint } from "./secret-marker.js";
export { KNOWN_SECRETS_FILE, KNOWN_SECRETS_KEY_FILE, credentialFingerprinter, CREDENTIAL_FINGERPRINT_LENGTH } from "./known-secrets.js";
export type { WorkspaceRootsFn } from "./workspace.js";
export type {
  Evaluator,
  EvaluatorHost,
  EvaluatorOptions,
  EvaluatorStats,
  EvaluationClass,
  EvaluateOptions,
  LoadRegistryOptions,
  RuleTier,
} from "./evaluator.js";

// Engine and registry (custom integrations)
export { RuleEngine } from "./engine.js";
export { RuleRegistry } from "./registry.js";

// Rule definitions
export { COMMUNITY_RULES, CREDENTIAL_PATTERNS } from "./rules/index.js";

// Types
export type {
  RuleDefinition,
  Condition,
  PathMatchCondition,
  PathPattern,
  CredentialMatchCondition,
  CredentialPattern,
  CredentialScope,
  OutboundCallCondition,
  SequenceCondition,
  MatchContext,
  RiskFinding,
  DetectionResult,
} from "./types.js";

// Condition utilities (exported for the streaming detect loop and custom interceptor authors)
export {
  extractPaths,
  findCredentialTypes,
  findCredentials,
  isOutboundCall,
} from "./conditions/index.js";
export type { CredentialSighting } from "./conditions/index.js";

// What a tool call does: paths, writes, the command that runs, destinations,
// staging steps, and how a credential in it is used.
export {
  normalizeAction,
  classifyHost,
  credentialRole,
  isCredentialProvider,
  CREDENTIAL_PROVIDERS,
} from "./action.js";
export type {
  NormalizedAction,
  ActionKind,
  Destination,
  IpClass,
  StagingOp,
  StagingStep,
  CredentialRole,
} from "./action.js";

// Policy entries applied to a finding: verdict, severity and mute. Portable,
// so a dashboard can apply the same entries at display time.
export { evaluatePolicy, targetMatches, normalizePath } from "./policy.js";
export type {
  PolicyLayer,
  PolicyFinding,
  PolicyInput,
  PolicyDecision,
  PolicyResult,
  TargetSubject,
  TargetOptions,
} from "./policy.js";

// Evidence for findings on a sequence of calls: each call's role, a summary
// of what it did, and where the last one went.
export { buildEvidence, summarizeCall, evidenceDestination } from "./evidence.js";
