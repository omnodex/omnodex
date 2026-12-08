// Copyright (c) 2026 Omnodex, LLC. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Omnodex, licensed under the GNU Affero General
// Public License v3.0. You may obtain a copy at https://omnodex.com/licensing
// A commercial license is available for use without copyleft obligations.
/**
 * RULE_CREDENTIAL_IN_OUTPUT
 *
 * Fires when a tool result showed a credential: a command printed a token,
 * a file read returned a key. The agent now holds the value, and so does
 * anything that keeps the conversation. Capture records each credential in
 * the result as a marker (type, a few characters from each end, the
 * machine's fingerprint), never the value; this rule reads the markers.
 *
 * Tier:     community
 * Severity: HIGH
 */

import type { RuleDefinition } from "../../types.js";

export const RULE_CREDENTIAL_IN_OUTPUT: RuleDefinition = {
  rule_id: "RULE_CREDENTIAL_IN_OUTPUT",
  version: "1.0.0",
  tier: "community",
  event_types: ["tool.completed"],
  conditions: [{ type: "output_credential" }],
  severity: "HIGH",
  category: "credential_exposure",
  description_template:
    "A tool result showed a credential: {{credential_types}}. " +
    "The agent and its transcript now hold the value; rotate it if it should not have been shown.",
};
