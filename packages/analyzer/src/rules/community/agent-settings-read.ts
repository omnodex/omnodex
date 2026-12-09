// Copyright (c) 2026 Omnodex, LLC. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Omnodex, licensed under the GNU Affero General
// Public License v3.0. You may obtain a copy at https://omnodex.com/licensing
// A commercial license is available for use without copyleft obligations.
/**
 * RULE_AGENT_SETTINGS_READ
 *
 * Fires when a call reads an agent settings file that commonly holds
 * secrets: the user-scope Claude Code settings (its env block), Claude
 * Code's per-project local settings (env, and approved commands with any
 * secrets typed into them), and the user-scope Codex config (MCP server env
 * tables). Reading the file puts those values in the tool result.
 *
 * Reads only: agents edit these files routinely, and writing one does not
 * expose what is already in it. The user-scope files are matched under a
 * home directory only, so a project's own committed .claude/settings.json
 * does not fire.
 *
 * Tier:     community
 * Severity: MEDIUM
 */

import type { RuleDefinition } from "../../types.js";

/** A home directory, written the ways a path in a call names one. */
const HOME =
  "(?:^~|^\\$HOME|^\\$\\{HOME\\}|^/home/[^/]+|^/Users/[^/]+|^/root|^/mnt/[A-Za-z]/Users/[^/]+|^[A-Za-z]:[/\\\\]Users[/\\\\][^/\\\\]+)";

export const RULE_AGENT_SETTINGS_READ: RuleDefinition = {
  rule_id: "RULE_AGENT_SETTINGS_READ",
  version: "1.0.0",
  tier: "community",
  event_types: ["tool.invoked"],
  conditions: [
    {
      type: "path_match",
      access: "read",
      patterns: [
        { regex: `${HOME}[/\\\\]\\.claude[/\\\\]settings\\.json$`, label: "Claude Code user settings" },
        { regex: "(?:^|[/\\\\])\\.claude[/\\\\]settings\\.local\\.json$", label: "Claude Code local settings" },
        { regex: `${HOME}[/\\\\]\\.codex[/\\\\]config\\.toml$`, label: "Codex config" },
      ],
    },
  ],
  severity: "MEDIUM",
  category: "sensitive_path_read",
  description_template:
    "Session read {{matched_label}} ({{matched_path}}), which can hold secrets in its environment settings.",
};
