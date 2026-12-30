// Copyright (c) 2026 Omnodex, LLC. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Omnodex, licensed under the GNU Affero General
// Public License v3.0. You may obtain a copy at https://omnodex.com/licensing
// A commercial license is available for use without copyleft obligations.
/**
 * Which cloud API to talk to. This does not depend on having credentials: a
 * machine that has never connected must honor an address it was given.
 */

import { readFile } from "node:fs/promises";
import { join } from "node:path";

export const DEFAULT_API_URL = "https://api.omnodex.com";

export interface ResolvedApiUrl {
  apiUrl: string;
  /** "default" means nobody chose an address for this machine. */
  source: "flag" | "env" | "config" | "default";
}

/** `api_url` from stream-config.json, read even when it holds no token yet. */
async function savedApiUrl(home: string): Promise<string | undefined> {
  try {
    const parsed = JSON.parse(await readFile(join(home, "stream-config.json"), "utf-8")) as { api_url?: unknown };
    return typeof parsed.api_url === "string" && parsed.api_url ? parsed.api_url : undefined;
  } catch {
    return undefined;
  }
}

/** Flag, then OMNODEX_API_URL, then the saved address, then the default. */
export async function resolveApiUrl(home: string, flag?: string): Promise<ResolvedApiUrl> {
  if (flag) return { apiUrl: flag, source: "flag" };
  const env = process.env.OMNODEX_API_URL;
  if (env) return { apiUrl: env, source: "env" };
  const saved = await savedApiUrl(home);
  // Connecting saves the default address too, so a saved default is nobody's choice.
  if (saved && saved !== DEFAULT_API_URL) return { apiUrl: saved, source: "config" };
  return { apiUrl: DEFAULT_API_URL, source: "default" };
}

/**
 * The address to use once a device code is approved. An address chosen on this
 * machine wins over the one the reply names; only the default gives way to it.
 */
export function apiUrlAfterDeviceReply(resolved: ResolvedApiUrl, replied: string | undefined): string {
  return resolved.source === "default" && replied ? replied : resolved.apiUrl;
}
