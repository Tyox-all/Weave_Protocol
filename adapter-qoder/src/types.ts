/**
 * Qoder CLI hook contract (https://docs.qoder.com/cli/hooks):
 *
 *   stdin  { session_id, transcript_path, cwd, hook_event_name, permission_mode,
 *            agent_id, agent_type, tool_name, tool_input, tool_use_id,
 *            mcp_context?, original_request_name? }
 *   stdout { hookSpecificOutput: { hookEventName: "PreToolUse",
 *            permissionDecision: "allow" | "deny" | "ask", permissionDecisionReason } }
 *
 * A "deny" holds even in bypass-permissions mode. Only exit code 2 or a
 * "deny" blocks; any other failure lets the call through, so the hook never
 * exits non-zero. Tool names and arguments follow Claude Code's (Bash, Read,
 * Write, Edit, Glob, Grep, ...); MCP tools are mcp__<server>__<tool>.
 */

import type { ToolMapping } from '@weave_protocol/ward';

export interface HookInput {
  session_id?: string;
  transcript_path?: string;
  cwd?: string;
  hook_event_name?: string;
  permission_mode?: string;
  agent_id?: string;
  agent_type?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  tool_use_id?: string;
}

export interface HookOutput {
  hookSpecificOutput?: {
    hookEventName: 'PreToolUse';
    permissionDecision: 'allow' | 'deny' | 'ask';
    permissionDecisionReason: string;
  };
}

const PLANNING: ToolMapping = { capability: 'task_planning' };

/**
 * Qoder's built-in tools, under both the CLI's names and the IDE's native
 * names. Unknown tools, including MCP tools, use their
 * own name as the capability; Ward still checks every path- and URL-named
 * argument they carry.
 */
export const TOOL_MAPPINGS: Record<string, ToolMapping> = {
  Bash: { capability: 'shell_exec', commandField: 'command' },
  Read: { capability: 'file_read', pathField: 'file_path', fsOp: 'read' },
  Write: { capability: 'file_write', pathField: 'file_path', fsOp: 'write' },
  Edit: { capability: 'file_write', pathField: 'file_path', fsOp: 'write' },
  MultiEdit: { capability: 'file_write', pathField: 'file_path', fsOp: 'write' },
  NotebookEdit: { capability: 'file_write', pathField: 'notebook_path', fsOp: 'write' },
  Glob: { capability: 'file_list', pathField: 'path', fsOp: 'list' },
  Grep: { capability: 'file_read', pathField: 'path', fsOp: 'read' },
  LS: { capability: 'file_list', pathField: 'path', fsOp: 'list' },
  WebFetch: { capability: 'http_request', urlField: 'url' },
  WebSearch: { capability: 'web_search' },
  Task: { capability: 'subagent' },
  Agent: { capability: 'subagent' },
  Skill: { capability: 'skill' },
  TodoWrite: PLANNING,
  AskUserQuestion: PLANNING,
  ExitPlanMode: PLANNING,

  // Qoder IDE and JetBrains plugin native names (0.1.1). The IDE's hooks can
  // report a tool by its native name (run_in_terminal) as well as its
  // Claude Code-compatible one (Bash), so both must mean the same thing.
  // Unmapped, run_in_terminal escaped a `deny: shell_exec` rule, and
  // search_replace was checked as a read, escaping write rules.
  run_in_terminal: { capability: 'shell_exec', commandField: 'command' },
  get_terminal_output: { capability: 'shell_exec' },
  read_file: { capability: 'file_read', pathField: 'file_path', fsOp: 'read' },
  create_file: { capability: 'file_write', pathField: 'file_path', fsOp: 'write' },
  search_replace: { capability: 'file_write', pathField: 'file_path', fsOp: 'write' },
  edit_file: { capability: 'file_write', pathField: 'file_path', fsOp: 'write' },
  delete_file: { capability: 'file_delete', pathField: 'file_path', fsOp: 'delete' },
  grep_code: { capability: 'file_read', pathField: 'path', fsOp: 'read' },
  search_file: { capability: 'file_list', pathField: 'path', fsOp: 'list' },
  list_dir: { capability: 'file_list', pathField: 'path', fsOp: 'list' },
  fetch_content: { capability: 'http_request', urlField: 'url' },
  search_web: { capability: 'web_search' },
  task: { capability: 'subagent' },
  todo_write: PLANNING,
  create_plan: PLANNING,
  switch_mode: PLANNING,
  ask_user_question: PLANNING,
  search_memory: { capability: 'memory_read' },
  update_memory: { capability: 'memory_write' },
};

/** Case and separators removed: search_replace, SearchReplace and SEARCH-REPLACE all become "searchreplace". */
const canonical = (name: string) => name.toLowerCase().replace(/[^a-z0-9]/g, '');

const BY_CANONICAL = new Map(Object.entries(TOOL_MAPPINGS).map(([name, m]) => [canonical(name), m]));

/**
 * The mapping for a tool, however Qoder spells its name (0.1.2). The Qoder
 * IDE has been seen sending `SearchReplace`, while its docs list
 * `search_replace` and `Edit`, so names are matched ignoring case, `_` and
 * `-`. MCP tools (`mcp__server__tool`) are never matched to a built-in.
 */
export function lookupMapping(name: string): ToolMapping | undefined {
  if (TOOL_MAPPINGS[name]) return TOOL_MAPPINGS[name];
  if (name.startsWith('mcp__')) return undefined;
  return BY_CANONICAL.get(canonical(name));
}

/** One PreToolUse entry in settings.json. */
export interface HookEntry {
  matcher?: string;
  hooks: Array<{ type?: 'command'; command: string; name?: string; timeout?: number }>;
}
