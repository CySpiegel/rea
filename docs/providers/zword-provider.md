# Zword provider

This fork can use [Zword](https://github.com/sai2fast/zword) as the local decompiler for x86-64 and Arm64 programs in ELF, native PE and thin Mach-O files. You can use it without Ghidra or Java. If you already use Ghidra, you can keep both and choose one when you open a file.

## Set up this fork

Use a checkout of [CySpiegel/rea](https://github.com/CySpiegel/rea) that includes this provider. The regular `npx rea-agents setup` and `npx rea-agents@latest setup` commands use the published package. To use the fork, run the commands below in its folder. You can ask your agent to do this for you.

1. Get the command-line program named `zword` from [Zword 0.2.4](https://github.com/sai2fast/zword/releases/tag/v0.2.4) for the computer running REA. Unpack it in a trusted folder and keep it there. REA starts this executable directly. You do not need a second MCP server.
2. Using the Node.js version in `.nvmrc`, build the fork.

   ```bash
   npm ci --include=dev
   npm run build:cached
   ```

3. Replace the example path with the full path to your copy of `zword`. Save it once, then check that REA can run it.

   ```bash
   node scripts/rea.mjs config --set REA_ZWORD_COMMAND=/absolute/path/to/zword
   node scripts/rea.mjs doctor --provider zword --json
   ```

   Look for `"healthy": true` for the selected check. You can also set `REA_ZWORD_COMMAND` in the environment that starts REA. An environment setting takes precedence over the saved path. REA checks the version before opening a session and records the executable's SHA-256 digest. It does not install or update Zword.

4. To use this checkout with an agent, run `node scripts/rea.mjs setup`. Review the plan, approve the changes you want and restart the agent. For [manual registration](../getting-started/installation.md#mcp-registry), launch `node /absolute/path/to/rea/scripts/rea.mjs mcp` with the same setting.

## Read a function

Replace the example program path. Start with the list of functions to find a name or entry address.

```bash
node scripts/rea.mjs list-procedures /absolute/path/to/program --provider zword --json
node scripts/rea.mjs decompile /absolute/path/to/program main --provider zword --json
node scripts/rea.mjs function /absolute/path/to/program main --provider zword --json
```

For a file without symbols or a name with multiple matches, replace `main` with the exact `0x` entry address from the list. Use `resolve_containing_procedure` to look up a location inside a function. Pseudocode is an inference. Check the assembly and bytes before relying on it.

In MCP, pass these arguments to `open_binary`.

```json
{
  "path": "/absolute/path/to/program",
  "provider_id": "zword"
}
```

## Switch between Zword and Ghidra

To switch, call `open_binary` again with the same path and `"provider_id": "ghidra"`. Use `"provider_id": "zword"` to switch back. You can keep the same MCP connection. The tool list stays the same. REA records which provider produced each result. Names and inferred function boundaries can differ, so check the entry address when comparing results.

Use `list_procedures`, then `analyze_function` with `{"procedure":"main"}` for an overview or `procedure_pseudo_code` for the code. For tools that accept `detail`, ask for `"detail": "complete"` when you need the full result. Use `binary_session` to check the selected provider and `close_binary` when finished.

To prefer Zword across sessions, set `REA_ANALYSIS_PROVIDER=zword`. Otherwise [automatic selection](../getting-started/cli.md#choose-a-provider) can use the only configured engine that supports the target. When several qualify, choose one explicitly. An error in Zword leaves that choice in place.

## What the results cover

| Question                         | Tools and limits                                                                                                                                                                                                                                                                                                                                                      |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| What did Zword find?             | List or search procedures and strings, list names and segments, and resolve names and addresses. Unnamed functions use their entry address for display. PE names cover named procedures. ELF and Mach-O can also include defined symbols. Mapped strings start at four characters and Zword can truncate the text at 256 bytes. Searches only cover the indexed text. |
| What does a function do?         | Inspect pseudocode, assembly, basic blocks, function information and reachable instructions. A complete rendering can come from partial analysis. The result preserves those distinctions and the identifiers of the analyzed graph and decompilation.                                                                                                                |
| Who calls it?                    | Inspect callers, callees, references, cross-references and the call graph. A direct call requires a reported destination. A jump or an indirect call through a slot does not establish a direct call. Outgoing procedure references cover reported transfers between functions.                                                                                       |
| What is at this address?         | Inspect an instruction at a known boundary, resolve its direct call target, read original file-backed bytes or translate a virtual address to a file offset. A location inside an instruction keeps the requested address and reports the containing instruction separately. Structured operand tokens and indirect destinations are unavailable.                     |
| Where does a byte pattern occur? | `search_bytes` accepts up to 256 bytes, including `??` wildcards. In the mask, use `0` to ignore a digit and `f` to match it. Bounds are inclusive. Each mapped file range is searched separately. Reuse the same query with `next_cursor` as `cursor` for more than one page. Each page holds up to 256 matches and reports the mapped scope of the whole search.    |

The provider imports a private copy on the first query and checks its SHA-256 digest against the opened file. It reuses indexes within that session and removes the private store on close. Separate CLI commands have separate stores. Zword runs locally, without executing or modifying the input. REA does not load saved annotations, external debug information or user type definitions. File-backed bytes exclude loader fixups and zero-fill.

Each active operation defaults to a 60-second deadline (`zword.operation_timeout_ms`) and 64 MiB of combined command output (`zword.max_output_bytes`). Use [`inspect_analysis_settings` and `update_analysis_settings`](../reference/limits-and-recovery.md#runtime-settings-through-mcp) to check or change these for the next operation. If indexing is in progress, repeat the request in the same MCP session. For a resource limit, narrow the query or adjust the reported setting.

## Instruction search

Use `search_instructions` with `{"procedure":"main","mnemonic":"call"}` to find calls in an x86-64 function with either engine. The CLI equivalent for Zword is `node scripts/rea.mjs search-instructions /absolute/path/to/program --provider zword --procedure main --mnemonic call --json`.

Zword compares the whole mnemonic and searches within individual operands. Use `mode: "regex"` for ECMAScript Unicode expressions. Procedure searches cover reachable instructions. Other searches decode executable sections linearly and can include data or miss code. Use `start` and `end` to select an inclusive range of instruction addresses. Use Ghidra for `scalar` or `scalar_mask` because Zword cannot reliably identify the operand that supplied a decoded value.

Pass `next_cursor` back as `cursor` with the same query until `complete` is true, even after a page with no matches. Each page checks up to 256 instructions against the query. Use `update_analysis_settings` to lower `zword.instruction_search_max_instructions` for subsequent pages. Zword may decode more instructions to prepare a page. The cursor belongs to the original provider, file, analysis profile, query, scope and document.

## Other capabilities

Use [Ghidra](../getting-started/installation.md#ghidra) for Ghidra projects, database edits, type definitions, loader-specific memory inspection, native value tracing or other target architectures. Zword does not provide those operations through this adapter. Neither provider takes over a failed query from the other.

## Verification

The Zword 0.2.4 Linux x64 executable was checked through the CLI on a small x86-64 ELF. MCP checks exercised the original 24 read operations, including byte-search continuation, on x86-64 and Arm64 ELF, PE and thin Mach-O samples and a stripped x86-64 ELF. A separate MCP check switched from Zword to Ghidra 12.2 and back in one connection on an x86-64 ELF, using the same arguments for all 25 shared operations including `search_instructions`. The tool list stayed identical. Instruction search continuation was also checked on an x86-64 ELF with more than 256 instructions. These checks used local compiled fixtures. Other host operating systems, large images and the accuracy of inferred behavior on other programs remain unverified.
