import { waitFor } from "../../support/testWait.js";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it as test, vi } from "vitest";
import { createBinarySession } from "../../../src/composition/binary.js";
import { parseConfig } from "../../../src/config/parseConfig.js";
import { elf, pe } from "../../../src/domain/binaryTarget.fixture.js";
import { parseEvidence } from "../../../src/domain/evidence.js";
import { instructionSearchResultSchema } from "../../../src/domain/native/nativeInstructionSearch.js";
import { writeZwordCommand } from "../../fixtures/zwordCommand.js";
import { silentLogger } from "../../../src/logger.js";
import { PrivateRuntimeRoot } from "../../../src/process/PrivateRuntimeRoot.js";
import { createApplicationMcpHarness } from "../../fixtures/applicationMcpHarness.js";
import { createMcpSchemaValidation } from "../../fixtures/mcpSchemaValidation.js";
import { parseMcpToolError } from "../../fixtures/mcpToolError.js";
import {
  createTestTempDirectory,
  fixturePathExists,
} from "../../fixtures/temporaryDirectory.js";
import { cliTest } from "../../support/cli/cliFixture.js";

const it = test.skipIf(process.platform === "win32");
const fixture = async () => {
  const root = await createTestTempDirectory("rea-zword-test-");
  const path = join(root, "a target.elf");
  const bytes = elf(2, 1, 62);
  await writeFile(path, bytes);
  const { id, command, control } = await writeZwordCommand(root, bytes);
  const environment = { REA_ZWORD_COMMAND: command };
  const config = parseConfig(environment);
  if (!config.ok) throw config.error;
  const session = createBinarySession(config.value, silentLogger, environment);
  const { client } = await createApplicationMcpHarness({
    session,
    serverOptions: { environment },
    schemaValidator: createMcpSchemaValidation(),
  });
  const call = (name: string, args: Record<string, unknown> = {}) =>
    client.callTool({ name, arguments: args });
  const open = () => call("open_binary", { path, provider_id: "zword" });
  const mode = (value: string) => writeFile(control, value);
  return {
    call,
    open,
    mode,
    session,
    root,
    path,
    bytes,
    id,
    environment,
    workspace: () => readFile(join(root, "workspace"), "utf8"),
  };
};
const procedure = "scale_value";
const text = "int scale_value() {\n  return 17; }\n";
cliTest.skipIf(process.platform === "win32")(
  "binds Zword in CLI and MCP with matching target, provenance and paged results",
  async ({ cli }) => {
    const { open, call, path, id, environment, bytes, workspace } =
      await fixture();
    expect((await open()).isError).not.toBe(true);
    const list = await call("list_procedures", { detail: "complete" });
    expect(parseEvidence(list.structuredContent).normalized_result).toEqual([
      { address: "0x4000", value: "main" },
      { address: "0x4010", value: procedure },
    ]);
    const result = await call("procedure_pseudo_code", {
      procedure,
      detail: "complete",
    });
    const evidence = parseEvidence(result.structuredContent);
    expect(evidence).toMatchObject({
      provider: { id: "zword", version: "0.2.4" },
      subject: { identity: { sha256: id } },
      normalized_result: text,
      raw_result: { decompilation: { analysis_status: "partial", pages: 2 } },
      locations: [{ kind: "address", address: "0x4010" }],
    });
    const run = await cli.run({
      arguments: [
        "decompile",
        path,
        procedure,
        "--provider",
        "zword",
        "--json",
      ],
      environment,
    });
    expect(run.exitCode, JSON.stringify(run.json)).toBe(0);
    expect(run.json).toMatchObject({
      normalized_result: text,
      provider: evidence.provider,
      analysis_profile: evidence.analysis_profile,
      provider_selection: evidence.provider_selection,
    });
    expect((await readFile(path)).equals(bytes)).toBe(true);
    expect(await fixturePathExists(await workspace())).toBe(false);
    const related = await call("procedure_callees", {
      procedure,
      detail: "complete",
    });
    expect(parseEvidence(related.structuredContent)).toMatchObject({
      normalized_result: ["0x5000"],
      relationship_coverage: { status: "partial" },
    });
  },
);

cliTest.skipIf(process.platform === "win32")(
  "saves and checks Zword from a separate CLI invocation",
  async ({ cli }) => {
    const {
      root,
      environment: { REA_ZWORD_COMMAND: command },
    } = await fixture();
    const run = (...args: string[]) =>
      cli.run({
        arguments: [...args, "--json"],
        environment: {
          HOME: root,
          USERPROFILE: root,
          XDG_CONFIG_HOME: join(root, ".config"),
        },
        freshProcess: true,
      });
    const stored = await run("config", "--set", "REA_ZWORD_COMMAND=" + command);
    expect(stored.json).toMatchObject({ saved: ["REA_ZWORD_COMMAND"] });
    const doctor = await run("doctor", "--provider", "zword");
    expect(doctor.json).toMatchObject({
      healthy: true,
      scope: { providers: ["zword"] },
      scope_checks: expect.arrayContaining([
        expect.objectContaining({
          name: "zword-version",
          ok: true,
          details: expect.objectContaining({ command }),
        }),
      ]),
    });
  },
);

it("reports runtime limits and accepts a retry in the same MCP session after reset", async () => {
  const { open, call } = await fixture();
  await open();
  const inspect = await call("inspect_analysis_settings", {
    provider: "zword",
  });
  expect(inspect.structuredContent).toMatchObject({
    settings: expect.arrayContaining(
      [
        "zword.operation_timeout_ms",
        "zword.max_output_bytes",
        "zword.instruction_search_max_instructions",
        "regex.matching_deadline_ms",
        "regex.worker_heap_request_mib",
      ].map((setting) => expect.objectContaining({ setting })),
    ),
  });
  const update = (setting: string, value?: number) =>
    call("update_analysis_settings", {
      changes: [
        value === undefined
          ? { setting, action: "reset" }
          : { setting, action: "set", value },
      ],
    });
  for (const setting of [
    "zword.max_output_bytes",
    "zword.operation_timeout_ms",
  ]) {
    expect((await update(setting, 1)).isError).not.toBe(true);
    const error = parseMcpToolError(
      await call("procedure_pseudo_code", { procedure }),
    ).error;
    expect(error.details).toMatchObject({
      limit: { setting, effective_value: 1, source: "runtime" },
    });
    expect((await update(setting)).isError).not.toBe(true);
  }
  expect((await call("procedure_pseudo_code", { procedure })).isError).not.toBe(
    true,
  );
});

it("refuses unsupported targets before probing and exposes no editing operation", async () => {
  const { call, path, root, open } = await fixture();
  for (const [image, code] of [
    [elf(1, 1, 3), "architecture_unsupported"],
    [pe(0x8664, 64, 0x0002, true), "managed_target_unsupported"],
    [pe(0x8664, 64, 0), "target_role_unsupported"],
  ] as const) {
    const target = join(root, code);
    await writeFile(target, image);
    const refusal = parseMcpToolError(
      await call("open_binary", { path: target, provider_id: "zword" }),
    );
    expect(refusal.error.details).toMatchObject({
      rejections: expect.arrayContaining([
        expect.objectContaining({ code, provider_id: "zword" }),
      ]),
    });
  }
  expect(await fixturePathExists(join(root, "probed"))).toBe(false);
  await open();
  const editing = parseMcpToolError(
    await call("set_address_name", { address: "0x4010", name: "ignored" }),
  );
  expect(editing.error).toMatchObject({ code: "capability_unavailable" });
  expect((await call("list_documents")).structuredContent).toMatchObject({
    normalized_result: [path],
  });
});

it("uses address references for import slots without treating them as function entries", async () => {
  const { open, call } = await fixture();
  await open();
  const query = { procedure: "external", detail: "complete" };
  const callers = await call("procedure_callers", query);
  expect(callers.isError, JSON.stringify(callers.content)).not.toBe(true);
  expect(parseEvidence(callers.structuredContent).normalized_result).toEqual([
    "0x4010",
  ]);
  const incoming = await call("procedure_references", {
    ...query,
    direction: "incoming",
  });
  expect(
    parseEvidence(incoming.structuredContent).normalized_result,
  ).toMatchObject({
    procedure: {
      address: "0x6000",
      name: "external",
      body: { available: false },
    },
    references: [
      {
        source_address: "0x4015",
        target_address: "0x6000",
        target_procedure: null,
      },
    ],
  });
  expect((await call("procedure_pseudo_code", query)).isError).toBe(true);
});

it("rejects stale releases, changed imports and malformed pages without publishing false results", async () => {
  const { mode, call, open } = await fixture();
  await mode("old");
  expect((await open()).isError).toBe(true);
  await mode("wrong");
  expect((await open()).isError).not.toBe(true);
  expect((await call("list_documents")).isError).toBe(true);
  await call("close_binary");
  await mode("loop");
  expect((await open()).isError).not.toBe(true);
  expect((await call("list_procedures")).isError).toBe(true);
  for (const behavior of ["replace", "invalid"]) {
    await mode(behavior);
    expect((await call("procedure_pseudo_code", { procedure })).isError).toBe(
      true,
    );
  }
  await mode("error");
  const refusal = parseMcpToolError(
    await call("procedure_pseudo_code", { procedure }),
  );
  expect(refusal.error.message).toContain("decoding refused");
  await mode("normal");
  for (const selector of ["missing", "duplicate", "0x4011"]) {
    const { error } = parseMcpToolError(
      await call("procedure_pseudo_code", { procedure: selector }),
    );
    expect(error.category).toBe("invalid_input");
  }
  const response = await call("procedure_pseudo_code", {
    procedure: "0x4010",
    detail: "complete",
  });
  expect(parseEvidence(response.structuredContent).normalized_result).toBe(
    text,
  );
});

it("keeps interior addresses distinct and never resolves a computed call as a direct destination", async () => {
  const { open, call, mode } = await fixture();
  await open();
  const inspect = async (address: string) =>
    parseEvidence(
      (await call("inspect_native_instruction", { address })).structuredContent,
    ).normalized_result;
  const targets = async (address: string) =>
    parseEvidence(
      (await call("resolve_native_call_targets", { address }))
        .structuredContent,
    ).normalized_result;
  expect(await inspect("0x4012")).toMatchObject({
    status: "not-instruction-boundary",
    address: "0x4012",
    bytes: null,
    containing_instruction: { address: "0x4010", length: 5, mnemonic: "call" },
  });
  expect(await targets("0x4015")).toMatchObject({
    status: "unresolved",
    targets: [],
  });
  expect(await targets("0x4010")).toMatchObject({
    status: "direct",
    targets: [{ address: "0x5000" }],
  });
  await mode("mismatch");
  expect(
    (await call("inspect_native_instruction", { address: "0x4010" })).isError,
  ).toBe(true);
});

it("continues a procedure search across budget changes and rejects a mismatched cursor", async () => {
  const { open, call } = await fixture();
  await open();
  const setting = "zword.instruction_search_max_instructions";
  const search = (args: Record<string, unknown>) =>
    call("search_instructions", { procedure, mnemonic: "CALL", ...args });
  await call("update_analysis_settings", {
    changes: [{ setting, action: "set", value: 1 }],
  });
  const first = instructionSearchResultSchema.parse(
    parseEvidence((await search({})).structuredContent).normalized_result,
  );
  expect(first).toMatchObject({
    budget: { setting, max_instructions: 1 },
    searched: { scope: "procedure", instructions: 1 },
    matches: [{ address: "0x4010", mnemonic: "call", matched_operand: null }],
    complete: false,
    truncated: true,
  });
  const cursor = first.next_cursor;
  const mismatch = parseMcpToolError(await search({ operand: "rax", cursor }));
  expect(mismatch.error.code).toBe("invalid_request");
  await call("update_analysis_settings", {
    changes: [{ setting, action: "reset" }],
  });
  expect(
    parseEvidence((await search({ cursor, limit: 1 })).structuredContent)
      .normalized_result,
  ).toMatchObject({
    matches: [{ address: "0x4015", operands: ["rax"] }],
    complete: true,
    next_cursor: null,
  });
  expect(parseMcpToolError(await search({ scalar: "0x5000" })).error.code).toBe(
    "capability_unavailable",
  );
});

it("searches individual rendered operands and follows linear scan pages within inclusive bounds", async () => {
  const { open, call, mode } = await fixture();
  await open();
  const query = {
    mnemonic: "^LDR$",
    mode: "regex",
    operand: "x1, #8",
    start: "0x4010",
    end: "0x4014",
  };
  const search = (extra: Record<string, unknown> = {}) =>
    call("search_instructions", { ...query, ...extra });
  const first = instructionSearchResultSchema.parse(
    parseEvidence((await search()).structuredContent).normalized_result,
  );
  expect(first).toMatchObject({
    matches: [
      {
        address: "0x4010",
        operands: ["x0", "[x1, #8]"],
        matched_operand: 1,
        bytes: "200440f9",
      },
    ],
    searched: { scope: "range", ranges: [{ start: "0x4010", end: "0x4014" }] },
    complete: false,
  });
  expect(
    parseEvidence(
      (await search({ cursor: first.next_cursor })).structuredContent,
    ).normalized_result,
  ).toMatchObject({
    matches: [],
    searched: { instructions: 1, first: "0x4014" },
    complete: true,
  });
  await mode("mismatch");
  expect((await search()).isError).toBe(true);
});

it("preserves inclusive mapped search bounds and refuses weaker masks and inconsistent offsets", async () => {
  const { open, call, mode } = await fixture();
  await open();
  const search = async (mask: string) =>
    call("search_bytes", {
      pattern: "E8 ??",
      mask,
      start: "0x4010",
      end: "0x4014",
    });
  expect(
    parseEvidence((await search("F0 FF")).structuredContent).normalized_result,
  ).toMatchObject({
    complete: true,
    next_cursor: null,
    searched: {
      bytes: 5,
      blocks: [{ start: "0x4010", end: "0x4014", segment: "code" }],
    },
    matches: [
      { address: "0x4010", file_offset: 16, procedure: { name: procedure } },
    ],
  });
  expect((await search("E0 FF")).isError).toBe(true);
  await mode("mismatch");
  expect((await search("F0 FF")).isError).toBe(true);
});

it("refuses a replaced executable before using cached inventories", async () => {
  const { open, call, environment } = await fixture();
  await open();
  expect((await call("list_procedures")).isError).not.toBe(true);
  await writeFile(environment.REA_ZWORD_COMMAND, "different executable");
  expect((await call("list_procedures")).isError).toBe(true);
});

it("cancels an owned command and retries private store cleanup on close", async () => {
  const { open, mode, call, session, workspace, root } = await fixture();
  expect((await open()).isError).not.toBe(true);
  expect((await call("list_documents")).isError).not.toBe(true);
  const store = await workspace();
  await mode("hang");
  const controller = new AbortController();
  const request = session.execute(
    "procedure_pseudo_code",
    { procedure },
    { signal: controller.signal },
  );
  try {
    await waitFor(async () =>
      expect(await fixturePathExists(join(root, "busy"))).toBe(true),
    );
  } finally {
    controller.abort();
  }
  expect(await request).toMatchObject({
    ok: false,
    error: { _tag: "AnalysisCancelledError" },
  });
  const close = vi
    .spyOn(PrivateRuntimeRoot.prototype, "close")
    .mockRejectedValueOnce(new Error("busy store"));
  try {
    expect((await call("close_binary")).isError).toBe(true);
    expect(await fixturePathExists(store)).toBe(true);
    expect((await call("close_binary")).isError).not.toBe(true);
    expect(await fixturePathExists(store)).toBe(false);
  } finally {
    close.mockRestore();
  }
});
