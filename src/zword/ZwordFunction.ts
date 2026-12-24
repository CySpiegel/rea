import { z } from "zod";
import { knownCoverageStatusSchema as coverage } from "../domain/coverage.js";
import { digestSchema } from "../domain/digests.js";
import { functionDossierSchema } from "../domain/native/functionDossier.js";
import type { RelationshipCoverage } from "../domain/relationshipCoverage.js";
import { NO_VALUE_FLOW, ZWORD_REFERENCES } from "./ZwordProviderMetadata.js";
import {
  analysisFlags,
  coordinate,
  count,
  hex,
  namedAddress,
  paging,
  toIdentity,
  type ZwordQuery,
} from "./ZwordQuery.js";

type Procedure = ReturnType<typeof toIdentity>;
export const pseudocode = async (q: ZwordQuery, address: string) => {
  const schema = z.object({
    ...q.header,
    ...paging,
    status: coverage,
    address: z.literal(address),
    address_match: z.literal("entry"),
    analysis_status: coverage,
    complete_text: z.boolean(),
    pseudocode: z.string(),
    lines_returned: count,
    decompilation: z.looseObject({
      artifact_id: digestSchema,
      graph_artifact_id: digestSchema,
      line_count: count,
      status: coverage,
      ir_status: coverage,
      ssa_status: coverage,
    }),
    graph: z.looseObject({ artifact_id: digestSchema, status: coverage }),
  });
  const chunks: string[] = [];
  let offset = 0;
  let first: z.infer<typeof schema> | undefined;
  while (true) {
    const page = await q.json(
      [
        "decompile",
        q.id,
        address,
        ...analysisFlags,
        "--max-bytes",
        "1048576",
        "--offset",
        String(offset),
      ],
      schema,
    );
    first ??= page;
    const d = page.decompilation;
    if (
      page.offset !== offset ||
      d.artifact_id !== first.decompilation.artifact_id ||
      d.line_count !== first.decompilation.line_count ||
      page.graph.artifact_id !== first.graph.artifact_id ||
      d.graph_artifact_id !== page.graph.artifact_id
    )
      q.invalid("Zword changed the selected decompilation during paging.");
    if (
      [
        page.status,
        page.analysis_status,
        page.graph.status,
        d.ir_status,
        d.ssa_status,
        d.status,
      ].includes("partial")
    )
      q.limitations.add(
        "Zword reports partial analysis. Even a complete rendering can omit behavior.",
      );
    chunks.push(page.pseudocode);
    offset += page.lines_returned;
    if (page.next_offset === null) {
      if (
        offset !== d.line_count ||
        (chunks.length === 1 && !page.complete_text)
      )
        q.invalid("Incomplete Zword pseudocode without continuation.");
      break;
    }
    if (
      page.lines_returned === 0 ||
      offset >= d.line_count ||
      page.next_offset !== offset ||
      page.complete_text
    )
      q.invalid("Invalid Zword pseudocode continuation.");
  }
  q.facts["decompilation"] = {
    analysis_status: first.analysis_status,
    graph: first.graph,
    details: first.decompilation,
    pages: chunks.length,
  };
  return { text: chunks.join(""), graphId: first.graph.artifact_id };
};

const instruction = z
  .object({
    address: coordinate,
    size: z.int().positive(),
    text: z.string().min(1),
    flow: z.string().min(1),
    bytes: z.string().regex(/^(?:[0-9a-f]{2})+$/u),
  })
  .refine((i) => i.bytes.length === i.size * 2);
const block = z.object({
  start: coordinate,
  instructions: z.array(instruction).min(1),
  successors: z.array(coordinate),
});
const lastByte = (i: z.infer<typeof instruction>) =>
  BigInt(i.address) + BigInt(i.size) - 1n;
export const disassemble = async (
  q: ZwordQuery,
  address: string,
  graphId?: string,
) => {
  const entry = coordinate.refine((a) => a === address);
  const artifact =
    graphId ??
    (
      await q.json(
        ["analyze-id", q.id, "--address", address],
        z.object({
          ...q.header,
          address: entry,
          artifact_id: digestSchema,
          status: coverage,
        }),
      )
    ).artifact_id;
  const { first, rows } = await q.pages(
    ["read", q.id, address, "--artifact-id", artifact],
    z.object({
      ...q.header,
      ...paging,
      address: entry,
      artifact_id: z.literal(artifact),
      status: coverage,
      blocks: z.array(block),
      block_count: count,
      instruction_count: count,
      warnings: z.array(z.string()),
      warnings_truncated: z.boolean(),
    }),
    { extract: (p) => p.blocks, total: (p) => p.block_count },
  );
  const instructions = rows
    .flatMap((b) => b.instructions)
    .sort((a, b) => Number(BigInt(a.address) - BigInt(b.address)));
  if (
    instructions.length !== first.instruction_count ||
    !instructions.some((i) => i.address === address) ||
    rows.some((b) => b.instructions[0]?.address !== b.start)
  )
    q.invalid(
      "Zword graph counts or instruction starts do not match the selected graph.",
    );
  q.facts["disassembly"] = {
    artifact_id: artifact,
    status: first.status,
    warnings: first.warnings,
    warnings_truncated: first.warnings_truncated,
    instruction_count: instructions.length,
    block_count: rows.length,
  };
  if (first.status === "partial")
    q.limitations.add(
      "The reachable disassembly is partial. Missing instructions or successors remain unknown.",
    );
  const ranges: { start: string; end: string }[] = [];
  let length = 0;
  for (const i of instructions) {
    const previous = ranges.at(-1);
    const end = lastByte(i);
    if (previous && BigInt(i.address) <= BigInt(previous.end) + 1n) {
      if (end > BigInt(previous.end)) {
        length += Number(end - BigInt(previous.end));
        previous.end = hex(end);
      }
    } else {
      ranges.push({ start: i.address, end: hex(end) });
      length += i.size;
    }
  }
  const span = BigInt(ranges.at(-1)!.end) - BigInt(ranges[0]!.start) + 1n;
  return {
    length,
    body: {
      available: true as const,
      provenance: "Union of Zword reachable instruction bytes",
      ranges,
      total_bytes: length,
      span_bytes: span <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(span) : null,
      non_contiguous: ranges.length > 1,
      contains_entry: true,
    },
    instructions,
    assembly: instructions.map((i) => i.address + "  " + i.text),
    blocks: rows.map((b) => ({
      start: b.start,
      end: hex(lastByte(b.instructions.at(-1)!)),
      successors: b.successors,
    })),
  };
};

const referenceIndex = z.looseObject({
  status: coverage,
  index_id: digestSchema,
});
const target = z.object({ address: coordinate });
const reference = z.looseObject({
  source: coordinate,
  target: coordinate,
  kind: z.string(),
  function: namedAddress.nullish(),
});
const unavailable = {
  available: false as const,
  reason:
    "Zword does not report all REA reference kind flags. See raw_result for the native classification.",
};
export const incoming = async (
  q: ZwordQuery,
  address: string,
  procedure: Procedure | null,
) => {
  const { first, rows } = await q.pages(
    ["xrefs", q.id, address, ...analysisFlags],
    z.object({
      ...q.header,
      ...paging,
      total: count,
      status: coverage,
      subject: z.object({
        targets: z
          .array(target)
          .refine((rows) => rows.some((t) => t.address === address)),
      }),
      reference_index: referenceIndex,
      references: z.array(reference),
    }),
    {
      extract: (p) => p.references,
      total: (p) => p.total,
      pin: (p) => p.reference_index.index_id,
    },
  );
  q.limitations.add(ZWORD_REFERENCES);
  q.facts["xrefs"] = {
    status: first.status,
    index: first.reference_index,
    references: rows,
  };
  if (first.status === "partial" || first.reference_index.status === "partial")
    q.limitations.add(
      "Zword's reference index is partial. An empty result does not establish absence.",
    );
  return rows
    .filter((r) => r.target === address)
    .map((r) => ({
      source_address: r.source,
      target_address: r.target,
      source_procedure: r.function ? toIdentity(r.function) : null,
      target_procedure: procedure,
      kind: unavailable,
    }));
};

const relation = z.looseObject({
  address: coordinate.optional(),
  slot_address: coordinate.optional(),
  name: z.string().nullable().exactOptional(),
  via: z.string(),
  call_sites: z.array(coordinate),
  call_site_count: count,
});
export const related = async (
  q: ZwordQuery,
  procedure: Procedure,
  direction: "callers" | "callees",
) => {
  const { address } = procedure;
  const { first, rows } = await q.pages(
    [direction, q.id, address, ...analysisFlags],
    z.object({
      ...q.header,
      ...paging,
      total: count,
      status: coverage,
      direction: z.literal(direction),
      subject: z.object({
        function: namedAddress.refine((f) => f.address === address),
      }),
      reference_index: referenceIndex,
      callers: z.array(relation).optional(),
      callees: z.array(relation).optional(),
    }),
    {
      extract: (p) => p[direction] ?? q.invalid("Missing relationship rows."),
      total: (p) => p.total,
      pin: (p) => p.reference_index.index_id,
    },
  );
  q.limitations.add(ZWORD_REFERENCES);
  q.facts[direction] = {
    status: first.status,
    index: first.reference_index,
    rows,
  };
  if (first.status === "partial" || first.reference_index.status === "partial")
    q.limitations.add(
      "Zword's call index is partial. Unresolved edges may be missing.",
    );
  const procedures = new Map<string, Procedure>();
  const edges = [];
  for (const row of rows) {
    const destination = row.address ?? row.slot_address;
    if (destination === undefined) continue;
    const other =
      row.address === undefined
        ? null
        : toIdentity({ address: row.address, name: row.name ?? null });
    if (row.via === "call" && other) procedures.set(destination, other);
    if (row.call_site_count !== row.call_sites.length)
      q.limitations.add("Zword did not report all indexed call sites.");
    if (direction === "callees")
      for (const source of row.call_sites)
        edges.push({
          source_address: source,
          target_address: destination,
          source_procedure: procedure,
          target_procedure: other,
          kind: unavailable,
        });
  }
  return { procedures: [...procedures.values()], edges };
};

export const relationshipCoverage = (
  direction?: "callers" | "callees",
): RelationshipCoverage => ({
  status: "partial",
  limited_directions:
    direction === "callers"
      ? ["callers"]
      : direction === "callees"
        ? ["callees"]
        : ["callers", "callees"],
  limitations: [ZWORD_REFERENCES],
  discovery: {
    ...(direction === "callees"
      ? {}
      : { callers: { status: "partial", reason: ZWORD_REFERENCES } }),
    ...(direction === "callers"
      ? {}
      : { callees: { status: "partial", reason: ZWORD_REFERENCES } }),
  },
});
export const outgoingLimitation =
  "Outgoing references cover reported interprocedural transfer sites only. Data and unresolved targets may be missing.";
export const dossier = async (q: ZwordQuery, procedure: Procedure) => {
  const { address } = procedure;
  const code = await pseudocode(q, address);
  const graph = await disassemble(q, address, code.graphId);
  const callers = await related(q, procedure, "callers");
  const callees = await related(q, procedure, "callees");
  const refs = await incoming(q, address, procedure);
  q.limitations.add(outgoingLimitation);
  q.limitations.add(NO_VALUE_FLOW);
  q.limitations.add(
    "Signatures, locals, comments, resolved strings and native API facts are unavailable.",
  );
  return functionDossierSchema.parse({
    procedure: { ...procedure, body: graph.body, signature: null, locals: [] },
    pseudocode: code.text,
    assembly: graph.assembly,
    basic_blocks: graph.blocks,
    callers: callers.procedures,
    callees: callees.procedures,
    incoming_references: refs,
    outgoing_references: callees.edges,
    referenced_names: [],
    referenced_strings: [],
    comments: [],
    native_api: null,
    native_value_flow: null,
    facet_availability: {
      comments: { available: false, reason: "Annotations disabled." },
      strings_names: {
        available: false,
        reason: "No resolved string or name references.",
      },
    },
    limitations: [...q.limitations],
  });
};
