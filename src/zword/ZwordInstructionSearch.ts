import { z } from "zod";
import {
  AnalysisCapabilityUnavailableError,
  AnalysisInputError,
} from "../domain/analysisErrorCore.js";
import { currentAnalysisSettingOverride } from "../domain/analysisOperationSnapshot.js";
import { digestCanonicalValue } from "../domain/canonicalDigest.js";
import { knownCoverageStatusSchema } from "../domain/coverage.js";
import { digestSchema } from "../domain/digests.js";
import { analysisInputErrorFromIssues } from "../domain/inputIssueProjection.js";
import {
  instructionQueryFields,
  instructionSearchResultSchema,
  validateInstructionSearch,
  MAX_INSTRUCTION_SEARCH_MATCHES,
  ZWORD_INSTRUCTION_PAGE_SIZE,
  ZWORD_INSTRUCTION_SEARCH_BUDGET_SETTING as setting,
} from "../domain/native/nativeInstructionSearch.js";
import { disassemble } from "./ZwordFunction.js";
import { instructionText } from "./ZwordInstruction.js";
import { ZWORD, ZWORD_INSTRUCTION_SEARCH } from "./ZwordProviderMetadata.js";
import {
  analysisFlags,
  coordinate,
  count,
  hex,
  namedAddress,
  type ZwordQuery,
} from "./ZwordQuery.js";
import { searchPageFields, validateSearchPage } from "./ZwordSearch.js";

const querySchema = z
  .object({
    ...instructionQueryFields,
    procedure: z.string().min(1).optional(),
    start: z.string().optional(),
    end: z.string().optional(),
    document: z.string().optional(),
    limit: z.int().positive().max(MAX_INSTRUCTION_SEARCH_MATCHES).default(100),
    cursor: z.string().min(1).optional(),
  })
  .superRefine(validateInstructionSearch);
type Query = z.infer<typeof querySchema>;
type Page = z.infer<typeof instructionSearchResultSchema>;
type Match = Page["matches"][number];
type Instruction = Pick<Match, "address" | "bytes" | "procedure"> & {
  text: string;
};
type Location = Pick<Page["searched"], "scope" | "ranges"> & {
  instructions: Instruction[];
  next: string | null;
};

const searchCursor = (
  q: ZwordQuery,
  { cursor, limit: _limit, ...query }: Query,
) => {
  const binding = digestCanonicalValue({
    provider: ZWORD.id,
    operation: q.operation,
    target: q.id,
    analysis_profile: q.profileDigest,
    query,
  });
  const encode = (token: string | undefined, offset: number) => {
    const suffix = String(offset) + "." + (token ?? "");
    return digestCanonicalValue([binding, suffix]) + "." + suffix;
  };
  const invalid = () =>
    new AnalysisInputError(
      q.operation,
      {
        conformsToInputContract: true,
        userMessage:
          "This cursor does not match the selected Zword instruction search.",
        remediationAction:
          "Use the original target, analysis profile, query, scope and document, or start a new search without the cursor.",
      },
      [
        {
          path: ["cursor"],
          reason: "invalid_value",
          observed: {
            differing_component: "unknown",
            bound_to: [
              "target",
              "analysis_profile",
              "query",
              "scope",
              "document",
            ],
          },
        },
      ],
    );
  if (cursor === undefined)
    return { token: undefined, offset: 0, encode, invalid };
  const match = /^[0-9a-f]{64}\.([0-9]{1,16})\.([^\0]*)$/u.exec(cursor);
  const offset = Number(match?.[1]);
  const token = match?.[2] || undefined;
  if (
    !match ||
    !Number.isSafeInteger(offset) ||
    encode(token, offset) !== cursor
  )
    throw invalid();
  return { token, offset, encode, invalid };
};

const linearHit = z.object({
  address: coordinate,
  bytes: z.string().regex(/^[0-9a-f]{2}(?: [0-9a-f]{2})*$/u),
  function: namedAddress.nullish(),
  text: z.string().min(1),
  reached: z.literal("linear_scan"),
});

const bounds = (q: ZwordQuery, query: Query) => {
  const start = BigInt(q.address(query.start ?? "0x0", "start"));
  const end = BigInt(q.address(query.end ?? "0xffffffffffffffff", "end"));
  if (start > end)
    throw new AnalysisInputError(q.operation, {
      userMessage: "The end address must be at or above the start address.",
    });
  return { start, end };
};

const linearPage = async (
  q: ZwordQuery,
  query: Query,
  cursor: string | undefined,
): Promise<Location> => {
  const { start, end } = bounds(q, query);
  const page = await q.json(
    [
      "search-insns",
      q.id,
      "*",
      ...analysisFlags,
      "--source",
      "linear",
      "--index",
      "off",
      "--build-functions",
      "--limit",
      String(ZWORD_INSTRUCTION_PAGE_SIZE),
      ...(cursor === undefined ? [] : ["--cursor=" + cursor]),
    ],
    z.object({
      ...q.header,
      ...searchPageFields,
      tool: z.literal("search_instructions"),
      query: z.object({ pattern: z.literal("*"), instructions: z.literal(1) }),
      hits: z.array(linearHit).max(ZWORD_INSTRUCTION_PAGE_SIZE),
      functions: z.looseObject({
        index_id: digestSchema,
        status: knownCoverageStatusSchema,
      }),
      work: z.looseObject({ stopped: z.null(), instructions_decoded: count }),
      source: z.object({
        kind: z.literal("linear_scan"),
        ranges: z.object({
          count,
          listed: z.array(
            z.object({ address: coordinate, size: z.int().positive() }),
          ),
        }),
      }),
    }),
  );
  validateSearchPage(q, page, cursor);
  const { source, functions, work, total, skipped } = page;
  if (source.ranges.count !== source.ranges.listed.length)
    throw new AnalysisCapabilityUnavailableError(
      ZWORD.id,
      q.operation,
      "Zword omitted some executable ranges. Select a procedure for exact scope.",
    );
  q.facts["linear_scan"] = { source, functions, work, total, skipped };
  const ranges = source.ranges.listed.flatMap((r) => {
    const first = BigInt(r.address);
    const last = first + BigInt(r.size) - 1n;
    if (last < start || first > end) return [];
    return [
      {
        start: hex(first < start ? start : first),
        end: hex(last > end ? end : last),
      },
    ];
  });
  const instructions = page.hits.flatMap((row) => {
    const address = BigInt(row.address);
    if (address < start || address > end) return [];
    if (
      !ranges.some(
        (r) => address >= BigInt(r.start) && address <= BigInt(r.end),
      )
    )
      q.invalid("Zword returned an instruction outside its decoded ranges.");
    const procedure = row.function
      ? {
          address: row.function.address,
          name: row.function.name ?? row.function.address,
        }
      : null;
    return [
      {
        address: row.address,
        text: row.text,
        bytes: row.bytes.replaceAll(" ", ""),
        procedure,
      },
    ];
  });
  return {
    scope:
      query.start === undefined && query.end === undefined
        ? "program"
        : "range",
    ranges,
    instructions,
    next: page.next_cursor,
  };
};

const procedurePage = async (
  q: ZwordQuery,
  selector: string,
): Promise<Location> => {
  const {
    procedure: { address, name },
  } = await q.procedure(selector, false);
  const graph = await disassemble(q, address);
  return {
    scope: "procedure",
    ranges: graph.body.ranges,
    instructions: graph.instructions.map((i) => ({
      address: i.address,
      text: i.text,
      bytes: i.bytes,
      procedure: { address, name },
    })),
    next: null,
  };
};

const matchingRows = async (
  q: ZwordQuery,
  query: Query,
  rows: Instruction[],
) => {
  const parsed = rows.map((row) => instructionText(q, row.text));
  const criteria = { mode: query.mode, case_sensitive: query.case_sensitive };
  const mnemonics =
    query.mnemonic === undefined
      ? undefined
      : new Set(
          await q.matchingIndices(
            { ...criteria, pattern: query.mnemonic },
            parsed.map((r) => r.mnemonic),
            true,
          ),
        );
  const operands =
    query.operand === undefined
      ? undefined
      : new Set(
          await q.matchingIndices(
            { ...criteria, pattern: query.operand },
            parsed.flatMap((r) => r.operands),
          ),
        );
  let offset = 0;
  const matches: Match[] = [];
  let examined = 0;
  for (const [i, { mnemonic, operands: values }] of parsed.entries()) {
    examined++;
    const operand = operands
      ? values.findIndex((_, j) => operands.has(offset + j))
      : null;
    offset += values.length;
    if ((mnemonics && !mnemonics.has(i)) || operand === -1) continue;
    const { address, bytes, procedure } = rows[i]!;
    matches.push({
      address,
      bytes,
      procedure,
      mnemonic,
      operands: values,
      matched_operand: operand,
      matched_scalar: null,
    });
    if (matches.length === query.limit) break;
  }
  return { matches, examined };
};

export const searchInstructions = async (
  q: ZwordQuery,
  parameters: unknown,
) => {
  const parsed = querySchema.safeParse(parameters);
  if (!parsed.success)
    throw analysisInputErrorFromIssues(
      q.operation,
      parsed.error.issues,
      parameters,
    );
  const query = parsed.data;
  if (query.scalar !== undefined)
    throw new AnalysisCapabilityUnavailableError(
      ZWORD.id,
      q.operation,
      "Zword does not supply the operand index for decoded scalars.",
      {
        userMessage:
          "Zword supports mnemonic and operand text searches. A constant match alone cannot identify a decoded immediate operand.",
        remediationAction:
          "Reopen the target with provider_id ghidra and repeat the scalar query, or search for a mnemonic or operand.",
      },
    );
  const cursor = searchCursor(q, query);
  const page =
    query.procedure === undefined
      ? await linearPage(q, query, cursor.token)
      : await procedurePage(q, query.procedure);
  const { instructions, scope, ranges } = page;
  const max =
    currentAnalysisSettingOverride(setting) ?? ZWORD_INSTRUCTION_PAGE_SIZE;
  const start = cursor.offset;
  if (start > 0 && start >= instructions.length) throw cursor.invalid();
  const rows = instructions.slice(start, start + max);
  const { matches, examined } = await matchingRows(q, query, rows);
  const end = start + examined;
  const next =
    end < instructions.length
      ? cursor.encode(cursor.token, end)
      : page.next === null
        ? null
        : cursor.encode(page.next, 0);
  q.limitations.add(ZWORD_INSTRUCTION_SEARCH);
  const result = instructionSearchResultSchema.safeParse({
    matches,
    searched: {
      scope,
      ranges,
      skipped: [],
      instructions: examined,
      first: rows[0]?.address ?? null,
      last: rows[examined - 1]?.address ?? null,
    },
    budget: { setting, max_instructions: max },
    truncated:
      next !== null && examined === max && matches.length < query.limit,
    complete: next === null,
    next_cursor: next,
  });
  if (!result.success)
    return q.invalid(
      "Zword instruction search coverage and continuation disagree.",
    );
  return result.data;
};
