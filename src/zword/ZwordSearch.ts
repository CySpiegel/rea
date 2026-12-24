import { z } from "zod";
import {
  AnalysisCapabilityUnavailableError,
  AnalysisInputError,
} from "../domain/analysisErrorCore.js";
import {
  bytePatternFields,
  byteSearchResultSchema,
  MAX_BYTE_SEARCH_MATCHES,
  validateBytePattern,
} from "../domain/native/bytePattern.js";
import { ZWORD, ZWORD_BYTE_SEARCH } from "./ZwordProviderMetadata.js";
import {
  analysisFlags,
  coordinate,
  count,
  hex,
  namedAddress,
  type ZwordQuery,
} from "./ZwordQuery.js";

export const searchPageFields = {
  status: z.literal("complete"),
  next_cursor: z.string().min(1).nullable(),
  total: count,
  skipped: count.default(0),
  returned: count,
};

export const validateSearchPage = (
  q: ZwordQuery,
  {
    hits,
    returned,
    total,
    skipped,
    next_cursor,
  }: {
    hits: readonly unknown[];
    returned: number;
    total: number;
    skipped: number;
    next_cursor: string | null;
  },
  cursor: string | undefined,
) => {
  if (
    hits.length !== returned ||
    skipped + returned > total ||
    (next_cursor === null) !== (skipped + returned === total) ||
    (next_cursor !== null && (!returned || next_cursor === cursor)) ||
    (cursor === undefined && skipped !== 0)
  )
    q.invalid("Zword search coverage and continuation disagree.");
};

const searchInput = z
  .object({
    ...bytePatternFields,
    start: z.string().optional(),
    end: z.string().optional(),
    cursor: z.string().min(1).optional(),
    limit: z.int().positive().max(MAX_BYTE_SEARCH_MATCHES).default(100),
  })
  .superRefine(validateBytePattern);
const range = z.object({
  address: coordinate,
  file_offset: count,
  size: z.int().positive(),
  name: z.string(),
});
const hit = z.object({
  address: coordinate,
  file_offset: count,
  function: namedAddress.nullish(),
  bytes: z.string().regex(/^[0-9a-f]{2}(?: [0-9a-f]{2})*$/u),
});
const unsupported = (reason: string) =>
  new AnalysisCapabilityUnavailableError(ZWORD.id, "search_bytes", reason, {
    userMessage: reason,
    remediationAction:
      "Select a shorter pattern with whole-nibble masks, narrow the range, or choose Ghidra.",
  });
const zwordPattern = ({ pattern, mask }: z.infer<typeof searchInput>) => {
  const digits = pattern.replace(/\s/gu, "").toLowerCase();
  if (digits.length > 512)
    throw unsupported("Zword accepts at most 256 bytes per pattern.");
  const bits = mask?.replace(/\s/gu, "").toLowerCase();
  let value = "";
  for (let i = 0; i < digits.length; i++) {
    const digit = digits[i]!;
    if (i > 0 && i % 2 === 0) value += " ";
    const selected = bits?.[i] ?? "f";
    if (digit === "?" || selected === "0") value += "?";
    else if (selected === "f") value += digit;
    else throw unsupported("Zword masks can only select complete nibbles.");
  }
  return value;
};

const bounds = (q: ZwordQuery, input: z.infer<typeof searchInput>) => {
  if (input.start === undefined && input.end === undefined) return undefined;
  const start = q.address(input.start ?? "0x0", "start");
  const last =
    input.end === undefined ? undefined : q.address(input.end, "end");
  if (last !== undefined && BigInt(last) < BigInt(start))
    throw new AnalysisInputError(q.operation, {
      userMessage: "The end address must be at or above the start address.",
    });
  if (last === "0xffffffffffffffff")
    throw unsupported("Zword requires a representable exclusive end address.");
  return {
    start,
    end: last === undefined ? "0xffffffffffffffff" : hex(BigInt(last) + 1n),
  };
};

const match = (
  q: ZwordQuery,
  ranges: z.infer<typeof range>[],
  row: z.infer<typeof hit>,
  pattern: string,
) => {
  const block = ranges.find((r) => {
    const delta = row.file_offset - r.file_offset;
    return (
      delta >= 0 &&
      delta + (pattern.length + 1) / 3 <= r.size &&
      BigInt(row.address) === BigInt(r.address) + BigInt(delta)
    );
  });
  if (
    !block ||
    row.bytes.length !== pattern.length ||
    pattern.split("").some((c, i) => c !== "?" && c !== row.bytes[i])
  )
    return q.invalid(
      "Zword byte match disagrees with the search pattern or mapping.",
    );
  return {
    address: row.address,
    segment: block.name,
    file_offset: row.file_offset,
    procedure: row.function
      ? {
          address: row.function.address,
          name: row.function.name ?? row.function.address,
        }
      : null,
  };
};

export const searchBytes = async (q: ZwordQuery, parameters: unknown) => {
  const parsed = searchInput.safeParse(parameters);
  if (!parsed.success)
    throw new AnalysisInputError(q.operation, { cause: parsed.error });
  const input = parsed.data;
  const pattern = zwordPattern(input);
  const selected = bounds(q, input);
  const limit = Math.min(256, input.limit);
  const page = await q.json(
    [
      "search-bytes",
      q.id,
      pattern,
      ...analysisFlags,
      "--build-functions",
      "--limit",
      String(limit),
      ...(selected ? ["--range", selected.start + ".." + selected.end] : []),
      ...(input.cursor === undefined ? [] : ["--cursor=" + input.cursor]),
    ],
    z.object({
      ...q.header,
      tool: z.literal("search_bytes"),
      ...searchPageFields,
      query: z.object({ pattern: z.literal(pattern) }),
      hits: z.array(hit).max(limit),
      functions: z.looseObject({ state: z.string() }),
      work: z.looseObject({ stopped: z.null(), bytes_scanned: count }),
      scope: z.object({
        bytes: count,
        ranges: z.object({ count, listed: z.array(range) }),
        scope: selected
          ? z.object({
              kind: z.literal("range"),
              start: z.literal(selected.start),
              end: z.literal(selected.end),
            })
          : z.object({ kind: z.literal("mapped") }),
      }),
    }),
  );
  validateSearchPage(q, page, input.cursor);
  const { hits, scope, next_cursor } = page;
  const ranges = scope.ranges.listed;
  if (ranges.length !== scope.ranges.count)
    throw unsupported(
      "Zword omitted some mapped ranges. REA needs all ranges to report byte coverage.",
    );
  if (input.cursor === undefined && page.work.bytes_scanned !== scope.bytes)
    q.invalid("Zword byte coverage and mapped scope disagree.");
  q.facts["byte_search"] = page;
  q.limitations.add(ZWORD_BYTE_SEARCH);
  q.limitations.add(
    "Coverage describes the mapped query across pages. Function labels use inferred extents and may be missing.",
  );
  const result = byteSearchResultSchema.safeParse({
    matches: hits.map((row) => match(q, ranges, row, pattern)),
    complete: next_cursor === null,
    next_cursor,
    searched: {
      bytes: scope.bytes,
      blocks: ranges.map((r) => ({
        segment: r.name,
        start: r.address,
        end: hex(BigInt(r.address) + BigInt(r.size) - 1n),
        bytes: r.size,
      })),
      skipped_uninitialized: [],
      skipped_not_loaded: [],
      skipped_overlays: [],
    },
  });
  if (!result.success)
    return q.invalid("Zword returned inconsistent byte range coverage.");
  return result.data;
};
