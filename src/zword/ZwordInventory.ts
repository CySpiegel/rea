import { z } from "zod";
import { knownCoverageStatusSchema as coverage } from "../domain/coverage.js";
import {
  analysisSearchPredicate,
  analysisSearchQuerySchema,
} from "../domain/analysisSearch.js";
import { AnalysisInputError } from "../domain/analysisErrorCore.js";
import { digestSchema } from "../domain/digests.js";
import type { JsonValue } from "../domain/jsonValue.js";
import { MAX_READ_BYTES_LENGTH } from "../domain/native/nativeByteRead.js";
import {
  matchRegexValues,
  type RegexConfigurationSnapshot,
} from "../process/RegexMatcher.js";
import { ZWORD_STRINGS } from "./ZwordProviderMetadata.js";
import {
  coordinate,
  count,
  hex,
  namedAddress,
  paging,
  type ZwordQuery,
} from "./ZwordQuery.js";

const segment = z.object({
  address: coordinate,
  name: z.string(),
  memory_size: count,
  file_offset: count,
  file_size: count,
  executable: z.boolean(),
  writable: z.boolean(),
  readable: z.boolean(),
});
const contains = (row: z.infer<typeof segment>, address: string) => {
  const delta = BigInt(address) - BigInt(row.address);
  return delta >= 0n && delta < BigInt(row.memory_size);
};
const procedurePage = z.object({
  candidate: namedAddress.extend({
    confidence: z.string(),
    evidence: z.array(z.looseObject({ kind: z.string() })),
  }),
});
const stringRow = z.object({
  address: coordinate.nullable(),
  text: z.string(),
  encoding: z.string(),
  nul_terminated: z.boolean(),
  byte_length: count,
  text_truncated: z.boolean(),
  file_offset: count,
});
const stringIndex = z.looseObject({
  index_id: digestSchema,
  binary_id: digestSchema,
  status: coverage,
  coverage: z.looseObject({
    truncated_texts: count,
    budget_limited: z.boolean(),
  }),
});

const procedures = async (q: ZwordQuery) => {
  const sweep = await q.json(
    ["sweep-prepare", q.id],
    z.looseObject({
      ...q.header,
      sweep_id: digestSchema,
      candidate_count: count,
      discovery_status: coverage,
      discovery_warnings: z.array(z.string()),
    }),
  );
  const { rows } = await q.pages(
    ["sweep-page", q.id, sweep.sweep_id],
    z.object({
      ...q.header,
      ...paging,
      sweep_id: z.literal(sweep.sweep_id),
      entries: z.array(procedurePage),
    }),
    {
      extract: (p) => p.entries,
      total: () => sweep.candidate_count,
      limit: 128,
    },
  );
  const named: Entry[] = [];
  const entries = rows.map(({ candidate }) => {
    const row = {
      address: candidate.address,
      value: candidate.name ?? candidate.address,
    };
    if (candidate.name != null) named.push(row);
    return row;
  });
  return { sweep, entries, named };
};

const strings = async (q: ZwordQuery) => {
  const index = await q.json(
    ["strings-build", q.id],
    stringIndex.extend(q.header),
  );
  const { rows } = await q.pages(
    ["strings", q.id, "--index-id", index.index_id],
    z.object({
      ...paging,
      index: stringIndex.extend({
        ...q.header,
        index_id: z.literal(index.index_id),
      }),
      total: count,
      strings: z.array(stringRow),
    }),
    { extract: (p) => p.strings, total: (p) => p.total },
  );
  const entries = rows.flatMap((s) =>
    s.address === null
      ? []
      : [
          {
            address: s.address,
            value: s.text,
            string: {
              encoding: s.encoding,
              encoding_status: "inferred",
              termination: s.nul_terminated
                ? "present_or_not_required"
                : "missing",
              byte_length: s.byte_length,
            },
          },
        ],
  );
  return {
    index,
    entries,
    unmapped: rows.length - entries.length,
    truncated: rows
      .filter((r) => r.address !== null && r.text_truncated)
      .map((r) => ({ address: r.address, file_offset: r.file_offset })),
  };
};

const segments = async (q: ZwordQuery) => {
  const schema = z
    .object({
      path: z.literal(q.image),
      segments_page: z.object({ ...paging, total: count }),
      image: z.object({
        segments: z.array(segment),
        format: z.string(),
        architecture: z.string(),
      }),
    })
    .transform((row) => ({ ...row.segments_page, image: row.image }));
  const { rows } = await q.pages(["inspect", q.image], schema, {
    extract: (p) => p.image.segments,
    total: (p) => p.total,
    limit: 100,
  });
  return rows;
};

type Entry = { address: string; value: string };
export class ZwordInventory {
  #procedures?: Awaited<ReturnType<typeof procedures>>;
  #strings?: Awaited<ReturnType<typeof strings>>;
  #segments?: Awaited<ReturnType<typeof segments>>;
  constructor(
    readonly format: string,
    private readonly regex: RegexConfigurationSnapshot,
  ) {}
  async entries(
    q: ZwordQuery,
    parameters: Readonly<Record<string, JsonValue>>,
  ) {
    const isStrings =
      q.operation === "list_strings" || q.operation === "search_strings";
    let entries: Entry[];
    if (isStrings) {
      const {
        index,
        entries: values,
        unmapped,
        truncated,
      } = (this.#strings ??= await strings(q));
      q.facts["strings"] = { index, unmapped, truncated };
      q.limitations.add(ZWORD_STRINGS);
      if (
        index.status === "partial" ||
        index.coverage.budget_limited ||
        index.coverage.truncated_texts > 0
      )
        q.limitations.add(
          "Zword reported partial string coverage or truncated text. Missing matches are inconclusive.",
        );
      entries = values;
    } else {
      const {
        entries: values,
        named,
        sweep,
      } = (this.#procedures ??= await procedures(q));
      q.facts["discovery"] = sweep;
      if (q.operation === "list_procedures")
        q.limitations.add(
          "Unnamed procedures use their entry address for display.",
        );
      if (sweep.discovery_status === "partial")
        q.limitations.add(
          "Zword's procedure discovery is partial. Missing entries do not establish absence.",
        );
      entries = q.operation === "list_procedures" ? values : named;
      if (q.operation === "list_names") {
        entries = await this.names(q, named);
      }
    }
    if (parameters.address !== undefined) {
      const address = q.address(parameters.address);
      return entries.filter((e) => e.address === address);
    }
    if (!q.operation.startsWith("search_")) return entries;
    const parsed = analysisSearchQuerySchema.safeParse(parameters);
    if (!parsed.success)
      throw new AnalysisInputError(q.operation, { cause: parsed.error });
    const query = parsed.data;
    if (query.mode === "literal") {
      const matches = analysisSearchPredicate(query);
      return entries.filter((e) => matches(e.value));
    }
    const result = await matchRegexValues({
      operation: q.operation,
      pattern: query.pattern,
      caseSensitive: query.case_sensitive,
      values: entries.map((e) => e.value),
      signal: q.signal,
      ...this.regex,
    });
    if (!result.ok) throw result.error;
    return result.value.map((i) => entries[i]!);
  }
  async names(q: ZwordQuery, functions: Entry[]) {
    const values = functions.slice();
    if (this.format === "pe") {
      q.limitations.add(
        "PE names cover named procedure candidates only. Data names and import slots are not enumerated.",
      );
      return values;
    }
    const symbol = z.object({
      name: z.string().nullable(),
      address: coordinate.nullish(),
      kind: z.string(),
      role: z.string(),
      section: z.string().nullish(),
    });
    const { first, rows } = await q.pages(
      ["symbols", q.id],
      z.object({
        ...q.header,
        ...paging,
        total: count,
        symbols: z.array(symbol),
        status: coverage,
        not_read: z.array(z.string()),
        warnings: z.array(z.string()),
      }),
      { extract: (p) => p.symbols, total: (p) => p.total },
    );
    q.facts["symbols"] = {
      status: first.status,
      not_read: first.not_read,
      warnings: first.warnings,
    };
    q.limitations.add(
      "Includes mapped, defined ELF or Mach-O symbol table names and named procedures. Undefined symbols and debug entries are excluded.",
    );
    const mapped = (this.#segments ??= await segments(q));
    const seen = new Set(values.map((e) => e.address + ":" + e.value));
    for (const { address, name, kind, role, section } of rows) {
      if (
        !address ||
        !name ||
        role === "debug" ||
        role === "import" ||
        kind === "file" ||
        section === "SHN_UNDEF" ||
        !mapped.some((s) => contains(s, address))
      )
        continue;
      const key = address + ":" + name;
      if (!seen.has(key)) values.push({ address, value: name });
      seen.add(key);
    }
    return values;
  }
  async mapped(q: ZwordQuery, address: string) {
    return (this.#segments ??= await segments(q)).some((s) =>
      contains(s, address),
    );
  }
  async regions(q: ZwordQuery) {
    const rows = (this.#segments ??= await segments(q));
    q.facts["segments"] = rows;
    q.limitations.add(
      "Image segments use declared virtual sizes and permissions. Section subdivisions are not enumerated.",
    );
    return rows.map((s) => ({
      name: s.name,
      start: s.address,
      end: hex(BigInt(s.address) + BigInt(s.memory_size)),
      readable: s.readable,
      writable: s.writable,
      executable: s.executable,
      permissions: { available: true, source: "zword-image-segment" },
      provenance: "zword-image-segment",
      sections: [],
    }));
  }
}

export const readMappedBytes = async (
  q: ZwordQuery,
  address: string,
  length: unknown,
) => {
  const parsed = z.int().min(1).max(MAX_READ_BYTES_LENGTH).safeParse(length);
  if (!parsed.success)
    throw new AnalysisInputError(q.operation, { cause: parsed.error });
  const requested = parsed.data;
  const bytes: Buffer[] = [];
  let returned = 0;
  const offsets = [];
  while (returned < requested) {
    const start = hex(BigInt(address) + BigInt(returned));
    const size = Math.min(4096, requested - returned);
    const read = await q.json(
      [
        "read-native-bytes",
        q.id,
        start,
        "--length",
        String(size),
        "--allow-short",
      ],
      z.object({
        ...q.header,
        address: z.literal(start),
        file_offset: count,
        source_index: z.literal(0),
        data_base64: z.base64(),
      }),
    );
    const chunk = Buffer.from(read.data_base64, "base64");
    if (chunk.length > size)
      q.invalid("Zword returned more bytes than requested.");
    if (q.operation === "address_to_file_offset") {
      if (chunk.length !== 1) q.invalid("Zword did not read the mapped byte.");
      return { address, file_offset: read.file_offset };
    }
    offsets.push({
      address: start,
      file_offset: read.file_offset,
      length: chunk.length,
    });
    bytes.push(chunk);
    returned += chunk.length;
    if (chunk.length < size) break;
  }
  q.facts["mappings"] = offsets;
  q.limitations.add(
    "Original file-backed bytes only. Loader fixups and zero-fill are excluded.",
  );
  return {
    address,
    requested_bytes: requested,
    returned_bytes: returned,
    complete: returned === requested,
    bytes_hex: Buffer.concat(bytes).toString("hex"),
  };
};
