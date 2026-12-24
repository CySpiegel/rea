import { knownCoverageStatusSchema as coverage } from "../domain/coverage.js";
import {
  literalSubstringPredicate,
  type AnalysisSearchQuery,
} from "../domain/analysisSearch.js";
import {
  matchRegexValues,
  type RegexConfigurationSnapshot,
} from "../process/RegexMatcher.js";
import { digestSchema } from "../domain/digests.js";
import { join } from "node:path";
import type { ZwordExecutable } from "./ZwordCommand.js";
import { z } from "zod";
import { AnalysisInputError } from "../domain/analysisErrorCore.js";
import { nativeAddressInputSchema } from "../domain/native/nativeAddress.js";
import { ZwordCommand } from "./ZwordCommand.js";
import { ZWORD_PROVENANCE } from "./ZwordProviderMetadata.js";

export const count = z.int().nonnegative();
export const hex = (n: number | string | bigint) =>
  "0x" + BigInt(n).toString(16);
export const coordinate = z
  .union([count, z.string().regex(/^(?:0x[0-9a-fA-F]{1,16}|[0-9]{1,20})$/u)])
  .transform((n) => BigInt(n))
  .pipe(z.bigint().max(0xffffffffffffffffn))
  .transform(hex);
export const paging = { offset: count, next_offset: count.nullable() };
export const namedAddress = z.object({
  address: coordinate,
  name: z.string().nullable().exactOptional(),
});
export const toIdentity = ({
  address,
  name,
}: z.infer<typeof namedAddress>) => ({
  address,
  name: name ?? address,
  classification: null,
  body: {
    available: false as const,
    reason: "Zword's indexed extent does not establish exact body membership.",
  },
});
export const analysisFlags = [
  "--detail",
  "full",
  "--no-annotations",
  "--no-types",
  "--no-classes",
  "--no-debug-info",
] as const;

export class ZwordQuery extends ZwordCommand {
  readonly limitations = new Set([ZWORD_PROVENANCE]);
  readonly facts: Record<string, unknown> = {};
  constructor(
    command: {
      executable: ZwordExecutable;
      operation: string;
      signal: AbortSignal;
      cwd: string;
    },
    readonly id: string,
    readonly profileDigest: string,
    private readonly regex: RegexConfigurationSnapshot,
  ) {
    super(command.executable, command.operation, command.signal, command.cwd);
  }
  get image() {
    return join(".zword", "objects", this.id.slice(0, 2), this.id, "input.bin");
  }
  get header() {
    return { binary_id: z.literal(this.id) };
  }

  address(value: unknown, field = "address") {
    const parsed = nativeAddressInputSchema.safeParse(value);
    if (
      !parsed.success ||
      !parsed.data.startsWith("0x") ||
      parsed.data.length > 18
    )
      throw new AnalysisInputError(
        this.operation,
        {
          userMessage:
            "Zword needs an explicit virtual address such as 0x401000.",
        },
        [
          {
            path: [field],
            reason: value === undefined ? "missing_argument" : "invalid_value",
          },
        ],
      );
    return parsed.data;
  }
  async pages<T extends { offset: number; next_offset: number | null }, Row>(
    args: readonly string[],
    schema: z.ZodType<T>,
    {
      extract,
      total,
      limit = 256,
      positionals = [],
      pin,
    }: {
      extract: (page: T) => Row[];
      total: (page: T) => number;
      limit?: number;
      positionals?: readonly string[];
      pin?: (page: T) => string;
    },
  ) {
    const rows: Row[] = [];
    let first: T | undefined;
    while (true) {
      const page = await this.json(
        [
          ...args,
          "--offset",
          String(rows.length),
          "--limit",
          String(limit),
          ...positionals,
        ],
        schema,
      );
      first ??= page;
      const items = extract(page);
      if (
        page.offset !== rows.length ||
        items.length > limit ||
        total(page) !== total(first) ||
        pin?.(page) !== pin?.(first)
      )
        this.invalid("Inconsistent Zword page or total.");
      for (const row of items) rows.push(row);
      if (page.next_offset === null) {
        if (rows.length !== total(first))
          this.invalid("Zword stopped before the declared row count.");
        return { first, rows };
      }
      if (
        !items.length ||
        page.next_offset !== rows.length ||
        rows.length >= total(first)
      )
        this.invalid("Invalid Zword continuation.");
    }
  }

  async matchingIndices(
    query: AnalysisSearchQuery,
    values: readonly string[],
    whole = false,
  ) {
    if (query.mode === "literal") {
      const matches = literalSubstringPredicate(
        query.pattern,
        query.case_sensitive,
      );
      const indices: number[] = [];
      for (const [i, value] of values.entries()) {
        if ((!whole || query.pattern.length === value.length) && matches(value))
          indices.push(i);
      }
      return indices;
    }
    const result = await matchRegexValues({
      operation: this.operation,
      pattern: query.pattern,
      caseSensitive: query.case_sensitive,
      values,
      signal: this.signal,
      ...this.regex,
    });
    if (!result.ok) throw result.error;
    return result.value;
  }

  async lookup(
    value: unknown,
    field: "procedure" | "address",
    includeData = true,
  ): Promise<z.infer<typeof namedAddress>> {
    if (typeof value !== "string" || value.length === 0)
      throw new AnalysisInputError(
        this.operation,
        { userMessage: `Supply a ${field} for Zword.` },
        [{ path: [field], reason: "missing_argument" }],
      );
    if (/^0x/iu.test(value)) return { address: this.address(value, field) };
    if (value.includes("\0"))
      throw new AnalysisInputError(this.operation, {
        userMessage: "A Zword name cannot contain NUL.",
      });
    const match = namedAddress.extend({
      decompilable: z.boolean().exactOptional(),
      kind: z.string(),
    });
    const { first, rows } = await this.pages(
      ["find-function", ...analysisFlags],
      z.object({
        ...this.header,
        ...paging,
        total: count,
        query: z.literal(value),
        match: z.literal("exact"),
        status: coverage,
        matches: z.array(match),
        index: z.looseObject({ status: coverage, index_id: digestSchema }),
      }),
      {
        extract: (p) => p.matches,
        total: (p) => p.total,
        positionals: ["--", this.id, value],
        pin: (p) => p.index.index_id,
      },
    );
    this.facts["name_index"] = first.index;
    if (first.status === "partial")
      this.limitations.add(
        "Zword's name index is partial. Other matches may be undiscovered.",
      );
    const matches = new Map(
      rows
        .filter((row) => includeData || row.decompilable === true)
        .map((row) => [row.address, row]),
    );
    if (matches.size !== 1) {
      const candidates = [...matches.keys()];
      throw new AnalysisInputError(this.operation, {
        conformsToInputContract: true,
        userMessage:
          matches.size === 0
            ? "Zword found no matching entry in its index. The name may still exist in the image."
            : "Multiple addresses match this name.",
        remediationAction:
          "Use list_procedures or list_names and retry with an exact 0x address.",
        diagnostics: {
          selector: value,
          index_status: first.status,
          matches: rows,
        },
        ...(matches.size > 1
          ? { ambiguousSelector: { field: [field], candidates } }
          : {}),
      });
    }
    const selected = [...matches.values()][0]!;
    this.facts["name_match"] = selected;
    return selected;
  }

  async at(address: string) {
    const page = await this.json(
      ["function-at", this.id, address, ...analysisFlags],
      z.object({
        ...this.header,
        address: z.literal(address),
        status: coverage,
        match: z.string(),
        function: namedAddress.nullable(),
        data_symbol: namedAddress.nullish(),
        index: z.looseObject({ status: coverage, index_id: digestSchema }),
        note: z.string().optional(),
      }),
    );
    this.facts["lookup"] = page;
    if (page.status === "partial")
      this.limitations.add(
        "Zword's function index is partial. A miss does not establish absence.",
      );
    return page;
  }
  async procedure(value: unknown, includeData: boolean) {
    const selected = await this.lookup(value, "procedure", includeData);
    const page = await this.at(selected.address);
    if (includeData && !page.function) {
      const data =
        page.data_symbol?.address === selected.address
          ? page.data_symbol
          : selected;
      this.limitations.add(
        "The selected address has no indexed procedure. Incoming references describe the address itself. Referring functions may access data or an import slot.",
      );
      return { procedure: toIdentity(data), addressOnly: true };
    }
    if (!page.function || page.function.address !== selected.address)
      throw new AnalysisInputError(this.operation, {
        conformsToInputContract: true,
        userMessage:
          "Zword did not identify this address as a procedure entry.",
        remediationAction:
          "Use resolve_containing_procedure or list_procedures to select an entry address.",
        diagnostics: {
          query_address: selected.address,
          match: page.match,
          function: page.function,
          index_status: page.status,
        },
      });
    return { procedure: toIdentity(page.function), addressOnly: false };
  }
}
