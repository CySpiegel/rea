import { normalize } from "node:path";
import { z } from "zod";
import type { AnalysisProfileCommitment } from "../domain/analysisProfile.js";
import type { AnalysisError } from "../domain/analysisErrorBase.js";
import {
  AnalysisArtifactChangedError,
  AnalysisCapabilityUnavailableError,
  AnalysisInputError,
  cancelledBy,
  OwnerCancellation,
} from "../domain/analysisErrorCore.js";
import { closedAnalysisClientError } from "../domain/providerAdapterError.js";
import { ProviderCleanupError } from "../domain/providerCleanupError.js";
import { digestSchema } from "../domain/digests.js";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import type { JsonValue } from "../domain/jsonValue.js";
import { err, ok, type Result } from "../domain/result.js";
import { errorMessage } from "../kernel/errorMessage.js";
import { SerialTaskQueue } from "../kernel/SerialTaskQueue.js";
import {
  createAnalysisExecution,
  type AnalysisClient,
  type AnalysisExecution,
  type AnalysisOperation,
  type ExecutionOptions,
  type CreateAnalysisExecutionOptions,
} from "../ports/AnalysisProvider.js";
import { PrivateRuntimeRoot } from "../process/PrivateRuntimeRoot.js";
import type { RegexConfigurationSnapshot } from "../process/RegexMatcher.js";
import {
  AnalysisCleanupLease,
  ArtifactResourceScope,
} from "../resources/index.js";
import { artifactCloseFailureDialect } from "../providers/artifactCloseFailure.js";
import { classifyProviderFailure } from "../providers/classifyProviderFailure.js";
import { type ZwordExecutable, failedZwordOperation } from "./ZwordCommand.js";
import {
  ZWORD,
  ZWORD_OPERATIONS,
  type ZwordOperation,
  type ZwordFunctionOperation,
} from "./ZwordProviderMetadata.js";
import { ZwordQuery, count, toIdentity } from "./ZwordQuery.js";
import { inspectInstruction } from "./ZwordInstruction.js";
import { searchInstructions } from "./ZwordInstructionSearch.js";
import { searchBytes } from "./ZwordSearch.js";
import { ZwordInventory, readMappedBytes } from "./ZwordInventory.js";
import {
  disassemble,
  dossier,
  incoming,
  outgoingLimitation,
  pseudocode,
  related,
  relationshipCoverage,
} from "./ZwordFunction.js";

const supported = (op: AnalysisOperation): op is ZwordOperation =>
  ZWORD_OPERATIONS.some((value) => op === value);
type ParametersMap = Readonly<Record<string, JsonValue>>;

type Deliver = (
  value: unknown,
  address?: string,
  extra?: CreateAnalysisExecutionOptions,
) => AnalysisExecution;
export class ZwordSession implements AnalysisClient {
  readonly #resources = new ArtifactResourceScope();
  readonly #lifetime = new AbortController();
  readonly #queue = new SerialTaskQueue();
  readonly #inventory: ZwordInventory;
  #root?: PrivateRuntimeRoot;
  #release?: AnalysisCleanupLease;
  #imported = false;
  constructor(
    private readonly target: BinaryTarget,
    private readonly profile: AnalysisProfileCommitment,
    private readonly executable: ZwordExecutable,
    private readonly regex: RegexConfigurationSnapshot,
  ) {
    this.#inventory = new ZwordInventory(target.format);
  }
  async #acquire(command: ZwordQuery) {
    const imported = await command.json(
      ["import", "--", this.target.path],
      z.object({
        source: z.literal(this.target.path),
        binary_id: digestSchema,
        path: z.string(),
        size: count,
      }),
    );
    if (imported.binary_id !== this.target.sha256)
      throw new AnalysisArtifactChangedError(
        command.operation,
        this.target.path,
        "Zword imported a different SHA-256 digest.",
        {
          diagnostics: {
            expected: this.target.sha256,
            observed: imported.binary_id,
          },
        },
      );
    if (normalize(imported.path) !== command.image)
      command.invalid("Zword returned an unexpected private image path.");
    this.#imported = true;
  }
  execute(
    operation: AnalysisOperation,
    parameters: ParametersMap,
    options: ExecutionOptions = {},
  ): Promise<Result<AnalysisExecution, AnalysisError>> {
    if (this.#lifetime.signal.aborted)
      return Promise.resolve(
        err(closedAnalysisClientError(ZWORD.id, operation)),
      );
    const signal = options.signal
      ? AbortSignal.any([this.#lifetime.signal, options.signal])
      : this.#lifetime.signal;
    return this.#queue.run(async () => {
      if (signal.aborted) return err(cancelledBy(operation, signal));
      if (operation !== "health" && !supported(operation))
        return err(
          new AnalysisCapabilityUnavailableError(
            ZWORD.id,
            operation,
            "This operation requires another native analysis provider.",
          ),
        );
      if (
        parameters.document !== undefined &&
        parameters.document !== this.target.path
      )
        return err(
          new AnalysisInputError(
            operation,
            { userMessage: "Omit document or pass the opened target path." },
            [
              {
                path: ["document"],
                reason: "invalid_value",
                expected: this.target.path,
              },
            ],
          ),
        );
      if (
        parameters.analysis === "independent_fresh" ||
        parameters.analysis === "call_destination"
      )
        return err(
          new AnalysisCapabilityUnavailableError(
            ZWORD.id,
            operation,
            "Zword supports indexed decompilation only.",
          ),
        );
      try {
        await this.#resources.retryCleanup();
        if (!this.#root) {
          this.#root = await PrivateRuntimeRoot.create({
            prefix: "rea-zword-",
          });
          this.#release = AnalysisCleanupLease.forCloseOwner(
            this.#root,
            this.#root.path,
          );
        }
        const query = new ZwordQuery(
          {
            executable: this.executable,
            operation,
            signal,
            cwd: this.#root.path,
          },
          this.target.sha256,
          this.profile.digest,
          this.regex,
        );
        if (this.#imported) await query.verify();
        else await this.#acquire(query);
        const execution = await this.#answer(query, operation, parameters);
        query.check();
        return ok(execution);
      } catch (cause) {
        return failedZwordOperation(
          cause,
          operation,
          this.#resources.forCloseOwners(),
        );
      }
    });
  }
  async #answer(
    q: ZwordQuery,
    operation: ZwordOperation | "health",
    p: ParametersMap,
  ) {
    const result = (
      value: unknown,
      address?: string,
      extra: CreateAnalysisExecutionOptions = {},
    ) =>
      createAnalysisExecution(value, this.profile.provider, {
        analysisProfile: this.profile,
        rawResult: { binary_id: q.id, ...q.facts },
        limitations: [...q.limitations],
        cachePolicy: "live",
        locations: address === undefined ? [] : [{ kind: "address", address }],
        ...extra,
      });
    switch (operation) {
      case "health":
        return result({
          ready: true,
          zword: { version: this.profile.provider.version },
        });
      case "list_documents":
        return result([this.target.path]);
      case "list_procedures":
      case "search_procedures":
      case "list_strings":
      case "search_strings":
      case "list_names":
        return result(await this.#inventory.entries(q, p));
      case "list_segments":
        return result(await this.#inventory.regions(q));
      case "search_instructions":
        return result(await searchInstructions(q, p));
      case "search_bytes":
        return result(await searchBytes(q, p));
      case "inspect_native_instruction":
      case "resolve_native_call_targets": {
        const address = q.address(p.address);
        return result(
          await inspectInstruction(
            q,
            address,
            this.target.architecture,
            this.#inventory,
          ),
          address,
        );
      }
      case "read_bytes":
      case "address_to_file_offset": {
        const address = q.address(p.address);
        return result(
          await readMappedBytes(
            q,
            address,
            operation === "read_bytes" ? (p.length ?? 256) : 1,
          ),
          address,
        );
      }
      case "xrefs": {
        const { address } = await q.lookup(p.address, "address");
        const refs = await incoming(q, address, null);
        return result(
          [...new Set(refs.map((r) => r.source_address))],
          address,
          {
            referenceCoverageGaps: [
              {
                code: "zword_static_references",
                scope: "image",
                description: "Unresolved indirect references may be missing.",
              },
            ],
          },
        );
      }
      case "address_name":
      case "resolve_containing_procedure":
        return this.#resolve(q, p.address, result);
      default:
        return this.#function(q, operation, p, result);
    }
  }
  async #resolve(q: ZwordQuery, value: unknown, result: Deliver) {
    const address = q.address(value);
    const found = await q.at(address);
    if (q.operation === "address_name")
      return result(
        found.function?.address === address
          ? (found.function.name ?? null)
          : found.data_symbol?.address === address
            ? (found.data_symbol.name ?? null)
            : null,
        address,
      );
    if (found.function !== null)
      return result(
        {
          found: true,
          query_address: address,
          procedure: toIdentity(found.function),
        },
        address,
      );
    return result(
      {
        found: false,
        query_address: address,
        procedure: null,
        reason: (await this.#inventory.mapped(q, address))
          ? "not_in_procedure"
          : "outside_segments",
      },
      address,
    );
  }
  async #function(
    q: ZwordQuery,
    operation: ZwordFunctionOperation,
    p: ParametersMap,
    result: Deliver,
  ) {
    const acceptsData =
      operation === "procedure_callers" ||
      (operation === "procedure_references" && p.direction === "incoming");
    const selected = await q.procedure(p.procedure, acceptsData);
    const { procedure, addressOnly } = selected;
    const { address } = procedure;
    switch (operation) {
      case "procedure_address":
        return result(address, address);
      case "procedure_pseudo_code":
        return result((await pseudocode(q, address)).text, address);
      case "analyze_function":
        return result(await dossier(q, procedure), address, {
          relationshipCoverage: relationshipCoverage(),
        });
      case "procedure_info":
      case "procedure_assembly":
      case "read_function_instructions": {
        const graph = await disassemble(q, address);
        if (operation === "procedure_assembly")
          return result(graph.assembly.join("\n"), address);
        if (operation === "read_function_instructions")
          return result(
            {
              procedure: { ...procedure, body: graph.body },
              instructions: graph.assembly,
              limitations: [...q.limitations],
            },
            address,
          );
        q.limitations.add(
          "Length counts unique decoded bytes. Locals and signatures are unavailable.",
        );
        return result(
          {
            name: procedure.name,
            entrypoint: address,
            basicblock_count: graph.blocks.length,
            length: graph.length,
            signature: null,
            locals: [],
            classification: null,
            body: graph.body,
          },
          address,
        );
      }
      case "procedure_callers":
      case "procedure_callees": {
        const direction =
          operation === "procedure_callers" ? "callers" : "callees";
        if (addressOnly) {
          const refs = await incoming(q, address, null);
          const referring = new Set(
            refs.flatMap((r) =>
              r.source_procedure ? [r.source_procedure.address] : [],
            ),
          );
          return result([...referring], address, {
            relationshipCoverage: relationshipCoverage(direction),
          });
        }
        const { procedures } = await related(q, procedure, direction);
        return result(
          procedures.map((e) => e.address),
          address,
          { relationshipCoverage: relationshipCoverage(direction) },
        );
      }
      case "procedure_references":
        return this.#references(q, selected, result, p.direction);
    }
  }
  async #references(
    q: ZwordQuery,
    { procedure, addressOnly }: Awaited<ReturnType<ZwordQuery["procedure"]>>,
    result: Deliver,
    direction: JsonValue = "outgoing",
  ) {
    const { address } = procedure;
    if (direction !== "incoming" && direction !== "outgoing")
      throw new AnalysisInputError(q.operation);
    if (direction === "outgoing") q.limitations.add(outgoingLimitation);
    const references =
      direction === "incoming"
        ? await incoming(q, address, addressOnly ? null : procedure)
        : (await related(q, procedure, "callees")).edges;
    return result(
      {
        procedure,
        direction,
        references,
        reference_kinds_available: false,
        unresolved_calls: [],
      },
      address,
    );
  }
  async close() {
    this.#lifetime.abort(OwnerCancellation.noLongerNeeded);
    await this.#queue.drain();
    try {
      await this.#resources.close();
    } catch (cause) {
      return err(
        classifyProviderFailure(
          cause,
          artifactCloseFailureDialect(
            ZWORD.id,
            "close_binary",
            "Zword processes",
          ),
        ),
      );
    }
    try {
      await this.#release?.release();
    } catch (cause) {
      const error = new ProviderCleanupError(
        ZWORD.id,
        [this.#root!.path],
        { reason: errorMessage(cause) },
        { cause },
      );
      this.#release?.bindCleanupError(error);
      return err(error);
    }
    return ok(null);
  }
}
