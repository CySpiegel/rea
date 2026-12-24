import { randomUUID } from "node:crypto";
import { stat } from "node:fs/promises";
import { z } from "zod";
import type { AnalysisError } from "../domain/analysisErrorBase.js";
import type { ProviderFailureDialect } from "../providers/classifyProviderFailure.js";
import { err } from "../domain/result.js";
import {
  AnalysisArtifactChangedError,
  AnalysisCapabilityUnavailableError,
  AnalysisOutputError,
  sessionSettingConstraint,
  AnalysisTimeoutError,
  cancelledBy,
} from "../domain/analysisErrorCore.js";
import { analysisErrorWithCleanupDependencies } from "../domain/analysisErrorCleanup.js";
import { Budget } from "../domain/budget.js";
import { Deadline } from "../domain/deadline.js";
import { currentAnalysisSettingOverride } from "../domain/analysisOperationSnapshot.js";
import {
  ANALYSIS_SETTINGS,
  analysisSettingLimit,
  selectedAnalysisSetting,
} from "../domain/analysisSettingDefinitions.js";
import { outputContractDiagnostics } from "../domain/native/nativeProviderOutput.js";
import { ProviderAdapterError } from "../domain/providerAdapterError.js";
import {
  fileStatStamp,
  sameFileStatStamp,
  type FileStatStamp,
} from "../filesystem/FileStatStamp.js";
import { errorMessage } from "../kernel/errorMessage.js";
import type { RetainedResourceScope } from "../ports/AnalysisProvider.js";
import { capturedProviderOutput } from "../process/capturedProviderOutput.js";
import { runOwnedCommand } from "../process/OwnedCommand.js";
import { classifyProviderFailure } from "../providers/classifyProviderFailure.js";
import {
  bindProcessInspectionCancellations,
  retainOwnedCommandCleanup,
} from "../providers/OwnedCommandCleanup.js";
import { ZWORD, ZWORD_SETUP } from "./ZwordProviderMetadata.js";

export interface ZwordExecutable {
  readonly path: string;
  readonly stamp: FileStatStamp;
}

export const selectZword = async (path: string): Promise<ZwordExecutable> => ({
  path,
  stamp: fileStatStamp(await stat(path, { bigint: true })),
});

const control = (
  id: "zword.operation_timeout_ms" | "zword.max_output_bytes",
) => {
  const { value, source } = selectedAnalysisSetting(
    undefined,
    currentAnalysisSettingOverride(id),
    ANALYSIS_SETTINGS[id].defaultValue,
  );
  return { value, limit: analysisSettingLimit(id, value, source) };
};
const commandLimits = () => {
  const time = control("zword.operation_timeout_ms");
  const output = control("zword.max_output_bytes");
  return {
    timeout: {
      ms: time.value,
      limit: time.limit,
      userMessage:
        "Zword exceeded the " + String(time.value) + " ms operation deadline.",
      remediationAction:
        "Increase zword.operation_timeout_ms with update_analysis_settings or select a smaller artifact.",
    },
    outputLimit: {
      limits: { output_bytes: output.value },
      limit: output.limit,
      reason:
        "Zword command output exceeded " +
        String(output.value) +
        " bytes across this operation.",
      recovery: {
        retryable: false,
        remediationAction:
          "Increase zword.max_output_bytes with update_analysis_settings, select one procedure or choose a smaller artifact.",
      },
    },
  };
};
const failureDialect = (operation: string): ProviderFailureDialect => ({
  commandCleanup: (_failure, primary) => primary,
  operation,
  providerId: ZWORD.id,
  command: () => ({
    operation,
    capturedOutput: capturedProviderOutput,
    ...commandLimits(),
    dialect: (_outcome, details) =>
      new ProviderAdapterError(ZWORD.id, operation, {
        ...details,
        userMessage:
          "Zword did not complete the selected command. Inspect its captured output.",
        remediationAction: ZWORD_SETUP,
      }),
  }),
  unclassified: (error, details) =>
    new ProviderAdapterError(ZWORD.id, operation, {
      ...details,
      cause: error,
      userMessage: `Zword ${operation} failed. ${errorMessage(error)}`,
      remediationAction: ZWORD_SETUP,
    }),
});
export const failedZwordOperation = (
  cause: unknown,
  operation: string,
  resources: RetainedResourceScope,
) => {
  let failure = classifyProviderFailure(cause, failureDialect(operation));
  for (const cleanup of retainOwnedCommandCleanup(
    cause,
    resources,
    ZWORD.id,
    operation,
  ))
    failure = analysisErrorWithCleanupDependencies(failure, cleanup, operation);
  return err<AnalysisError>(
    bindProcessInspectionCancellations(cause, failure, operation),
  );
};

const responseStatus = z.object({
  status: z.string(),
  message: z.string().optional(),
});
const integerSource = (
  _key: string,
  value: unknown,
  context?: { source?: string },
): unknown => {
  if (
    typeof value === "number" &&
    Number.isInteger(value) &&
    !Number.isSafeInteger(value)
  ) {
    if (context?.source === undefined || !/^-?\d+$/u.test(context.source))
      throw new TypeError("Inexact Zword integer");
    return context.source;
  }
  return value;
};

export class ZwordCommand {
  readonly #limits = commandLimits();
  readonly #deadline = Deadline.after(this.#limits.timeout.ms);
  readonly #output = new Budget(this.#limits.outputLimit.limits.output_bytes);
  constructor(
    readonly executable: ZwordExecutable,
    readonly operation: string,
    readonly signal: AbortSignal | undefined,
    readonly cwd?: string,
  ) {}
  check() {
    if (this.signal?.aborted) throw cancelledBy(this.operation, this.signal);
    if (this.#deadline.expired())
      throw new AnalysisTimeoutError(
        this.operation,
        this.#limits.timeout.ms,
        this.#limits.timeout,
      );
  }
  async verify() {
    this.check();
    const { path, stamp } = this.executable;
    if (!sameFileStatStamp(stamp, (await selectZword(path)).stamp))
      throw new AnalysisArtifactChangedError(
        this.operation,
        path,
        "The selected Zword executable changed. Reopen the target.",
      );
  }
  async run(args: readonly string[], acceptNonZeroExit = false) {
    const exhausted = () =>
      sessionSettingConstraint(
        this.operation,
        "memory",
        this.#limits.outputLimit.reason,
        this.#limits.outputLimit.limits,
        { limit: this.#limits.outputLimit.limit },
      );
    if (this.#output.remaining === 0) throw exhausted();
    await this.verify();
    this.check();
    const snapshot = await runOwnedCommand(
      {
        command: this.executable.path,
        arguments: args,
        expectedCommand: null,
        runId: randomUUID(),
        hostEnvironment: {},
        ...(this.cwd === undefined ? {} : { cwd: this.cwd }),
      },
      {
        acceptNonZeroExit,
        timeoutMs: this.#deadline.remainingMs(),
        diagnosticBytes: this.#output.remaining,
      },
      { signal: this.signal },
    );
    this.#output.charge(
      snapshot.stdout.observedBytes + snapshot.stderr.observedBytes,
      exhausted,
    );
    await this.verify();
    return snapshot;
  }
  invalid(reason: string): never {
    throw new AnalysisOutputError(this.operation, reason, {
      remediationAction: ZWORD_SETUP,
    });
  }
  async json<T>(args: readonly string[], schema: z.ZodType<T>): Promise<T> {
    const snapshot = await this.run(args, true);
    let value: unknown;
    try {
      value = JSON.parse(snapshot.stdout.text, integerSource);
    } catch (cause) {
      throw new AnalysisOutputError(
        this.operation,
        "Zword returned invalid JSON",
        { cause, capturedOutput: capturedProviderOutput(snapshot) },
      );
    }
    const status = responseStatus.safeParse(value);
    if (
      status.success &&
      [
        "unsupported",
        "preparing",
        "failed",
        "error",
        "not_found",
        "ambiguous",
      ].includes(status.data.status)
    ) {
      const preparing = status.data.status === "preparing";
      throw new AnalysisCapabilityUnavailableError(
        ZWORD.id,
        this.operation,
        status.data.message ?? status.data.status,
        {
          capturedOutput: capturedProviderOutput(snapshot),
          userMessage:
            "Zword reported " + (status.data.message ?? status.data.status),
          retry: preparing ? "same_call" : "change_first",
          remediationAction: preparing
            ? "Repeat this query in the same open session to continue indexing."
            : "Check the selected address and target, or choose another provider.",
        },
      );
    }
    if (snapshot.exitCode !== 0)
      throw new ProviderAdapterError(ZWORD.id, this.operation, {
        userMessage:
          "Zword exited unsuccessfully. Inspect its captured diagnostics.",
        capturedOutput: capturedProviderOutput(snapshot),
      });
    const parsed = schema.safeParse(value);
    if (!parsed.success)
      throw new AnalysisOutputError(
        this.operation,
        "Unexpected Zword " + String(args[0]) + " response",
        {
          diagnostics: outputContractDiagnostics(parsed.error, value),
          capturedOutput: capturedProviderOutput(snapshot),
        },
      );
    return parsed.data;
  }
}
