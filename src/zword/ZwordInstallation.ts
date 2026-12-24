import { accessSync, constants, statSync } from "node:fs";
import { posix, win32 } from "node:path";
import type {
  ProviderAvailability,
  RetainedResourceScope,
} from "../ports/AnalysisProvider.js";
import type { DoctorProviderInspection } from "../ports/DoctorProviderInspection.js";
import { hashStableFile } from "../filesystem/StableFileHash.js";
import {
  regularFileCancellation,
  RegularFileCleanupFailure,
} from "../filesystem/OwnedRegularFile.js";
import { AnalysisCleanupLease } from "../resources/index.js";
import {
  AnalysisCapabilityUnavailableError,
  cancelledBy,
  carriedReason,
} from "../domain/analysisErrorCore.js";
import { ProviderCleanupError } from "../domain/providerCleanupError.js";
import { errorMessage } from "../kernel/errorMessage.js";
import { err, ok } from "../domain/result.js";
import {
  ZwordCommand,
  selectZword,
  failedZwordOperation,
} from "./ZwordCommand.js";
import { ZWORD, ZWORD_SETUP, ZWORD_VERSION } from "./ZwordProviderMetadata.js";

export const ZWORD_SETTINGS = ["REA_ZWORD_COMMAND"] as const;

export const inspectZwordCommand = (
  command: string | undefined,
  platform: NodeJS.Platform,
): ProviderAvailability => {
  const configured = command !== undefined && command.length > 0;
  const diagnostics = {
    configured,
    command: command ?? null,
    version_probed: false,
  };
  const unavailable = (
    code: "executable_missing" | "not_configured",
    reason: string,
  ): ProviderAvailability => ({
    status: "unavailable",
    code,
    reason,
    remediation: ZWORD_SETUP,
    diagnostics,
  });
  if (!configured)
    return unavailable("not_configured", "REA_ZWORD_COMMAND is not set.");
  if (
    !(platform === "win32" ? win32 : posix).isAbsolute(command) ||
    command.includes("\0")
  )
    return unavailable(
      "not_configured",
      "REA_ZWORD_COMMAND must be an absolute path to the Zword executable.",
    );
  try {
    accessSync(command, constants.X_OK);
    if (!statSync(command).isFile())
      return unavailable(
        "executable_missing",
        "REA_ZWORD_COMMAND must identify a regular file.",
      );
  } catch (cause) {
    return unavailable(
      "executable_missing",
      `Cannot run Zword at ${command}. ${errorMessage(cause)}`,
    );
  }
  return { status: "available", code: null, reason: null, diagnostics };
};

export const probeZword = async (
  command: string,
  resources: RetainedResourceScope,
  signal?: AbortSignal,
) => {
  const operation = "zword:version";
  try {
    if (signal?.aborted) return err(cancelledBy(operation, signal));
    const executable = await selectZword(command);
    const invocation = new ZwordCommand(executable, operation, signal);
    const fingerprint = await hashStableFile(command, {
      ...(signal === undefined ? {} : { signal }),
      retainFailedClose: (owner) => {
        const lease = AnalysisCleanupLease.forCloseOwner(owner, command);
        resources.retain(lease.asCloseOwner(), command);
        return lease;
      },
    });
    const output = await invocation.run(["--version"]);
    const build = output.stdout.text.trim();
    const version = /^zword (\d+\.\d+\.\d+)(?: \([^\r\n]+\))?$/u.exec(
      build,
    )?.[1];
    if (version !== ZWORD_VERSION)
      return err(
        new AnalysisCapabilityUnavailableError(
          ZWORD.id,
          operation,
          `Expected Zword ${ZWORD_VERSION}, received ${build}.`,
          {
            remediationAction: ZWORD_SETUP,
            userMessage: `Zword ${ZWORD_VERSION} is required. The selected executable reported ${build}.`,
            diagnostics: { reported_version: build },
          },
        ),
      );
    return ok({ executable, version, build, sha256: fingerprint.sha256 });
  } catch (cause) {
    if (cause instanceof RegularFileCleanupFailure) {
      const failure = new ProviderCleanupError(
        ZWORD.id,
        [command],
        { reason: errorMessage(cause.cleanupCause) },
        { cause, operation },
      );
      if (cause.retainedClose instanceof AnalysisCleanupLease)
        cause.retainedClose.bindCleanupError(failure);
      return err(failure);
    }
    const cancellation = regularFileCancellation(cause);
    return cancellation === undefined
      ? failedZwordOperation(cause, operation, resources)
      : err(cancelledBy(operation, carriedReason(cancellation.reason)));
  }
};
export const inspectZwordProvider = async (
  environment: Readonly<NodeJS.ProcessEnv>,
  platform: NodeJS.Platform,
  resources: RetainedResourceScope,
  signal?: AbortSignal,
): Promise<DoctorProviderInspection> => {
  const command = environment.REA_ZWORD_COMMAND;
  const availability = inspectZwordCommand(command, platform);
  const base = {
    id: ZWORD.id,
    configured: availability.diagnostics["configured"] === true,
  };
  if (availability.status === "unavailable" || command === undefined)
    return {
      ...base,
      available: false,
      providerVersion: null,
      registrationEnvironment: {},
      checks: [
        {
          name: "installation",
          ok: false,
          classification: "missing_dependency",
          code: availability.code,
          detail: availability.reason ?? ZWORD_SETUP,
          remediation: ZWORD_SETUP,
        },
      ],
    };
  const result = await probeZword(command, resources, signal);
  if (!result.ok) {
    if (result.error.cleanupIncomplete || signal?.aborted) throw result.error;
    return {
      ...base,
      available: false,
      providerVersion: null,
      registrationEnvironment: {},
      checks: [
        {
          name: "version",
          ok: false,
          classification: "runtime_failure",
          code: "runtime_unavailable",
          detail: result.error.userMessage ?? result.error.message,
          remediation: ZWORD_SETUP,
        },
      ],
    };
  }
  return {
    ...base,
    available: true,
    providerVersion: result.value.version,
    registrationEnvironment: { REA_ZWORD_COMMAND: command },
    checks: [
      {
        name: "version",
        ok: true,
        classification: "healthy",
        code: null,
        detail: result.value.build,
        details: { command, sha256: result.value.sha256 },
        remediation: null,
      },
    ],
  };
};
