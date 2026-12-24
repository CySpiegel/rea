import type {
  AnalysisProviderCandidate,
  AnalysisProfileResolutionOptions,
  ProviderTargetSupport,
  CapabilityDescriptor,
  AnalysisClient,
} from "../ports/AnalysisProvider.js";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import {
  createAnalysisProfile,
  type AnalysisProfileCommitment,
} from "../domain/analysisProfile.js";
import { AnalysisCapabilityUnavailableError } from "../domain/analysisErrorCore.js";
import { err, ok } from "../domain/result.js";
import { HOST_PLATFORM } from "../platform/HostPlatform.js";
import {
  launchRegexMatchingLimitation,
  type RegexConfigurationSnapshot,
} from "../process/RegexMatcher.js";
import { inspectZwordCommand, probeZword } from "./ZwordInstallation.js";
import { ZwordSession } from "./ZwordSession.js";
import {
  ZWORD,
  ZWORD_OPERATIONS,
  ZWORD_PROVENANCE,
  ZWORD_SETUP,
  ZWORD_REFERENCES,
  ZWORD_INSTRUCTIONS,
  ZWORD_INSTRUCTION_SEARCH,
  ZWORD_BYTE_SEARCH,
  ZWORD_STRINGS,
  NO_VALUE_FLOW,
} from "./ZwordProviderMetadata.js";

export class ZwordProvider implements AnalysisProviderCandidate {
  constructor(
    private readonly command: string | undefined,
    private readonly regex: RegexConfigurationSnapshot,
  ) {}
  identity() {
    return ZWORD;
  }
  inspectAvailability() {
    return inspectZwordCommand(this.command, HOST_PLATFORM.platform);
  }
  capabilities(): readonly CapabilityDescriptor[] {
    const availability = this.inspectAvailability();
    return ZWORD_OPERATIONS.map((operation) => ({
      operation,
      provider: ZWORD,
      cachePolicy: "live",
      ...(availability.status === "available"
        ? { available: true, reason: null }
        : {
            available: false,
            availabilityCode: availability.code,
            reason: availability.reason,
            remediation: availability.remediation,
          }),
      ...(operation === "analyze_function"
        ? { nativeValueFlow: { status: "unavailable", reason: NO_VALUE_FLOW } }
        : {}),
      effects: {
        launchesProcess: true,
        mutatesArtifact: false,
        mayWriteFilesystem: true,
        mayAccessNetwork: false,
        mayShowUi: false,
        changesPermissions: false,
        requiresRoot: false,
      },
      limitations: [
        ZWORD_PROVENANCE,
        ...(operation === "inspect_native_instruction" ||
        operation === "resolve_native_call_targets"
          ? [ZWORD_INSTRUCTIONS]
          : []),
        ...(operation === "search_instructions"
          ? [ZWORD_INSTRUCTION_SEARCH]
          : []),
        ...(operation === "search_bytes" ? [ZWORD_BYTE_SEARCH] : []),
        ...(operation === "list_strings" || operation === "search_strings"
          ? [ZWORD_STRINGS]
          : []),
        ...(operation === "search_procedures" ||
        operation === "search_strings" ||
        operation === "search_instructions"
          ? [
              launchRegexMatchingLimitation(
                this.regex.deadline,
                this.regex.heapRequest,
              ),
            ]
          : []),
        ...([
          "procedure_callers",
          "procedure_callees",
          "xrefs",
          "procedure_references",
          "analyze_function",
        ].includes(operation)
          ? [ZWORD_REFERENCES]
          : []),
      ],
    }));
  }
  inspectTargetSupport(target: BinaryTarget): ProviderTargetSupport {
    const diagnostics = {
      target_kind: target.kind,
      target_format: target.format,
    };
    if (target.kind !== "executable")
      return {
        status: "unsupported",
        code: "target_kind_unsupported",
        reason: "Zword needs a native executable image.",
        diagnostics,
      };
    if (!["elf", "pe", "mach-o"].includes(target.format))
      return {
        status: "unsupported",
        code: "target_format_unsupported",
        reason: "Open an ELF, native PE or thin Mach-O file with Zword.",
        diagnostics,
      };
    if (
      target.format === "pe" &&
      target.executableRole !== "application" &&
      target.executableRole !== "shared-library"
    )
      return {
        status: "unsupported",
        code: "target_role_unsupported",
        reason: "Select a PE application or DLL for Zword.",
        diagnostics: { ...diagnostics, role: target.executableRole },
      };
    if (target.format === "pe" && target.managed !== false)
      return {
        status: "unsupported",
        code: "managed_target_unsupported",
        reason:
          "This Zword integration accepts native PE files. Use inspect_managed_artifact for .NET assemblies.",
        diagnostics,
      };
    if (target.architecture !== "x86_64" && target.architecture !== "arm64")
      return {
        status: "unsupported",
        code: "architecture_unsupported",
        reason: "Zword native analysis requires x86-64 or AArch64.",
        diagnostics: { ...diagnostics, architecture: target.architecture },
      };
    return { status: "supported", code: null, reason: null, diagnostics };
  }
  async resolveAnalysisProfile(
    _target: BinaryTarget,
    options?: AnalysisProfileResolutionOptions,
  ) {
    const availability = this.inspectAvailability();
    if (
      availability.status !== "available" ||
      this.command === undefined ||
      options?.resourceScope === undefined
    )
      return err(
        new AnalysisCapabilityUnavailableError(
          ZWORD.id,
          "open_binary",
          availability.reason ?? "Zword requires an owned probe scope.",
          { remediationAction: ZWORD_SETUP },
        ),
      );
    const probe = await probeZword(
      this.command,
      options.resourceScope,
      options.signal,
    );
    if (!probe.ok) return probe;
    const { executable, version, sha256, build } = probe.value;
    const profile = createAnalysisProfile(
      { ...ZWORD, version },
      {
        command: executable.path,
        sha256,
        build,
        store: "private-session",
        debug_info: false,
        annotations: false,
        types: false,
        classes: false,
      },
    );
    return ok({
      profile,
      createClient: (target: BinaryTarget) =>
        new ZwordSession(target, profile, executable, this.regex),
    });
  }
  createClient(
    _target: BinaryTarget,
    _profile?: AnalysisProfileCommitment,
  ): AnalysisClient {
    return {
      execute: async (operation) =>
        err(
          new AnalysisCapabilityUnavailableError(
            ZWORD.id,
            operation,
            "Open a target with a verified Zword installation first.",
            { remediationAction: ZWORD_SETUP },
          ),
        ),
      close: async () => ok(null),
    };
  }
}
