import { toolSetupRemediation } from "../domain/toolSetupRemediation.js";
import {
  NATIVE_STATIC_READ_OPERATIONS,
  type NATIVE_FUNCTION_READ_OPERATIONS,
} from "../domain/native/nativeOperations.js";
import type { AnalysisOperation } from "../ports/AnalysisProvider.js";

export const ZWORD = Object.freeze({
  id: "zword",
  name: "Zword",
  version: null,
});
export type ZwordFunctionOperation =
  (typeof NATIVE_FUNCTION_READ_OPERATIONS)[number];
export const ZWORD_OPERATIONS =
  NATIVE_STATIC_READ_OPERATIONS satisfies readonly Exclude<
    AnalysisOperation,
    "health"
  >[];

export type ZwordOperation = (typeof ZWORD_OPERATIONS)[number];
export const ZWORD_VERSION = "0.2.4";
export const ZWORD_SETUP = toolSetupRemediation(
  "zword",
  "Set REA_ZWORD_COMMAND to the absolute path of the Zword " +
    ZWORD_VERSION +
    " command-line executable (zword) in the environment that starts REA, then restart REA.",
);
export const NO_VALUE_FLOW =
  "Zword does not supply REA's native def-use observations.";
export const ZWORD_PROVENANCE =
  "Zword reads a private copy identified by SHA-256. File bytes are observations. Function boundaries, references and encodings are derived, and pseudocode is inferred. Incomplete discovery can omit code or data.";
export const ZWORD_REFERENCES =
  "Static references can miss indirect targets. For indexed functions only reported calls contribute callers and callees. At data addresses callers identify referring procedures. Jumps and import slots are not direct calls.";
export const ZWORD_STRINGS =
  "Only mapped Zword strings of at least four characters are listed. Zword can truncate text at 256 bytes. Search covers returned text only.";
export const ZWORD_INSTRUCTIONS =
  "Zword only inspects instructions reached in an indexed function. Mnemonics come from its rendered instruction. Structured operands and incoming references are unavailable. Only direct control transfers supply targets.";
export const ZWORD_INSTRUCTION_SEARCH =
  "Zword matches rendered mnemonics and operand text. Procedure searches use reachable disassembly. Other searches use linear decoding of executable sections, which can include data and miss code. Select Ghidra for decoded scalars.";
export const ZWORD_BYTE_SEARCH =
  "Zword searches file-backed mapped ranges separately, without loader fixups, zero-fill or matches across ranges. Masks select whole nibbles. Pages contain at most 256 hits.";
