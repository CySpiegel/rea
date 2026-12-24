import { z } from "zod";
import {
  nativeCallTargetsSchema,
  nativeInstructionSchema,
} from "../domain/native/nativeInstruction.js";
import { disassemble } from "./ZwordFunction.js";
import type { ZwordInventory } from "./ZwordInventory.js";
import { ZWORD_INSTRUCTIONS } from "./ZwordProviderMetadata.js";
import { coordinate, type ZwordQuery } from "./ZwordQuery.js";

type Instruction = Awaited<
  ReturnType<typeof disassemble>
>["instructions"][number];
type Observation = z.infer<typeof nativeInstructionSchema>;

const flowKind = (flow: string): Observation["flow"]["kind"] => {
  switch (flow) {
    case "call":
    case "indirect_call":
      return "call";
    case "branch":
    case "conditional_branch":
    case "indirect_branch":
      return "jump";
    case "next":
      return "fallthrough";
    case "return":
      return "return";
    case "trap":
      return "terminal";
    default:
      return "unavailable";
  }
};
export const instructionText = (q: ZwordQuery, text: string) => {
  const found =
    /^(?:(?:lock|rep|repe|repne|xacquire|xrelease|bnd|notrack)\s+)*(\S+)(?:\s+(.*))?$/u.exec(
      text.trim(),
    );
  if (!found) return q.invalid("Zword returned an unreadable instruction.");
  const argumentsText = found[2] ?? "";
  const operands: string[] = [];
  const closing: string[] = [];
  let start = 0;
  for (let i = 0; i < argumentsText.length; i++) {
    const c = argumentsText[i];
    if (c === "[" || c === "{" || c === "(")
      closing.push(c === "[" ? "]" : c === "{" ? "}" : ")");
    else if (c === "]" || c === "}" || c === ")") {
      if (closing.pop() !== c)
        q.invalid("Zword returned unbalanced operand text.");
    } else if (c === "," && !closing.length) {
      operands.push(argumentsText.slice(start, i).trim());
      start = i + 1;
    }
  }
  if (closing.length) q.invalid("Zword returned unbalanced operand text.");
  if (argumentsText) operands.push(argumentsText.slice(start).trim());
  return { mnemonic: found[1]!, operands };
};

const directReference = async (q: ZwordQuery, i: Instruction) => {
  const call = i.flow === "call";
  if (!call && i.flow !== "branch" && i.flow !== "conditional_branch")
    return [];
  const page = await q.json(
    ["instructions-at", q.id, i.address, "--count", "1"],
    z.object({
      ...q.header,
      address: z.literal(i.address),
      status: z.literal("complete"),
      instructions: z.tuple([
        z.object({
          address: z.literal(i.address),
          size: z.literal(i.size),
          bytes: z.literal(i.bytes),
          target: coordinate,
          target_kind: z.literal(call ? "call" : "branch"),
        }),
      ]),
    }),
  );
  q.facts["transfer"] = page.instructions[0];
  return [
    {
      target_address: page.instructions[0].target,
      source_address: i.address,
      type: i.flow,
      call,
      jump: !call,
      indirect: false,
      computed: false,
      operand_index: -1,
      provenance: "Zword instructions-at",
    },
  ];
};

const instructionFlow = (
  exact: Instruction | undefined,
  refs: Observation["references"],
): Observation["flow"] => ({
  kind: exact ? flowKind(exact.flow) : "unavailable",
  conditional: exact?.flow === "conditional_branch",
  computed:
    exact?.flow === "indirect_call" || exact?.flow === "indirect_branch",
  direct_destinations: refs.map((r) => r.target_address),
  ...(exact
    ? {
        classification_evidence: [
          { source: "Zword reachable disassembly", value: exact.flow },
        ],
      }
    : {}),
});

const locate = async (
  q: ZwordQuery,
  entry: string | undefined,
  address: string,
) => {
  const instructions = entry ? (await disassemble(q, entry)).instructions : [];
  const exact = instructions.find((i) => i.address === address);
  const containing = exact
    ? undefined
    : instructions.find((i) => {
        const delta = BigInt(address) - BigInt(i.address);
        return delta > 0n && delta < BigInt(i.size);
      });
  return { exact, containing };
};

const observe = async (
  q: ZwordQuery,
  address: string,
  architecture: string,
  inventory: ZwordInventory,
): Promise<Observation> => {
  const found = await q.at(address);
  const entry = found.function?.address;
  const { exact, containing } = await locate(q, entry, address);
  const i = exact ?? containing;
  const name = i && instructionText(q, i.text).mnemonic;
  if (i) q.facts["instruction"] = i;
  const refs = exact ? await directReference(q, exact) : [];
  return {
    address,
    architecture,
    mode: architecture,
    procedure: entry ?? null,
    status: exact
      ? "decoded"
      : containing
        ? "not-instruction-boundary"
        : (await inventory.mapped(q, address))
          ? "not-in-listing"
          : "outside-memory",
    ...(containing && name
      ? {
          containing_instruction: {
            address: containing.address,
            length: containing.size,
            mnemonic: name,
            raw_disassembly: containing.text,
            provenance: "Zword reachable disassembly",
          },
        }
      : {}),
    bytes: exact?.bytes ?? null,
    length: exact?.size ?? null,
    mnemonic: exact && name ? name : null,
    raw_disassembly: exact?.text ?? null,
    operands: [],
    references: refs,
    flow: instructionFlow(exact, refs),
    limitations: [...q.limitations],
  };
};

const callTargets = (
  instruction: Observation,
): z.infer<typeof nativeCallTargetsSchema> => {
  const { address, procedure, references, flow, limitations } = instruction;
  const call = flow.kind === "call";
  const targets = references
    .filter((r) => r.call)
    .map((ref) => ({
      address: ref.target_address,
      procedure: null,
      status: "direct" as const,
      basis: "provider-reference" as const,
      references: [ref],
    }));
  return {
    call_site: address,
    procedure,
    status:
      flow.kind === "unavailable"
        ? "unavailable"
        : !call
          ? "not-call"
          : targets.length
            ? "direct"
            : "unresolved",
    mechanism: !call ? "unavailable" : flow.computed ? "indirect" : "direct",
    targets,
    limitations,
  };
};

export const inspectInstruction = async (
  q: ZwordQuery,
  address: string,
  architecture: string | undefined,
  inventory: ZwordInventory,
) => {
  q.limitations.add(ZWORD_INSTRUCTIONS);
  const instruction = await observe(
    q,
    address,
    architecture ?? "unknown",
    inventory,
  );
  return q.operation === "inspect_native_instruction"
    ? nativeInstructionSchema.parse(instruction)
    : nativeCallTargetsSchema.parse(callTargets(instruction));
};
