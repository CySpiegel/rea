export const NATIVE_PRIMITIVE_OBSERVATION_OPERATIONS = [
  "procedure_address",
  "procedure_callees",
  "procedure_callers",
  "resolve_containing_procedure",
] as const;
export const NATIVE_OBSERVATION_OPERATIONS = [
  ...NATIVE_PRIMITIVE_OBSERVATION_OPERATIONS,
  "get_call_graph",
  "xrefs",
] as const;
export type NativeObservationOperation =
  (typeof NATIVE_OBSERVATION_OPERATIONS)[number];

export const isNativeObservationOperation = (
  operation: string,
): operation is NativeObservationOperation =>
  NATIVE_OBSERVATION_OPERATIONS.some((supported) => supported === operation);

export const NATIVE_INVENTORY_OPERATIONS = [
  "list_procedures",
  "search_procedures",
  "list_strings",
  "search_strings",
  "list_names",
] as const;
export type NativeInventoryOperation =
  (typeof NATIVE_INVENTORY_OPERATIONS)[number];

export const isNativeInventoryOperation = (
  operation: string,
): operation is NativeInventoryOperation =>
  NATIVE_INVENTORY_OPERATIONS.some((supported) => supported === operation);

export const NATIVE_FUNCTION_READ_OPERATIONS = [
  "procedure_address",
  "procedure_info",
  "procedure_assembly",
  "read_function_instructions",
  "procedure_pseudo_code",
  "procedure_callers",
  "procedure_callees",
  "procedure_references",
  "analyze_function",
] as const;

export const NATIVE_STATIC_READ_OPERATIONS = [
  "list_documents",
  ...NATIVE_INVENTORY_OPERATIONS,
  "list_segments",
  "address_name",
  "resolve_containing_procedure",
  "xrefs",
  ...NATIVE_FUNCTION_READ_OPERATIONS,
  "inspect_native_instruction",
  "resolve_native_call_targets",
  "search_bytes",
  "search_instructions",
  "read_bytes",
  "address_to_file_offset",
] as const;
