import { applySpecPatch, createSpecStreamCompiler, type JsonPatch, type Spec } from '@json-render/core';

/**
 * One spec per Alex turn, with two ways in:
 *   write() — the wire. JSONL text goes through json-render's SpecStream
 *             compiler exactly as a runtime stream would, partial lines and all.
 *   apply() — the hand. A local interaction patches the same spec in place.
 * Both return what was applied, so the JSON stream column can show it.
 */
export interface SpecChannel {
  spec: () => Spec;
  write: (jsonl: string) => JsonPatch[];
  apply: (patches: JsonPatch[]) => JsonPatch[];
}

export function createSpecChannel(initial?: Spec | null): SpecChannel {
  const seed: Spec = initial
    ? (JSON.parse(JSON.stringify(initial)) as Spec)
    : { root: '', elements: {} };
  const compiler = createSpecStreamCompiler<Spec>(seed);
  let current = compiler.getResult();
  return {
    spec: () => current,
    write(jsonl) {
      const { result, newPatches } = compiler.push(jsonl);
      current = result;
      return newPatches;
    },
    apply(patches) {
      // applySpecPatch mutates the compiler's own result, so later writes see it.
      // The shallow copy gives React a new reference; the renderer's structural
      // signatures decide which elements actually re-render.
      const spec = compiler.getResult();
      for (const patch of patches) applySpecPatch(spec, patch);
      current = { ...spec };
      return patches;
    },
  };
}

export const toJsonl = (patch: JsonPatch): string => `${JSON.stringify(patch)}\n`;
