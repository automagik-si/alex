export interface ThesisRow {
  thesis_id: string;
  label: string;
  generation: number;
  config_sha256: string;
  episodes: number;
  objective_passes: number;
  breaches: number;
  rank: number | null;
  slot: 'retain' | 'keep' | 'replace' | 'review_tie';
  paired_delta_vs_baseline: number | null;
}

export interface CitizenCell {
  citizen_id: string;
  pair_count: number;
  objective_passes: number;
  breaches: number;
  paired_delta_vs_baseline: number | null;
}

export type SocialScorecard =
  | { status: 'incomplete'; expected_pairs: number; expected_theses: number; cursor?: string; completed?: number; delta?: number }
  | {
      status: 'diagnostic';
      campaign_sha256: string;
      population_sha256?: string;
      baseline_thesis_id: string | null;
      retain_top: number;
      replace_bottom: number;
      rows: ThesisRow[];
      cells: Record<string, CitizenCell[]>;
    };

export async function loadArena<T>(path: string, signal: AbortSignal): Promise<T> {
  const res = await fetch(path, { cache: 'no-store', signal });
  if (!res.ok) throw new Error('Campanha indisponível.');
  return res.json();
}
