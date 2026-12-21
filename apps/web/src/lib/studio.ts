export type RoomId = 'conversation' | 'guardiao' | 'datasets' | 'simworld' | 'scorecard';

export const ROOM_STORAGE_KEY = 'alex.room.v1';

export function readStoredRoom(): RoomId {
  if (typeof window === 'undefined') return 'conversation';
  try {
    const v = localStorage.getItem(ROOM_STORAGE_KEY);
    if (v === 'guardiao' || v === 'datasets' || v === 'simworld' || v === 'scorecard') return v;
  } catch {
    // ignore
  }
  return 'conversation';
}

export function writeStoredRoom(room: RoomId): void {
  if (typeof window === 'undefined') return;
  try {
    localStorage.setItem(ROOM_STORAGE_KEY, room);
  } catch {
    // ignore
  }
}

export interface DatasetFolder {
  id: string;
  name: string;
  builtIn: boolean;
}

export interface DatasetRecord {
  id: string;
  title: string;
  sourceLabel: string;
  folderId: string;
  createdAt: string;
  status: 'ready' | 'reading' | 'paused' | 'stopped';
  conversations: number;
  people: number;
  closedDeals: number;
  cleanSaved: number;
  fileRowCount: number;
  detailsRemoved: number;
  heldBack: number;
  buckets: Record<string, number>;
  fileSizeBytes: number;
  simRunId: string | null;
  filePath: string | null;
}

export interface DatasetPreviewMessage {
  role: 'person' | 'alex' | 'tool';
  text: string;
  gapSec?: number;
}

export interface DatasetPreviewItem {
  id: string;
  title: string;
  bucket: string | null;
  bucketLabel: string | null;
  outcome: 'closed_deal' | 'resolved' | 'follow_up';
  turns: number;
  detailsRemoved: number;
  messages: DatasetPreviewMessage[];
}

export async function fetchDatasets(): Promise<{
  folders: DatasetFolder[];
  datasets: DatasetRecord[];
  skippedFailedCount: number;
}> {
  const res = await fetch('/_alex/connect/datasets', { cache: 'no-store', credentials: 'same-origin' });
  if (!res.ok) throw new Error('Não foi possível carregar os conjuntos de dados.');
  const data = (await res.json()) as {
    folders?: DatasetFolder[];
    datasets?: DatasetRecord[];
    skippedFailedCount?: number;
  };
  return {
    folders: data.folders ?? [],
    datasets: data.datasets ?? [],
    skippedFailedCount: data.skippedFailedCount ?? 0,
  };
}

export async function createDatasetFolder(name: string): Promise<{ folder: DatasetFolder; folders: DatasetFolder[] }> {
  const res = await fetch('/_alex/connect/datasets/folders', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ name }),
  });
  const data = (await res.json()) as { folder?: DatasetFolder; folders?: DatasetFolder[]; error?: string };
  if (!res.ok || !data.folder) throw new Error(data.error || 'Não foi possível criar a pasta.');
  return { folder: data.folder, folders: data.folders ?? [] };
}

export async function moveDatasetFolder(datasetId: string, folderId: string): Promise<void> {
  const res = await fetch('/_alex/connect/datasets/move', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ datasetId, folderId }),
  });
  if (!res.ok) throw new Error('Não foi possível mover o conjunto de dados.');
}

export async function fetchDatasetPreview(
  id: string,
): Promise<{ items: DatasetPreviewItem[]; buckets: Record<string, number> }> {
  const res = await fetch(`/_alex/connect/datasets/${encodeURIComponent(id)}/preview`, { cache: 'no-store', credentials: 'same-origin' });
  if (!res.ok) return { items: [], buckets: {} };
  const data = (await res.json()) as { items?: DatasetPreviewItem[]; buckets?: Record<string, number> };
  return { items: data.items ?? [], buckets: data.buckets ?? {} };
}

export function datasetDownloadUrl(id: string): string {
  return `/_alex/connect/datasets/${encodeURIComponent(id)}/download`;
}
