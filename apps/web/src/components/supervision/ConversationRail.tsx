import { useEffect, useMemo, useState } from 'react';
import type {
  AuthMeResponse,
  ChannelManifestEntry,
  ConversationSummary,
} from '../../lib/supervisionApi';
import { iconForChannel, WorkflowIcon } from '../icons/workflowIcons';

export interface ConversationRailProps {
  open: boolean;
  me: AuthMeResponse | null;
  channels: ChannelManifestEntry[];
  mother: ConversationSummary | null;
  needsHelp: ConversationSummary[];
  active: ConversationSummary[];
  practice: ConversationSummary[];
  selectedId: string;
  trainingXrayOn: boolean;
  nextCursor?: string | null;
  loadingMore?: boolean;
  waitTickMs?: number;
  onLoadMore?: () => void;
  onSelectConversation: (convId: string) => void;
  onStartPractice: (channelId: string, scenarioId?: string) => void;
  onToggleTrainingXray?: (enabled: boolean) => void;
  onToggleOpen: () => void;
}

const PRACTICE_SCENARIOS = [
  { id: '', label: 'Random customer' },
  { id: 'billing-question', label: 'Billing question' },
  { id: 'urgent-cancellation', label: 'Urgent cancellation' },
  { id: 'plan-comparison', label: 'Plan comparison' },
];

function formatWait(sinceMs: number | null | undefined, nowMs: number): string {
  if (!sinceMs) return '';
  const diffSec = Math.max(0, Math.floor((nowMs - sinceMs) / 1000));
  if (diffSec < 60) return `${diffSec}s`;
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m`;
  return `${Math.floor(mins / 60)}h`;
}

export function ConversationRail({
  open,
  me,
  channels,
  mother,
  needsHelp,
  active,
  practice,
  selectedId,
  trainingXrayOn,
  nextCursor = null,
  loadingMore = false,
  waitTickMs = 15_000,
  onLoadMore,
  onSelectConversation,
  onStartPractice,
  onToggleTrainingXray,
  onToggleOpen,
}: ConversationRailProps) {
  const [channelFilter, setChannelFilter] = useState<string>('');
  const [search, setSearch] = useState<string>('');
  const [practicePickerOpen, setPracticePickerOpen] = useState<boolean>(false);
  const [practiceChannel, setPracticeChannel] = useState<string>('whatsapp');
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  // Refresh elapsed wait badges and lease expiration indicators while the rail is open.
  useEffect(() => {
    if (!open || (needsHelp.length === 0 && !active.some((c) => c.lease))) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), Math.max(20, waitTickMs));
    return () => window.clearInterval(id);
  }, [open, needsHelp.length, active, waitTickMs]);

  const handleSelect = (convId: string) => {
    onSelectConversation(convId);
    if (typeof window !== 'undefined' && window.innerWidth <= 900 && open) {
      onToggleOpen();
    }
  };

  const channelMap = useMemo(() => {
    const map = new Map<string, ChannelManifestEntry>();
    for (const ch of channels) map.set(ch.id, ch);
    return map;
  }, [channels]);

  const filterList = (items: ConversationSummary[]) =>
    items.filter((item) => {
      if (channelFilter && item.channel_id !== channelFilter) return false;
      if (search.trim()) {
        const q = search.trim().toLowerCase();
        return (
          item.customer_label.toLowerCase().includes(q) ||
          (item.needs_help_reason ?? '').toLowerCase().includes(q) ||
          item.last_preview.toLowerCase().includes(q)
        );
      }
      return true;
    });

  const filteredActive = filterList(active);
  const filteredPractice = filterList(practice);
  const canTrainingXray = Boolean(me?.capabilities?.training_xray);

  if (!open) {
    return (
      <div className="sup-rail-collapsed">
        <button
          type="button"
          className="sup-rail-toggle"
          onClick={onToggleOpen}
          aria-label="Open conversations"
        >
          <WorkflowIcon name="message-circle" size={16} />
          {needsHelp.length > 0 && <span className="sup-rail-badge">{needsHelp.length}</span>}
        </button>
      </div>
    );
  }

  return (
    <aside className="sup-rail" aria-label="Conversations">
      <div className="sup-rail-head">
        <span className="sup-rail-title">Conversations</span>
        <button
          type="button"
          className="sup-rail-close"
          onClick={onToggleOpen}
          aria-label="Collapse conversations"
        >
          ×
        </button>
      </div>

      {/* 1. Pinned Top — Ask Alex (Mother Thread) */}
      <button
        type="button"
        className={`sup-conv-row sup-mother-row ${selectedId === 'mother' ? 'is-selected' : ''}`}
        onClick={() => handleSelect('mother')}
      >
        <WorkflowIcon name="feather" size={16} />
        <div className="sup-conv-main">
          <span className="sup-conv-name">{mother?.customer_label || 'Ask Alex'}</span>
          <span className="sup-conv-sub">Main helper thread</span>
        </div>
      </button>

      {/* 2. Needs help — Live Escalations */}
      <section className="sup-rail-section" aria-label="Needs help">
        <div className="sup-section-head">
          <span>Needs help</span>
          {needsHelp.length > 0 && <span className="sup-count-pill">{needsHelp.length}</span>}
        </div>
        {needsHelp.length === 0 ? (
          <p className="sup-empty-note">All caught up.</p>
        ) : (
          <div className="sup-conv-list">
            {needsHelp.map((conv) => {
              const ch = channelMap.get(conv.channel_id);
              const wait = formatWait(conv.waiting_since_ms ?? conv.updated_at_ms, nowMs);
              const activeLease =
                conv.lease && conv.lease.expires_at_ms > nowMs ? conv.lease : null;
              return (
                <button
                  key={conv.id}
                  type="button"
                  className={`sup-conv-row ${selectedId === conv.id ? 'is-selected' : ''}`}
                  onClick={() => handleSelect(conv.id)}
                >
                  <WorkflowIcon
                    name={ch?.icon ?? iconForChannel(conv.channel_id)}
                    customUrl={ch?.icon_url}
                    size={16}
                  />
                  <div className="sup-conv-main">
                    <div className="sup-conv-top">
                      <span className="sup-conv-name">{conv.customer_label}</span>
                      {wait && <span className="sup-wait-badge">{wait}</span>}
                    </div>
                    <span className="sup-conv-sub">
                      {activeLease
                        ? `Being handled by ${activeLease.holder_display_name}`
                        : conv.needs_help_reason || 'Waiting for help'}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>

      {/* 3. Other conversations — Active & Recent Real Conversations */}
      <section className="sup-rail-section" aria-label="Other conversations">
        <div className="sup-section-head">
          <span>Other conversations</span>
        </div>
        <div className="sup-filter-bar">
          <input
            type="search"
            className="sup-search-input"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter conversations"
            aria-label="Filter conversations"
          />
          {channels.length > 0 && (
            <div className="sup-channel-chips" role="group" aria-label="Filter by channel">
              <button
                type="button"
                className={`sup-chip-btn ${channelFilter === '' ? 'is-active' : ''}`}
                onClick={() => setChannelFilter('')}
              >
                All
              </button>
              {channels.map((ch) => (
                <button
                  key={ch.id}
                  type="button"
                  className={`sup-chip-btn ${channelFilter === ch.id ? 'is-active' : ''}`}
                  onClick={() => setChannelFilter(channelFilter === ch.id ? '' : ch.id)}
                  title={ch.label}
                  aria-label={`Filter ${ch.label}`}
                >
                  <WorkflowIcon name={ch.icon} customUrl={ch.icon_url} size={14} />
                </button>
              ))}
            </div>
          )}
        </div>
        {filteredActive.length === 0 ? (
          <p className="sup-empty-note">No active conversations.</p>
        ) : (
          <div className="sup-conv-list">
            {filteredActive.map((conv) => {
              const ch = channelMap.get(conv.channel_id);
              return (
                <button
                  key={conv.id}
                  type="button"
                  className={`sup-conv-row ${selectedId === conv.id ? 'is-selected' : ''}`}
                  onClick={() => handleSelect(conv.id)}
                >
                  <WorkflowIcon
                    name={ch?.icon ?? iconForChannel(conv.channel_id)}
                    customUrl={ch?.icon_url}
                    size={16}
                  />
                  <div className="sup-conv-main">
                    <span className="sup-conv-name">{conv.customer_label}</span>
                    <span className="sup-conv-sub">{conv.last_preview || 'Ongoing'}</span>
                  </div>
                </button>
              );
            })}
            {nextCursor && onLoadMore && (
              <button
                type="button"
                className="sup-load-more"
                disabled={loadingMore}
                onClick={onLoadMore}
              >
                {loadingMore ? 'Loading...' : 'Load more'}
              </button>
            )}
          </div>
        )}
      </section>

      {/* 4. Practice — Unified Simulated Conversations + 2-Click Launcher */}
      <section className="sup-rail-section" aria-label="Practice">
        <div className="sup-section-head">
          <span>Practice</span>
          <button
            type="button"
            className="sup-practice-btn"
            onClick={() => setPracticePickerOpen((v) => !v)}
          >
            + Practice
          </button>
        </div>

        {practicePickerOpen && (
          <div className="sup-practice-picker">
            <div className="sup-channel-chips" role="group" aria-label="Practice channel">
              {(channels.length > 0
                ? channels
                : [
                    { id: 'whatsapp', label: 'WhatsApp', icon: 'message-circle', kind: 'chat' },
                    { id: 'phone', label: 'Phone', icon: 'phone', kind: 'voice' },
                  ]
              ).map((ch) => (
                <button
                  key={ch.id}
                  type="button"
                  className={`sup-chip-btn ${practiceChannel === ch.id ? 'is-active' : ''}`}
                  onClick={() => setPracticeChannel(ch.id)}
                >
                  <WorkflowIcon name={ch.icon} customUrl={ch.icon_url} size={14} />
                  <span>{ch.label}</span>
                </button>
              ))}
            </div>
            <div className="sup-practice-presets">
              {PRACTICE_SCENARIOS.map((sc) => (
                <button
                  key={sc.id || 'random'}
                  type="button"
                  className="sup-preset-btn"
                  onClick={() => {
                    setPracticePickerOpen(false);
                    onStartPractice(practiceChannel, sc.id || undefined);
                  }}
                >
                  {sc.label}
                </button>
              ))}
            </div>
          </div>
        )}

        {filteredPractice.length === 0 ? (
          <p className="sup-empty-note">Start a practice chat anytime.</p>
        ) : (
          <div className="sup-conv-list">
            {filteredPractice.map((conv) => {
              const ch = channelMap.get(conv.channel_id);
              return (
                <button
                  key={conv.id}
                  type="button"
                  className={`sup-conv-row is-practice ${selectedId === conv.id ? 'is-selected' : ''}`}
                  onClick={() => handleSelect(conv.id)}
                >
                  <WorkflowIcon
                    name={ch?.icon ?? iconForChannel(conv.channel_id)}
                    customUrl={ch?.icon_url}
                    size={16}
                  />
                  <div className="sup-conv-main">
                    <span className="sup-conv-name">{conv.customer_label}</span>
                    <span className="sup-conv-sub">Practice</span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>

      {/* 5. Footer — Capability-gated Training X-Ray toggle (ABSENT from DOM for Curator!) */}
      {canTrainingXray && onToggleTrainingXray && (
        <div className="sup-rail-foot">
          <label className="sup-xray-toggle">
            <input
              type="checkbox"
              checked={trainingXrayOn}
              onChange={(e) => onToggleTrainingXray(e.target.checked)}
            />
            <span>Training X-Ray</span>
          </label>
        </div>
      )}
    </aside>
  );
}
