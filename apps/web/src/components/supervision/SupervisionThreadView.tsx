import { useEffect, useMemo, useState } from 'react';
import type {
  AuthMeResponse,
  ChannelManifestEntry,
  ConversationMessage,
  ConversationSummary,
  InlineActivityPillData,
  WorkflowUiEntry,
} from '../../lib/supervisionApi';
import { iconForChannel, WorkflowIcon } from '../icons/workflowIcons';
import { InlineActivityPill } from './InlineActivityPill';

export interface SupervisionThreadViewProps {
  me: AuthMeResponse | null;
  conversation: ConversationSummary;
  messages: ConversationMessage[];
  channels?: ChannelManifestEntry[];
  workflows?: WorkflowUiEntry[];
  trainingXrayOn: boolean;
  busy?: boolean;
  actionError?: string | null;
  /** Optional clock override (ms) for deterministic lease-expiry reconciliation in tests. */
  nowMsOverride?: number;
  onTakeover: (convId: string) => void;
  onHandback: (convId: string) => void;
  /** Must resolve to `true` when the message was accepted by the server (`false` retains draft). */
  onSendMessage: (convId: string, text: string) => Promise<boolean> | boolean;
  /** Must resolve to `true` when feedback was persisted (`false` keeps UI unacknowledged). */
  onSubmitFeedback: (
    convId: string,
    payload: { message_id: string; verdict: 'good' | 'rewrite'; suggested_reply?: string },
  ) => Promise<boolean> | boolean;
  onAskAlexAbout?: (conversation: ConversationSummary) => void;
  onInspectPill?: (pill: InlineActivityPillData) => void;
}

/**
 * RFC 0009 §2.2 — Calm single-screen supervision thread view:
 * - Read-only by default on real conversations (`[ Take over ]` required before replying).
 * - Refuses dual-write when another supervisor holds the lease (`Being handled by <Name>`).
 * - Unmistakable `"Practice"` ribbon + dashed surface tint on simulated practice conversations.
 * - Inline 2-button coaching (`✓ Good` / `How I'd answer`) writing immutable review examples.
 * - `Training X-Ray` telemetry overlay strictly hidden unless `capabilities.training_xray && trainingXrayOn`.
 */
export function SupervisionThreadView({
  me,
  conversation,
  messages,
  channels = [],
  workflows = [],
  trainingXrayOn,
  busy = false,
  actionError = null,
  nowMsOverride,
  onTakeover,
  onHandback,
  onSendMessage,
  onSubmitFeedback,
  onAskAlexAbout,
  onInspectPill,
}: SupervisionThreadViewProps) {
  const [draft, setDraft] = useState('');
  const [rewriteMsgId, setRewriteMsgId] = useState<string | null>(null);
  const [rewriteText, setRewriteText] = useState('');
  const [feedbackSent, setFeedbackSent] = useState<Record<string, 'good' | 'rewrite'>>({});
  const [sendingLocal, setSendingLocal] = useState(false);
  const [submittingRewrite, setSubmittingRewrite] = useState(false);
  const [nowMs, setNowMs] = useState<number>(() => nowMsOverride ?? Date.now());

  // Defense-in-depth alongside parent `key={conversation.id}`: NEVER leak unsent drafts,
  // open rewrite boxes, or feedback receipts when switching between conversations!
  useEffect(() => {
    setDraft('');
    setRewriteMsgId(null);
    setRewriteText('');
    setFeedbackSent({});
    setSendingLocal(false);
  }, [conversation.id]);

  useEffect(() => {
    if (typeof nowMsOverride === 'number') {
      setNowMs(nowMsOverride);
      return;
    }
    if (!conversation.lease) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 5000);
    return () => window.clearInterval(id);
  }, [conversation.lease, nowMsOverride]);

  const channelEntry = useMemo(
    () => channels.find((c) => c.id === conversation.channel_id) ?? null,
    [channels, conversation.channel_id],
  );
  const workflowMap = useMemo(() => {
    const m = new Map<string, WorkflowUiEntry>();
    for (const wf of workflows) m.set(wf.kind, wf);
    return m;
  }, [workflows]);

  const effectiveNow = typeof nowMsOverride === 'number' ? nowMsOverride : nowMs;
  const isPractice = conversation.bucket === 'practice';
  const isRealCustomer = conversation.bucket === 'needs_help' || conversation.bucket === 'active';
  const rawLease = conversation.lease ?? null;
  const activeLease = rawLease && rawLease.expires_at_ms > effectiveNow ? rawLease : null;
  const heldByMe = Boolean(
    activeLease && me?.principal_id && activeLease.holder_principal_id === me.principal_id,
  );
  const heldByOther = Boolean(activeLease && !heldByMe);
  const canCompose = isPractice || conversation.bucket === 'mother' || heldByMe;
  const showXray = Boolean(me?.capabilities?.training_xray && trainingXrayOn);

  const handleSend = async () => {
    const submitted = draft;
    const trimmed = submitted.trim();
    if (!trimmed || !canCompose || busy || sendingLocal) return;
    const targetConvId = conversation.id;
    setSendingLocal(true);
    try {
      const ok = await onSendMessage(targetConvId, trimmed);
      // Retain draft if the server rejected the send OR if the supervisor kept typing!
      if (ok) {
        setDraft((cur) => (cur === submitted ? '' : cur));
      }
    } finally {
      setSendingLocal(false);
    }
  };

  const handleGood = async (msgId: string) => {
    const ok = await onSubmitFeedback(conversation.id, { message_id: msgId, verdict: 'good' });
    if (ok) {
      setFeedbackSent((prev) => ({ ...prev, [msgId]: 'good' }));
    }
  };

  const handleRewriteSubmit = async (msgId: string) => {
    const submitted = rewriteText;
    const trimmed = submitted.trim();
    if (!trimmed || submittingRewrite) return;
    setSubmittingRewrite(true);
    try {
      const ok = await onSubmitFeedback(conversation.id, {
        message_id: msgId,
        verdict: 'rewrite',
        suggested_reply: trimmed,
      });
      if (ok) {
        setFeedbackSent((prev) => ({ ...prev, [msgId]: 'rewrite' }));
        setRewriteText((cur) => {
          if (cur === submitted) {
            setRewriteMsgId((openId) => (openId === msgId ? null : openId));
            return '';
          }
          return cur;
        });
      }
    } finally {
      setSubmittingRewrite(false);
    }
  };

  return (
    <section
      className={`sup-thread ${isPractice ? 'is-practice' : ''}`}
      aria-label={`Conversation ${conversation.customer_label}`}
    >
      {isPractice && (
        <div className="sup-practice-ribbon" role="status">
          <WorkflowIcon name="compass" size={15} />
          <span>Practice conversation · simulated customer (nothing sent to real customers)</span>
        </div>
      )}

      <header className="sup-thread-head">
        <div className="sup-thread-ident">
          <WorkflowIcon
            name={channelEntry?.icon ?? iconForChannel(conversation.channel_id)}
            customUrl={channelEntry?.icon_url}
            size={17}
          />
          <div>
            <h2 className="sup-thread-title">{conversation.customer_label}</h2>
            <p className="sup-thread-sub">
              {isPractice
                ? 'Practice'
                : heldByMe
                  ? 'You are replying · Alex auto-replies paused'
                  : heldByOther
                    ? `Being handled by ${activeLease?.holder_display_name}`
                    : conversation.needs_help_reason || 'Alex is answering automatically'}
            </p>
          </div>
        </div>

        <div className="sup-thread-actions">
          {onAskAlexAbout && conversation.bucket !== 'mother' && (
            <button
              type="button"
              className="sup-btn-ghost"
              onClick={() => onAskAlexAbout(conversation)}
            >
              Ask Alex about this
            </button>
          )}
          {isRealCustomer && heldByMe && (
            <button
              type="button"
              className="sup-btn-ghost"
              disabled={busy}
              onClick={() => onHandback(conversation.id)}
            >
              Hand back to Alex
            </button>
          )}
        </div>
      </header>

      <div className="sup-messages" role="log" aria-label="Conversation messages">
        {messages.length === 0 ? (
          <p className="sup-empty-note">No messages yet.</p>
        ) : (
          messages.map((msg) => {
            const isAi = msg.sender_role === 'assistant';
            const sentKind = feedbackSent[msg.id];
            return (
              <article
                key={msg.id}
                className={`sup-msg sup-msg-${msg.sender_role}`}
                aria-label={`${msg.sender_name}: ${msg.text}`}
              >
                <div className="sup-msg-head">
                  <strong className="sup-msg-author">{msg.sender_name}</strong>
                </div>
                <p className="sup-msg-text">{msg.text}</p>

                {Array.isArray(msg.activity_pills) && msg.activity_pills.length > 0 && (
                  <div className="sup-pills-row">
                    {msg.activity_pills.map((pill) => (
                      <InlineActivityPill
                        key={pill.job_id}
                        pill={pill}
                        workflow={workflowMap.get(pill.kind) ?? null}
                        trainingXray={showXray}
                        onInspectTechnical={onInspectPill}
                      />
                    ))}
                  </div>
                )}

                {showXray && msg.xray && (
                  <div className="sup-xray-strip" aria-label="Training X-Ray telemetry">
                    {Object.entries(msg.xray).map(([k, v]) => (
                      <span key={k} className="sup-xray-chip">
                        {k}: {String(v)}
                      </span>
                    ))}
                  </div>
                )}

                {isAi && (
                  <div className="sup-coach-row">
                    <button
                      type="button"
                      className={`sup-coach-btn ${sentKind === 'good' ? 'is-selected' : ''}`}
                      onClick={() => void handleGood(msg.id)}
                    >
                      <WorkflowIcon name="check" size={13} />
                      <span>Good</span>
                    </button>
                    <button
                      type="button"
                      className={`sup-coach-btn ${sentKind === 'rewrite' ? 'is-selected' : ''}`}
                      onClick={() => {
                        setRewriteMsgId(rewriteMsgId === msg.id ? null : msg.id);
                        setRewriteText('');
                      }}
                    >
                      <WorkflowIcon name="edit" size={13} />
                      <span>How I&apos;d answer</span>
                    </button>
                    {sentKind && (
                      <span className="sup-coach-receipt">Saved for review</span>
                    )}
                  </div>
                )}

                {isAi && rewriteMsgId === msg.id && (
                  <div className="sup-rewrite-box">
                    <textarea
                      className="sup-rewrite-input"
                      rows={2}
                      value={rewriteText}
                      disabled={submittingRewrite}
                      onChange={(e) => setRewriteText(e.target.value)}
                      placeholder="Type how you would have answered this customer."
                      aria-label="How I would have answered this customer"
                    />
                    <div className="sup-rewrite-actions">
                      <button
                        type="button"
                        className="sup-btn-primary"
                        disabled={submittingRewrite || !rewriteText.trim()}
                        onClick={() => void handleRewriteSubmit(msg.id)}
                      >
                        {submittingRewrite ? 'Saving...' : 'Save suggestion'}
                      </button>
                      <button
                        type="button"
                        className="sup-btn-ghost"
                        onClick={() => setRewriteMsgId(null)}
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                )}
              </article>
            );
          })
        )}
      </div>

      {actionError && (
        <p className="sup-error-note" role="alert">
          {actionError}
        </p>
      )}

      <footer className="sup-thread-foot">
        {canCompose ? (
          <div className="sup-composer-row">
            <input
              type="text"
              className="sup-composer-input"
              value={draft}
              disabled={busy || sendingLocal}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                  e.preventDefault();
                  void handleSend();
                }
              }}
              placeholder={
                isPractice
                  ? 'Type a practice message...'
                  : 'Type your reply to this customer...'
              }
              aria-label="Reply message"
            />
            <button
              type="button"
              className="sup-btn-primary"
              disabled={busy || sendingLocal || !draft.trim()}
              onClick={() => void handleSend()}
            >
              Send
            </button>
          </div>
        ) : heldByOther ? (
          <div className="sup-readonly-bar" role="status">
            <span>Being handled by {activeLease?.holder_display_name}</span>
          </div>
        ) : (
          <div className="sup-readonly-bar">
            <span className="sup-readonly-hint">Read-only view</span>
            <button
              type="button"
              className="sup-btn-primary"
              disabled={busy}
              onClick={() => onTakeover(conversation.id)}
            >
              Take over
            </button>
          </div>
        )}
      </footer>
    </section>
  );
}
