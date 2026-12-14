import { useState } from 'react';
import type {
  AuthMeResponse,
  ConversationMessage,
  ConversationSummary,
  InlineActivityPillData,
} from '../../lib/supervisionApi';
import { iconForChannel, WorkflowIcon } from '../icons/workflowIcons';
import { InlineActivityPill } from './InlineActivityPill';

export interface SupervisionThreadViewProps {
  me: AuthMeResponse | null;
  conversation: ConversationSummary;
  messages: ConversationMessage[];
  trainingXrayOn: boolean;
  busy?: boolean;
  actionError?: string | null;
  onTakeover: (convId: string) => void;
  onHandback: (convId: string) => void;
  onSendMessage: (convId: string, text: string) => void;
  onSubmitFeedback: (
    convId: string,
    payload: { message_id: string; verdict: 'good' | 'rewrite'; suggested_reply?: string },
  ) => void;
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
  trainingXrayOn,
  busy = false,
  actionError = null,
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

  const isPractice = conversation.bucket === 'practice';
  const isRealCustomer = conversation.bucket === 'needs_help' || conversation.bucket === 'active';
  const activeLease = conversation.lease ?? null;
  const heldByMe = Boolean(
    activeLease && me?.principal_id && activeLease.holder_principal_id === me.principal_id,
  );
  const heldByOther = Boolean(activeLease && !heldByMe);
  const canCompose = isPractice || conversation.bucket === 'mother' || heldByMe;
  const showXray = Boolean(me?.capabilities?.training_xray && trainingXrayOn);

  const handleSend = () => {
    const trimmed = draft.trim();
    if (!trimmed || !canCompose || busy) return;
    onSendMessage(conversation.id, trimmed);
    setDraft('');
  };

  const handleGood = (msgId: string) => {
    setFeedbackSent((prev) => ({ ...prev, [msgId]: 'good' }));
    onSubmitFeedback(conversation.id, { message_id: msgId, verdict: 'good' });
  };

  const handleRewriteSubmit = (msgId: string) => {
    const trimmed = rewriteText.trim();
    if (!trimmed) return;
    setFeedbackSent((prev) => ({ ...prev, [msgId]: 'rewrite' }));
    setRewriteMsgId(null);
    setRewriteText('');
    onSubmitFeedback(conversation.id, {
      message_id: msgId,
      verdict: 'rewrite',
      suggested_reply: trimmed,
    });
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
          <WorkflowIcon name={iconForChannel(conversation.channel_id)} size={17} />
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
                      onClick={() => handleGood(msg.id)}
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
                      onChange={(e) => setRewriteText(e.target.value)}
                      placeholder="Type how you would have answered this customer."
                      aria-label="How I would have answered this customer"
                    />
                    <div className="sup-rewrite-actions">
                      <button
                        type="button"
                        className="sup-btn-primary"
                        disabled={!rewriteText.trim()}
                        onClick={() => handleRewriteSubmit(msg.id)}
                      >
                        Save suggestion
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
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                  e.preventDefault();
                  handleSend();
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
              disabled={busy || !draft.trim()}
              onClick={handleSend}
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
