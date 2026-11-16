import React, { useState, useEffect, useCallback } from 'react';
import { AuditEvent } from '../types/api';
import { api } from '../services/api';
import {
  ShieldAlert,
  Terminal,
  CheckCircle,
  Clock,
  Play,
  CheckSquare,
  AlertOctagon,
  FileText,
  ChevronDown,
  ChevronRight,
} from 'lucide-react';
import { JsonViewer } from './JsonViewer';

interface ActivityFeedProps {
  events?: AuditEvent[];
  maxItems?: number;
  pollInterval?: number;
  isLoading?: boolean;
  onSelectInvestigation?: (id: string) => void;
}

export const ActivityFeed: React.FC<ActivityFeedProps> = ({
  events: propEvents,
  maxItems = 10,
  pollInterval = 6000,
  isLoading = false,
  onSelectInvestigation,
}) => {
  const [internalEvents, setInternalEvents] = useState<AuditEvent[]>([]);
  const [loadingInternal, setLoadingInternal] = useState(false);
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);

  const fetchInternal = useCallback(async () => {
    if (propEvents !== undefined) return;
    try {
      const data = await api.getRecentAuditEvents(maxItems);
      setInternalEvents(data);
    } catch {
      // Ignore background refresh errors
    }
  }, [propEvents, maxItems]);

  useEffect(() => {
    if (propEvents === undefined) {
      setLoadingInternal(true);
      fetchInternal().finally(() => setLoadingInternal(false));
      const interval = setInterval(fetchInternal, pollInterval);
      return () => clearInterval(interval);
    }
  }, [propEvents, fetchInternal, pollInterval]);

  const events = propEvents !== undefined ? propEvents : internalEvents;
  const showLoading = (isLoading || loadingInternal) && events.length === 0;

  const getEventIcon = (eventType: string) => {
    switch (eventType) {
      case 'INVESTIGATION_STARTED':
        return <Play className="w-3.5 h-3.5 text-[#C4E36C]" />;
      case 'RISK_ASSESSED':
        return <ShieldAlert className="w-3.5 h-3.5 text-[#E9A34A]" />;
      case 'PLAN_VALIDATED':
        return <CheckSquare className="w-3.5 h-3.5 text-[#8CB8D8]" />;
      case 'APPROVAL_REQUESTED':
        return <Clock className="w-3.5 h-3.5 text-[#E9A34A]" />;
      case 'APPROVAL_GRANTED':
        return <CheckCircle className="w-3.5 h-3.5 text-[#68B99A]" />;
      case 'EXECUTION_STARTED':
      case 'ACTION_DISPATCH_STARTED':
        return <Terminal className="w-3.5 h-3.5 text-[#8CB8D8]" />;
      case 'ACTION_EXECUTED':
      case 'ACTION_VERIFIED':
      case 'EXECUTION_COMPLETED':
        return <CheckCircle className="w-3.5 h-3.5 text-[#68B99A]" />;
      case 'APPROVAL_DENIED':
      case 'EXECUTION_DENIED':
      case 'PLAN_BLOCKED':
      case 'ACTION_FAILED':
      case 'ACTION_VERIFICATION_MISMATCH':
        return <AlertOctagon className="w-3.5 h-3.5 text-[#F06464]" />;
      default:
        return <FileText className="w-3.5 h-3.5 text-[#A0AA9F]" />;
    }
  };

  if (showLoading) {
    return (
      <div className="py-12 text-center text-xs font-mono text-[#A0AA9F] flex flex-col items-center justify-center gap-2">
        <div className="w-5 h-5 border-2 border-[#C4E36C] border-t-transparent rounded-full animate-spin" />
        <span>Streaming cryptographic audit sequence...</span>
      </div>
    );
  }

  if (events.length === 0) {
    return (
      <div className="py-8 text-center text-xs font-mono text-[#6C776B] bg-[#111512] border border-[#394339] rounded-[3px] p-4">
        No cryptographic audit ledger events logged yet.
      </div>
    );
  }

  return (
    <div className="space-y-1.5">
      {events.map((ev) => {
        const isExpanded = expandedEventId === ev.event_id;
        const actionType = ev.action || ev.event_type || 'RECORD';

        return (
          <div
            key={ev.event_id}
            className="rounded-[3px] border border-[#394339] bg-[#191F1A] hover:bg-[#222B23] transition-colors overflow-hidden"
          >
            <div
              className="p-3 flex items-start justify-between gap-3 cursor-pointer"
              onClick={() => setExpandedEventId(isExpanded ? null : ev.event_id)}
            >
              <div className="flex items-start gap-2.5 min-w-0">
                <div className="p-1 rounded-[2px] bg-[#111512] border border-[#394339] shrink-0 mt-0.5">
                  {getEventIcon(actionType)}
                </div>

                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-mono text-xs font-semibold text-[#E9EFE3]">
                      {actionType}
                    </span>

                    {ev.investigation_id && (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          if (onSelectInvestigation && ev.investigation_id) {
                            onSelectInvestigation(ev.investigation_id);
                          }
                        }}
                        className="font-mono text-[11px] text-[#C4E36C] hover:underline"
                      >
                        {ev.investigation_id}
                      </button>
                    )}
                  </div>

                  <div className="flex items-center gap-2 mt-1 text-[11px] font-mono text-[#A0AA9F]">
                    <span>{new Date(ev.timestamp).toLocaleTimeString()}</span>
                    <span>•</span>
                    <span className="text-[#6C776B]">by</span>
                    <span className="text-[#E9EFE3]">{ev.actor}</span>
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <span className="font-mono text-[10px] text-[#A0AA9F] bg-[#111512] px-1.5 py-0.5 rounded-[2px] border border-[#394339]">
                  #{ev.sequence_number ?? ev.event_id.slice(0, 6)}
                </span>
                {isExpanded ? (
                  <ChevronDown className="w-3.5 h-3.5 text-[#C4E36C]" />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5 text-[#A0AA9F]" />
                )}
              </div>
            </div>

            {/* Expandable Forensic Payload */}
            {isExpanded && (
              <div className="p-3 border-t border-[#394339] bg-[#111512] space-y-2">
                <div className="text-[11px] font-mono space-y-1">
                  <div className="flex justify-between">
                    <span className="text-[#A0AA9F]">Payload Hash:</span>
                    <span className="text-[#8CB8D8] truncate max-w-xs">{ev.current_hash || 'N/A'}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#A0AA9F]">Previous Hash:</span>
                    <span className="text-[#6C776B] truncate max-w-xs">{ev.previous_hash || 'GENESIS'}</span>
                  </div>
                </div>

                {ev.payload && (
                  <div className="mt-2">
                    <JsonViewer data={ev.payload} title="Forensic Event Payload" initialExpanded={true} />
                  </div>
                )}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
};

export default ActivityFeed;
