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
        return <Play className="w-3.5 h-3.5 text-blue-400" />;
      case 'RISK_ASSESSED':
        return <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />;
      case 'PLAN_VALIDATED':
        return <CheckSquare className="w-3.5 h-3.5 text-cyan-400" />;
      case 'APPROVAL_REQUESTED':
        return <Clock className="w-3.5 h-3.5 text-amber-400" />;
      case 'APPROVAL_GRANTED':
        return <CheckCircle className="w-3.5 h-3.5 text-emerald-400" />;
      case 'EXECUTION_STARTED':
      case 'ACTION_DISPATCH_STARTED':
        return <Terminal className="w-3.5 h-3.5 text-blue-400" />;
      case 'ACTION_EXECUTED':
      case 'ACTION_VERIFIED':
      case 'EXECUTION_COMPLETED':
        return <CheckCircle className="w-3.5 h-3.5 text-emerald-400" />;
      case 'APPROVAL_DENIED':
      case 'EXECUTION_DENIED':
      case 'PLAN_BLOCKED':
      case 'ACTION_FAILED':
      case 'ACTION_VERIFICATION_MISMATCH':
        return <AlertOctagon className="w-3.5 h-3.5 text-rose-400" />;
      default:
        return <FileText className="w-3.5 h-3.5 text-slate-400" />;
    }
  };

  if (showLoading) {
    return (
      <div className="py-8 text-center text-xs font-mono text-slate-400">
        Loading cryptographic audit events...
      </div>
    );
  }

  if (events.length === 0) {
    return (
      <div className="py-8 text-center text-xs font-mono text-slate-400">
        No recent audit events recorded.
      </div>
    );
  }

  return (
    <div className="space-y-2">
      {events.map((ev) => {
        const isExpanded = expandedEventId === ev.event_id;
        const timeStr = new Date(ev.timestamp).toLocaleTimeString();
        const displayType = ev.event_type || ev.action || 'AUDIT_RECORD';

        return (
          <div
            key={ev.event_id}
            className="p-3 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-900 transition-colors text-xs"
          >
            <div className="flex items-center justify-between font-mono">
              <div className="flex items-center gap-2">
                <div className="p-1 rounded bg-slate-800 border border-slate-700">
                  {getEventIcon(displayType)}
                </div>
                <span className="font-semibold text-white">{displayType}</span>
                {ev.sequence_number !== undefined && (
                  <span className="text-[11px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                    #{ev.sequence_number}
                  </span>
                )}
              </div>
              <span className="text-[11px] text-slate-400">{timeStr}</span>
            </div>

            <div className="mt-2 flex items-center justify-between text-[11px] font-mono text-slate-400">
              <div className="flex items-center gap-2">
                <span>Inv:</span>
                {ev.investigation_id ? (
                  <button
                    onClick={() => onSelectInvestigation && onSelectInvestigation(ev.investigation_id!)}
                    className="text-blue-400 hover:text-blue-300 font-semibold underline decoration-blue-500/40"
                  >
                    {ev.investigation_id.slice(0, 16)}...
                  </button>
                ) : (
                  <span>—</span>
                )}
                {ev.component && <span>• Comp: {ev.component}</span>}
              </div>

              <div className="flex items-center gap-2">
                <span
                  className={
                    ev.outcome === 'SUCCESS'
                      ? 'text-emerald-400'
                      : ev.outcome === 'DENIED' || ev.outcome === 'FAILURE'
                      ? 'text-rose-400'
                      : 'text-amber-400'
                  }
                >
                  {ev.outcome || 'RECORDED'}
                </span>

                {ev.payload && Object.keys(ev.payload).length > 0 && (
                  <button
                    onClick={() => setExpandedEventId(isExpanded ? null : ev.event_id)}
                    className="p-1 rounded hover:bg-slate-800 text-slate-400 hover:text-white transition-colors"
                    title="Toggle payload detail"
                  >
                    {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                  </button>
                )}
              </div>
            </div>

            {isExpanded && ev.payload && (
              <div className="mt-2 pt-2 border-t border-slate-800">
                <JsonViewer data={ev.payload} initialExpandedDepth={1} />
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
};

export default ActivityFeed;
