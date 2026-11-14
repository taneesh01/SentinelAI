import React, { useState, useEffect, useCallback } from 'react';
import {
  Fingerprint,
  AlertTriangle,
  RefreshCw,
  Search,
  Filter,
  ShieldCheck,
  ChevronDown,
  ChevronRight,
  Database,
  Lock
} from 'lucide-react';
import { api } from '../services/api';
import { AuditEvent, AuditVerifyResponse, AuditMismatch } from '../types/api';
import JsonViewer from '../components/JsonViewer';

interface AuditViewProps {
  onSelectInvestigation: (id: string) => void;
}

export const AuditView: React.FC<AuditViewProps> = ({ onSelectInvestigation }) => {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResponse | null>(null);
  const [mismatches, setMismatches] = useState<AuditMismatch[]>([]);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Filters
  const [searchQuery, setSearchQuery] = useState('');
  const [actionFilter, setActionFilter] = useState('');
  const [expandedEvents, setExpandedEvents] = useState<Record<string, boolean>>({});

  const loadAuditData = useCallback(async () => {
    setLoading(true);
    try {
      const [eventsData, verifyData, mismatchData] = await Promise.all([
        api.getAuditEvents(100),
        api.verifyAuditChain().catch(() => null),
        api.getAuditMismatches().catch(() => []),
      ]);
      setEvents(eventsData);
      setVerifyResult(verifyData);
      setMismatches(mismatchData);
      setError(null);
    } catch (err: any) {
      console.error('Failed to load audit data:', err);
      setError(err?.message || 'Failed to retrieve immutable audit ledger');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAuditData();
  }, [loadAuditData]);

  const handleManualVerify = async () => {
    setVerifying(true);
    try {
      const [verifyData, mismatchData] = await Promise.all([
        api.verifyAuditChain(),
        api.getAuditMismatches(),
      ]);
      setVerifyResult(verifyData);
      setMismatches(mismatchData);
    } catch (err: any) {
      setError(err?.message || 'Verification failed');
    } finally {
      setVerifying(false);
    }
  };

  const toggleExpand = (eventId: string) => {
    setExpandedEvents((prev) => ({ ...prev, [eventId]: !prev[eventId] }));
  };

  // Filter events
  const filteredEvents = events.filter((ev) => {
    if (actionFilter && ev.action !== actionFilter) return false;
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      ev.event_id.toLowerCase().includes(q) ||
      (ev.investigation_id && ev.investigation_id.toLowerCase().includes(q)) ||
      (ev.action && ev.action.toLowerCase().includes(q)) ||
      ev.actor.toLowerCase().includes(q) ||
      (ev.current_hash && ev.current_hash.toLowerCase().includes(q))
    );
  });

  const uniqueActions = Array.from(new Set(events.map((e) => e.action || e.event_type || 'RECORD'))).sort();

  return (
    <div className="space-y-6">
      {/* Header & Verification Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
              <Fingerprint className="w-5 h-5 text-emerald-400" />
              Cryptographic Audit Explorer
            </h1>
            {verifyResult && (
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-mono font-medium ${
                  verifyResult.chain_valid
                    ? 'bg-emerald-950/70 border border-emerald-800/80 text-emerald-400'
                    : 'bg-rose-950/70 border border-rose-800/80 text-rose-400'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                {verifyResult.chain_valid ? 'Chain Verified (Valid)' : 'Integrity Broken!'}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Tamper-evident append-only ledger protected by SHA-256 hash chaining and SQLite insert-only constraints.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleManualVerify}
            disabled={verifying}
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-emerald-600/90 hover:bg-emerald-500 text-white text-xs font-semibold disabled:opacity-40 transition-colors shadow-sm"
          >
            <ShieldCheck className={`w-3.5 h-3.5 ${verifying ? 'animate-spin' : ''}`} />
            Verify Hash Chain
          </button>
          <button
            onClick={loadAuditData}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800/60 hover:bg-slate-700 text-slate-300 text-xs font-medium transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 bg-rose-950/50 border border-rose-800/60 rounded-xl text-xs text-rose-300 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Verification Summary Card */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
          <div>
            <div className="text-[11px] uppercase tracking-wider font-semibold text-slate-400">Ledger Health</div>
            <div className="text-sm font-bold text-white mt-1 flex items-center gap-2">
              <span className={`w-2.5 h-2.5 rounded-full ${verifyResult?.chain_valid ? 'bg-emerald-400 animate-pulse' : 'bg-rose-400'}`} />
              {verifyResult?.chain_valid ? 'Cryptographically Sound' : 'Chain Invalidation Detected'}
            </div>
            <div className="text-xs text-slate-400 font-mono mt-0.5">
              {verifyResult?.total_events ?? 0} events verified
            </div>
          </div>
          <Lock className="w-8 h-8 text-slate-700" />
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
          <div>
            <div className="text-[11px] uppercase tracking-wider font-semibold text-slate-400">Head Anchor Hash</div>
            <div className="text-xs font-mono text-slate-300 mt-1 break-all bg-slate-950/60 p-1.5 rounded border border-slate-800">
              {verifyResult?.head_hash ? verifyResult.head_hash.slice(0, 32) + '...' : '0'.repeat(32) + '...'}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">SHA-256 rolling cumulative root</div>
          </div>
          <Database className="w-8 h-8 text-slate-700" />
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
          <div>
            <div className="text-[11px] uppercase tracking-wider font-semibold text-slate-400">Detected Mismatches</div>
            <div className="text-sm font-bold text-white mt-1">
              {mismatches.length === 0 ? (
                <span className="text-emerald-400">0 Mismatches (Zero Tampering)</span>
              ) : (
                <span className="text-rose-400">{mismatches.length} Inconsistencies Found</span>
              )}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">Hash vs stored payload match</div>
          </div>
          <ShieldCheck className="w-8 h-8 text-slate-700" />
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-3 flex flex-col md:flex-row gap-3 items-stretch md:items-center justify-between">
        <div className="flex-1 relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by Event ID, Investigation ID, Actor, or Hash..."
            className="w-full pl-9 pr-3 py-1.5 bg-slate-950/80 border border-slate-800 rounded-lg text-xs text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
          />
        </div>

        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1.5 bg-slate-950/80 border border-slate-800 px-2.5 py-1 rounded-lg">
            <Filter className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              className="bg-transparent text-xs text-slate-300 focus:outline-none cursor-pointer"
            >
              <option value="" className="bg-slate-900">All Event Actions</option>
              {uniqueActions.map((act) => (
                <option key={act} value={act} className="bg-slate-900 font-mono">
                  {act}
                </option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {/* Main Ledger Table */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        {loading && events.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-16 text-slate-400">
            <RefreshCw className="w-6 h-6 animate-spin text-emerald-500 mb-2" />
            <p className="text-xs">Reading cryptographic audit chain...</p>
          </div>
        ) : filteredEvents.length === 0 ? (
          <div className="py-16 text-center text-slate-500 text-xs">
            No audit events matched the search query.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/80 border-b border-slate-800 text-slate-400 font-semibold uppercase tracking-wider">
                <tr>
                  <th className="py-2.5 px-3 w-8"></th>
                  <th className="py-2.5 px-3">Seq / Event ID</th>
                  <th className="py-2.5 px-3">Timestamp</th>
                  <th className="py-2.5 px-3">Action</th>
                  <th className="py-2.5 px-3">Investigation ID</th>
                  <th className="py-2.5 px-3">Actor / Subsystem</th>
                  <th className="py-2.5 px-3 font-mono">Current Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-medium">
                {filteredEvents.map((ev) => {
                  const isExpanded = !!expandedEvents[ev.event_id];
                  return (
                    <React.Fragment key={ev.event_id}>
                      <tr
                        onClick={() => toggleExpand(ev.event_id)}
                        className="hover:bg-slate-800/40 transition-colors cursor-pointer select-none group"
                      >
                        <td className="py-2.5 px-3 text-slate-500">
                          {isExpanded ? (
                            <ChevronDown className="w-4 h-4 text-blue-400" />
                          ) : (
                            <ChevronRight className="w-4 h-4 text-slate-500 group-hover:text-slate-300" />
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-300">
                          <span className="text-slate-500 mr-2">#{ev.sequence_number ?? ev.event_id.slice(0, 4)}</span>
                          <span className="text-blue-400">{ev.event_id.slice(0, 16)}...</span>
                        </td>
                        <td className="py-2.5 px-3 text-slate-400 font-mono text-[11px]">
                          {new Date(ev.timestamp).toLocaleString([], {
                            month: 'short',
                            day: 'numeric',
                            hour: '2-digit',
                            minute: '2-digit',
                            second: '2-digit',
                          })}
                        </td>
                        <td className="py-2.5 px-3">
                          <span className="px-2 py-0.5 rounded font-mono text-[11px] font-semibold bg-slate-800 border border-slate-700 text-slate-200">
                            {ev.action}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-400">
                          {ev.investigation_id ? (
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                onSelectInvestigation(ev.investigation_id!);
                              }}
                              className="hover:text-blue-400 hover:underline"
                            >
                              {ev.investigation_id.slice(0, 16)}...
                            </button>
                          ) : (
                            <span className="text-slate-600">—</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-300 text-[11px]">
                          {ev.actor}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-slate-400">
                          {ev.current_hash ? ev.current_hash.slice(0, 16) + '...' : '—'}
                        </td>
                      </tr>

                      {/* Expandable Forensic Payload */}
                      {isExpanded && (
                        <tr className="bg-slate-950/80">
                          <td colSpan={7} className="p-4 border-b border-slate-800">
                            <div className="space-y-3">
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                                <div className="p-2.5 bg-slate-900/80 rounded border border-slate-800">
                                  <span className="text-[10px] text-slate-400 uppercase font-semibold">Previous Hash Link</span>
                                  <div className="font-mono text-[11px] text-slate-300 break-all mt-0.5">
                                    {ev.previous_hash || '0'.repeat(64)}
                                  </div>
                                </div>
                                <div className="p-2.5 bg-slate-900/80 rounded border border-slate-800">
                                  <span className="text-[10px] text-slate-400 uppercase font-semibold">Current Hash Anchor</span>
                                  <div className="font-mono text-[11px] text-emerald-400 break-all mt-0.5">
                                    {ev.current_hash || '—'}
                                  </div>
                                </div>
                              </div>

                              <div>
                                <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 block mb-1">
                                  Immutable Payload Content
                                </span>
                                <div className="border border-slate-800 rounded-lg overflow-hidden">
                                  <JsonViewer data={ev.payload} initialExpandedDepth={2} />
                                </div>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default AuditView;
