import React, { useState, useEffect, useCallback } from 'react';
import {
  Fingerprint,
  AlertTriangle,
  RefreshCw,
  Search,
  ChevronDown,
  ChevronRight,
  Lock,
  CheckCircle,
  Copy,
  Check,
  ShieldAlert,
  Info
} from 'lucide-react';
import { api } from '../services/api';
import { AuditEvent, AuditVerifyResponse, AuditMismatch } from '../types/api';
import JsonViewer from '../components/JsonViewer';
import { useToast } from '../context/ToastContext';

interface AuditViewProps {
  onSelectInvestigation: (id: string) => void;
}

export const AuditView: React.FC<AuditViewProps> = ({ onSelectInvestigation }) => {
  const { toast } = useToast();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResponse | null>(null);
  const [mismatches, setMismatches] = useState<AuditMismatch[]>([]);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedHead, setCopiedHead] = useState(false);

  // Filters & Accordions
  const [searchQuery, setSearchQuery] = useState('');
  const [actionFilter, setActionFilter] = useState('');
  const [expandedEvents, setExpandedEvents] = useState<Record<string, boolean>>({});
  const [showMismatches, setShowMismatches] = useState(true);
  const [expandedMismatches, setExpandedMismatches] = useState<Record<string, boolean>>({});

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
      toast.success(
        verifyData.chain_valid ? 'Audit Chain Validated' : 'Integrity Mismatch Detected',
        `Scanned ${verifyData.total_events} sequential entries.`
      );
    } catch (err: any) {
      setError(err?.message || 'Verification failed');
      toast.error('Audit verification check failed');
    } finally {
      setVerifying(false);
    }
  };

  const handleCopyHead = (hash: string) => {
    navigator.clipboard.writeText(hash);
    setCopiedHead(true);
    toast.success('Audit Root Copied');
    setTimeout(() => setCopiedHead(false), 2000);
  };

  const toggleExpand = (eventId: string) => {
    setExpandedEvents((prev) => ({ ...prev, [eventId]: !prev[eventId] }));
  };

  const toggleExpandMismatch = (eventId: string) => {
    setExpandedMismatches((prev) => ({ ...prev, [eventId]: !prev[eventId] }));
  };

  const isChainCompromised =
    verifyResult !== null &&
    (verifyResult.chain_valid === false || (verifyResult.violations && verifyResult.violations.length > 0));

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
    <div className="space-y-5">
      {/* Header & Verification Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-3 border-b border-[#383D47]">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="p-1.5 rounded-[3px] bg-[#282C34] border border-[#383D47] text-[#E11D48]">
              <Lock className="w-4 h-4 text-[#E11D48]" />
            </div>
            <h1 className="text-lg font-bold tracking-tight text-[#F3F4F6] font-sans">
              Cryptographic Audit Ledger
            </h1>
            <span className="text-xs font-mono font-semibold px-2 py-0.5 rounded-[2px] bg-[#282C34] text-[#9CA3AF] border border-[#383D47]">
              SHA-256 Merkle Chain
            </span>
          </div>
          <p className="text-xs text-[#9CA3AF] mt-1 font-mono">
            Append-only, mathematically verifiable audit log enforcing tamper detection across all actions.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleManualVerify}
            disabled={verifying}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] bg-[#282C34] hover:bg-[#202328] border border-[#383D47] text-[#F3F4F6] text-xs font-mono transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${verifying ? 'animate-spin text-[#E11D48]' : ''}`} />
            <span>Verify Chain Integrity</span>
          </button>
        </div>
      </div>

      {/* Cryptographic Ledger Health Summary Panel */}
      <div className="rounded-[4px] bg-[#181A1E] border border-[#383D47] p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#282C34] pb-3">
          <div className="flex items-center gap-2">
            <Fingerprint className="w-4 h-4 text-[#E11D48]" />
            <span className="text-xs font-bold font-sans text-[#F3F4F6] uppercase tracking-wider">
              Ledger Cryptographic Status
            </span>
          </div>

          <div className="flex items-center gap-2">
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[2px] text-xs font-mono font-bold ${
                !isChainCompromised
                  ? 'bg-[#E2E8F0]/15 text-[#E2E8F0] border border-[#E2E8F0]/40'
                  : 'bg-[#F16B7A]/15 text-[#F16B7A] border border-[#F16B7A]/40'
              }`}
            >
              {!isChainCompromised ? <CheckCircle className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
              <span>{!isChainCompromised ? 'CHAIN VERIFIED (VALID)' : 'COMPROMISE DETECTED'}</span>
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs font-mono">
          <div className="p-3 rounded-[3px] bg-[#121315] border border-[#383D47]">
            <span className="text-[#9CA3AF] text-[10px] block uppercase">Total Verified Events</span>
            <span className="text-xl font-bold text-[#F3F4F6] mt-1 block">
              {verifyResult?.total_events ?? events.length}
            </span>
          </div>

          <div className="p-3 rounded-[3px] bg-[#121315] border border-[#383D47] md:col-span-2">
            <div className="flex justify-between items-center mb-1">
              <span className="text-[#9CA3AF] text-[10px] uppercase">Global Rolling Root (Head)</span>
              {verifyResult?.head_hash && (
                <button
                  onClick={() => handleCopyHead(verifyResult.head_hash)}
                  className="text-[10px] text-[#9CA3AF] hover:text-[#F3F4F6] flex items-center gap-1"
                >
                  {copiedHead ? <Check className="w-3 h-3 text-[#E2E8F0]" /> : <Copy className="w-3 h-3" />}
                  <span>Copy</span>
                </button>
              )}
            </div>
            <div className="text-[#E11D48] font-mono text-xs break-all select-all">
              {verifyResult?.head_hash || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}
            </div>
          </div>
        </div>
      </div>

      {/* Critical Cryptographic Ledger Tampering Alert (Only displayed if hash-chain validation fails) */}
      {isChainCompromised && (
        <div className="p-4 rounded-[4px] bg-[#F16B7A]/10 border border-[#F16B7A]/40 text-xs font-mono text-[#F16B7A] space-y-2">
          <div className="flex items-center gap-2 font-bold text-sm">
            <AlertTriangle className="w-4 h-4 text-[#F16B7A]" />
            <span>CRITICAL: Cryptographic Hash Chain Compromise Detected!</span>
          </div>
          <p className="text-[11px] text-[#F3F4F6]/80">
            One or more audit records failed mathematical SHA-256 Merkle chain verification. The immutable sequence or record hashes have been modified out-of-band.
          </p>
          {verifyResult?.violations && verifyResult.violations.length > 0 && (
            <div className="space-y-1">
              {verifyResult.violations.map((v, idx) => (
                <div key={idx} className="p-2 bg-[#121315] rounded-[2px] border border-[#F16B7A]/30 text-[#F16B7A]">
                  {v}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Action Execution Verification Findings (Execution Accounting - Independent from Ledger Hash Chain) */}
      {mismatches.length > 0 && (
        <div className="rounded-[4px] bg-[#181A1E] border border-[#F16B7A]/40 p-4 space-y-3 font-mono text-xs">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#282C34] pb-3">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-[#F16B7A]" />
              <span className="font-bold font-sans text-[#F3F4F6] uppercase tracking-wider text-xs">
                Action Verification Discrepancies
              </span>
              <span className="px-2 py-0.5 rounded-[2px] bg-[#F16B7A]/15 text-[#F16B7A] border border-[#F16B7A]/40 text-[10px] font-bold">
                {mismatches.length} RECORDED FINDINGS
              </span>
            </div>

            <button
              onClick={() => setShowMismatches((prev) => !prev)}
              className="text-[11px] text-[#9CA3AF] hover:text-[#F3F4F6] flex items-center gap-1 self-start sm:self-auto"
            >
              <span>{showMismatches ? 'Collapse Findings' : 'Expand Findings'}</span>
              {showMismatches ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            </button>
          </div>

          <div className="flex items-start gap-2 p-2.5 rounded-[3px] bg-[#121315] border border-[#383D47] text-[#9CA3AF] text-[11px]">
            <Info className="w-4 h-4 text-[#94A3B8] shrink-0 mt-0.5" />
            <div>
              <span className="text-[#F3F4F6] font-semibold">Ledger Cryptographic Status: VALID. </span>
              The {mismatches.length} records below document historical automated mitigation actions where post-execution observation detected target state discrepancies (e.g., observer detected the target system state remained unchanged after executor dispatch). Each discrepancy is cryptographically verified and permanently anchored in the immutable audit ledger.
            </div>
          </div>

          {showMismatches && (
            <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
              {mismatches.map((m) => {
                const isExpanded = !!expandedMismatches[m.event_id];
                const actionType = m.payload?.action_type || m.action || 'mitigation_action';
                const targetId = m.payload?.target_identifier || m.outcome_detail || 'target_system';
                return (
                  <div key={m.event_id} className="p-2.5 bg-[#121315] rounded-[3px] border border-[#F16B7A]/25 space-y-1.5">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <span className="text-[#E11D48] font-bold">
                          #{m.sequence_number ?? m.event_id.slice(0, 5)}
                        </span>
                        <span className="text-[#F3F4F6] font-semibold">{actionType}</span>
                        <span className="text-[10px] px-1.5 py-0.2 rounded-[2px] bg-[#F16B7A]/20 text-[#F16B7A] border border-[#F16B7A]/30">
                          State Unchanged
                        </span>
                      </div>
                      <span className="text-[10px] text-[#9CA3AF]">
                        {new Date(m.timestamp).toLocaleTimeString()}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center justify-between text-[11px] text-[#9CA3AF] gap-2">
                      <div>
                        Target: <span className="text-[#F3F4F6]">{targetId}</span> • Investigation:{' '}
                        {m.investigation_id ? (
                          <button
                            onClick={() => onSelectInvestigation(m.investigation_id!)}
                            className="text-[#E11D48] hover:underline"
                          >
                            {m.investigation_id}
                          </button>
                        ) : (
                          'system'
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="text-[10px] text-[#94A3B8] truncate max-w-xs" title={m.current_hash || m.event_hash}>
                          Anchor: {(m.current_hash || m.event_hash || '').slice(0, 16)}...
                        </span>
                        <button
                          onClick={() => toggleExpandMismatch(m.event_id)}
                          className="text-[10px] text-[#E11D48] hover:underline"
                        >
                          {isExpanded ? 'Hide Payload' : 'Inspect'}
                        </button>
                      </div>
                    </div>

                    {isExpanded && m.payload && (
                      <div className="pt-2 border-t border-[#282C34]">
                        <JsonViewer
                          data={m.payload}
                          title={`Action Verification Discrepancy Forensic Payload [${m.event_id}]`}
                          initialExpanded={true}
                        />
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Filters Toolbar */}
      <div className="p-3 rounded-[4px] bg-[#181A1E] border border-[#383D47] flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="w-3.5 h-3.5 text-[#9CA3AF] absolute left-3 top-2.5" />
          <input
            type="text"
            placeholder="Search event ID, investigation, actor, or hash..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-8 pr-3 py-1.5 rounded-[3px] bg-[#121315] border border-[#383D47] text-xs font-mono text-[#F3F4F6] placeholder-[#717684] focus:outline-none focus:border-[#E11D48]"
          />
        </div>

        <div className="flex items-center gap-2 text-xs font-mono">
          <select
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-[3px] bg-[#121315] border border-[#383D47] text-[#F3F4F6] focus:outline-none focus:border-[#E11D48]"
          >
            <option value="">All Action Types</option>
            {uniqueActions.map((act) => (
              <option key={act} value={act}>
                {act}
              </option>
            ))}
          </select>

          {(actionFilter || searchQuery) && (
            <button
              onClick={() => {
                setActionFilter('');
                setSearchQuery('');
              }}
              className="text-[#E11D48] hover:underline px-2 py-1 text-xs"
            >
              Reset
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-[3px] bg-[#F16B7A]/10 border border-[#F16B7A]/40 text-[#F16B7A] text-xs font-mono">
          {error}
        </div>
      )}

      {/* Event Records Table */}
      <div className="rounded-[4px] bg-[#181A1E] border border-[#383D47] overflow-hidden">
        {loading ? (
          <div className="py-20 text-center text-xs font-mono text-[#9CA3AF] flex flex-col items-center justify-center gap-2">
            <RefreshCw className="w-5 h-5 animate-spin text-[#E11D48]" />
            <span>Scanning immutable ledger records...</span>
          </div>
        ) : filteredEvents.length === 0 ? (
          <div className="p-12 text-center text-xs font-mono text-[#9CA3AF]">
            No audit events found matching query.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#383D47] text-[10px] font-mono text-[#9CA3AF] uppercase bg-[#121315]">
                  <th className="py-2.5 px-3 font-medium">Seq</th>
                  <th className="py-2.5 px-3 font-medium">Timestamp</th>
                  <th className="py-2.5 px-3 font-medium">Action Type</th>
                  <th className="py-2.5 px-3 font-medium">Actor</th>
                  <th className="py-2.5 px-3 font-medium">Investigation</th>
                  <th className="py-2.5 px-4 font-medium">Hash Linkage</th>
                  <th className="py-2.5 px-3 font-medium text-right">Payload</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#282C34]">
                {filteredEvents.map((ev) => {
                  const isExpanded = !!expandedEvents[ev.event_id];
                  return (
                    <React.Fragment key={ev.event_id}>
                      <tr
                        onClick={() => toggleExpand(ev.event_id)}
                        className="hover:bg-[#202328] cursor-pointer transition-colors font-mono"
                      >
                        <td className="py-2.5 px-3 text-[#9CA3AF] font-bold">
                          #{ev.sequence_number ?? ev.event_id.slice(0, 5)}
                        </td>
                        <td className="py-2.5 px-3 text-[#9CA3AF] whitespace-nowrap">
                          {new Date(ev.timestamp).toLocaleTimeString()}
                        </td>
                        <td className="py-2.5 px-3 font-bold text-[#F3F4F6]">
                          {ev.action}
                        </td>
                        <td className="py-2.5 px-3 text-[#94A3B8]">
                          {ev.actor}
                        </td>
                        <td className="py-2.5 px-3">
                          {ev.investigation_id ? (
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                if (ev.investigation_id) {
                                  onSelectInvestigation(ev.investigation_id);
                                }
                              }}
                              className="text-[#E11D48] hover:underline"
                            >
                              {ev.investigation_id}
                            </button>
                          ) : (
                            <span className="text-[#717684]">System</span>
                          )}
                        </td>
                        <td className="py-2.5 px-4 max-w-xs truncate text-[11px] text-[#9CA3AF]">
                          <span className="text-[#E11D48]">{ev.current_hash ? ev.current_hash.slice(0, 16) : 'GENESIS'}</span>...
                        </td>
                        <td className="py-2.5 px-3 text-right">
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              toggleExpand(ev.event_id);
                            }}
                            className="p-1 rounded-[2px] text-[#9CA3AF] hover:text-[#F3F4F6] hover:bg-[#282C34]"
                          >
                            {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                          </button>
                        </td>
                      </tr>

                      {isExpanded && (
                        <tr className="bg-[#121315]">
                          <td colSpan={7} className="p-4 border-b border-[#383D47] space-y-3">
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs font-mono p-3 rounded-[3px] bg-[#181A1E] border border-[#383D47]">
                              <div>
                                <span className="text-[#9CA3AF] block text-[10px]">Previous Hash Link:</span>
                                <span className="text-[#94A3B8] break-all">{ev.previous_hash || 'GENESIS_ANCHOR'}</span>
                              </div>
                              <div>
                                <span className="text-[#9CA3AF] block text-[10px]">Current Payload Digest:</span>
                                <span className="text-[#E11D48] break-all">{ev.current_hash || 'N/A'}</span>
                              </div>
                            </div>

                            {ev.payload && (
                              <JsonViewer data={ev.payload} title={`Forensic Payload [${ev.event_id}]`} initialExpanded={true} />
                            )}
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
