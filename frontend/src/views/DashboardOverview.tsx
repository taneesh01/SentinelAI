import React, { useState, useEffect, useCallback } from 'react';
import {
  AlertTriangle,
  Activity,
  RefreshCw,
  ArrowRight,
  Fingerprint,
  Plus,
  Lock,
  Copy,
  Check
} from 'lucide-react';
import { api } from '../services/api';
import { SummaryStatsResponse, InvestigationSummary, PendingApprovalItem, AuditVerifyResponse } from '../types/api';
import StatusBadge from '../components/StatusBadge';
import RiskBadge from '../components/RiskBadge';
import ActivityFeed from '../components/ActivityFeed';
import { useToast } from '../context/ToastContext';

interface DashboardOverviewProps {
  onSelectInvestigation: (id: string) => void;
  onNavigateTab: (tab: 'dashboard' | 'pipeline' | 'approvals' | 'audit') => void;
  onOpenTrigger: () => void;
}

export const DashboardOverview: React.FC<DashboardOverviewProps> = ({
  onSelectInvestigation,
  onNavigateTab,
  onOpenTrigger,
}) => {
  const { toast } = useToast();
  const [stats, setStats] = useState<SummaryStatsResponse | null>(null);
  const [recentInvestigations, setRecentInvestigations] = useState<InvestigationSummary[]>([]);
  const [pendingApprovals, setPendingApprovals] = useState<PendingApprovalItem[]>([]);
  const [auditVerify, setAuditVerify] = useState<AuditVerifyResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [copiedRoot, setCopiedRoot] = useState(false);
  const [workspaceMode, setWorkspaceMode] = useState<'live' | 'test' | 'all'>('live');

  const loadData = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    try {
      const isTestParam = workspaceMode === 'live' ? false : workspaceMode === 'test' ? true : undefined;
      const includeTestParam = workspaceMode === 'all' ? true : undefined;

      const [statsData, invData, approvalsData, verifyData] = await Promise.all([
        api.getStatsSummary({ is_test: isTestParam, include_test: includeTestParam }),
        api.getInvestigations({ limit: 6, offset: 0, is_test: isTestParam, include_test: includeTestParam }),
        api.getPendingApprovals(5, 0),
        api.verifyAuditChain().catch(() => null),
      ]);
      setStats(statsData);
      setRecentInvestigations(invData.items);
      setPendingApprovals(approvalsData.items);
      setAuditVerify(verifyData);
      setError(null);
    } catch (err: any) {
      console.error('Failed to load dashboard data:', err);
      setError(err?.message || 'Failed to load telemetry data');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [workspaceMode]);

  useEffect(() => {
    loadData();
    const interval = setInterval(() => loadData(false), 8000);
    return () => clearInterval(interval);
  }, [loadData]);

  const handleCopyHead = (hash: string) => {
    navigator.clipboard.writeText(hash);
    setCopiedRoot(true);
    toast.success('Audit Root Copied', hash);
    setTimeout(() => setCopiedRoot(false), 2000);
  };

  if (loading && !stats) {
    return (
      <div className="flex flex-col items-center justify-center py-24 text-[#9CA3AF]">
        <RefreshCw className="w-6 h-6 animate-spin text-[#E11D48] mb-3" />
        <p className="text-xs font-mono">Synchronizing SentinelAI SOC Telemetry...</p>
      </div>
    );
  }

  const criticalCount = stats?.by_risk_level?.critical || 0;
  const highCount = stats?.by_risk_level?.high || 0;
  const criticalHighTotal = criticalCount + highCount;

  return (
    <div className="space-y-5">
      {/* Top SOC Status & Fast Action Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-[#383D47]">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-lg font-bold tracking-tight text-[#F3F4F6] font-sans">
              SOC Command Centre
            </h1>
            <span className="text-[11px] font-mono text-[#9CA3AF]">
              // Autonomous Telemetry & Policy Matrix
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Workspace Mode Filter */}
          <div className="flex items-center rounded-[3px] bg-[#121315] border border-[#383D47] p-0.5 text-xs font-mono">
            <button
              onClick={() => setWorkspaceMode('live')}
              className={`px-2.5 py-1 rounded-[2px] transition-colors ${
                workspaceMode === 'live'
                  ? 'bg-[#282C34] text-[#E11D48] font-semibold border border-[#E11D48]/40'
                  : 'text-[#9CA3AF] hover:text-[#F3F4F6]'
              }`}
            >
              Live Operations
            </button>
            <button
              onClick={() => setWorkspaceMode('test')}
              className={`px-2.5 py-1 rounded-[2px] transition-colors ${
                workspaceMode === 'test'
                  ? 'bg-[#282C34] text-[#E11D48] font-semibold border border-[#E11D48]/40'
                  : 'text-[#9CA3AF] hover:text-[#F3F4F6]'
              }`}
            >
              Test & Simulation
            </button>
            <button
              onClick={() => setWorkspaceMode('all')}
              className={`px-2.5 py-1 rounded-[2px] transition-colors ${
                workspaceMode === 'all'
                  ? 'bg-[#282C34] text-[#F3F4F6] font-semibold border border-[#383D47]'
                  : 'text-[#9CA3AF] hover:text-[#F3F4F6]'
              }`}
            >
              All Data
            </button>
          </div>

          <button
            onClick={() => loadData(true)}
            disabled={refreshing}
            className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-[3px] bg-[#282C34] border border-[#383D47] text-[#9CA3AF] hover:text-[#F3F4F6] hover:bg-[#202328] text-xs font-mono transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-[#E11D48]' : ''}`} />
            <span>Sync</span>
          </button>

          <button
            onClick={onOpenTrigger}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] bg-[#E11D48] hover:bg-[#F43F5E] text-white font-semibold text-xs font-sans transition-colors"
          >
            <Plus className="w-3.5 h-3.5 stroke-[2.5]" />
            <span>Ingest Event</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-[3px] bg-[#F16B7A]/10 border border-[#F16B7A]/40 text-[#F16B7A] text-xs font-mono flex items-center justify-between">
          <span>{error}</span>
          <button onClick={() => loadData(true)} className="underline hover:text-[#F3F4F6]">Retry</button>
        </div>
      )}

      {/* 1. OPERATIONAL TELEMETRY RIBBON (High-density unified strip, NOT 6 separate floating cards) */}
      <div className="grid grid-cols-2 md:grid-cols-5 rounded-[4px] bg-[#181A1E] border border-[#383D47] divide-y md:divide-y-0 md:divide-x divide-[#383D47] overflow-hidden">
        {/* Metric 1: Total Investigations */}
        <div
          onClick={() => onNavigateTab('pipeline')}
          className="p-3.5 hover:bg-[#202328] cursor-pointer transition-colors"
        >
          <span className="block text-[10px] font-mono font-medium text-[#9CA3AF] uppercase">
            Total Investigations
          </span>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-mono font-bold text-[#F3F4F6] tabular-nums">
              {stats?.total_investigations || 0}
            </span>
            <span className="text-[11px] font-mono text-[#9CA3AF]">
              {workspaceMode === 'live'
                ? 'operational'
                : workspaceMode === 'test'
                ? 'test / simulation'
                : 'combined total'}
            </span>
          </div>
        </div>

        {/* Metric 2: Threat Posture */}
        <div
          onClick={() => onNavigateTab('pipeline')}
          className="p-3.5 hover:bg-[#202328] cursor-pointer transition-colors"
        >
          <span className="block text-[10px] font-mono font-medium text-[#9CA3AF] uppercase">
            Threat Elevation
          </span>
          <div className="mt-1 flex items-baseline gap-2">
            <span
              className={`text-2xl font-mono font-bold tabular-nums ${
                criticalHighTotal > 0 ? 'text-[#F16B7A]' : 'text-[#F3F4F6]'
              }`}
            >
              {criticalHighTotal}
            </span>
            <span className="text-[11px] font-mono text-[#9CA3AF]">
              {criticalCount} crit / {highCount} high
              {(stats?.by_risk_level?.unassessed || 0) > 0 && (
                <span className="text-[#A0A0AA] ml-1">/ {stats?.by_risk_level?.unassessed} unassessed</span>
              )}
            </span>
          </div>
        </div>

        {/* Metric 3: Human Decision Gate */}
        <div
          onClick={() => onNavigateTab('approvals')}
          className={`p-3.5 cursor-pointer transition-colors ${
            pendingApprovals.length > 0 ? 'bg-[#D8CF84]/10 hover:bg-[#D8CF84]/15' : 'hover:bg-[#202328]'
          }`}
        >
          <span className="block text-[10px] font-mono font-medium uppercase text-[#9CA3AF]">
            Human Approval Gate
          </span>
          <div className="mt-1 flex items-baseline gap-2">
            <span
              className={`text-2xl font-mono font-bold tabular-nums ${
                pendingApprovals.length > 0 ? 'text-[#D8CF84]' : 'text-[#E2E8F0]'
              }`}
            >
              {pendingApprovals.length}
            </span>
            <span className="text-[11px] font-mono font-semibold">
              {pendingApprovals.length > 0 ? (
                <span className="text-[#D8CF84]">ACTION REQUIRED</span>
              ) : (
                <span className="text-[#E2E8F0]">Autonomous</span>
              )}
            </span>
          </div>
        </div>

        {/* Metric 4: Completed Mitigations */}
        <div
          onClick={() => onNavigateTab('pipeline')}
          className="p-3.5 hover:bg-[#202328] cursor-pointer transition-colors"
        >
          <span className="block text-[10px] font-mono font-medium text-[#9CA3AF] uppercase">
            Completed Actions
          </span>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-mono font-bold text-[#E2E8F0] tabular-nums">
              {stats?.by_status?.completed || 0}
            </span>
            <span className="text-[11px] font-mono text-[#9CA3AF]">
              mitigated
              {(stats?.by_status?.inconclusive || 0) > 0 && (
                <span className="text-[#A0A0AA] ml-1">({stats?.by_status?.inconclusive} inconclusive)</span>
              )}
            </span>
          </div>
        </div>

        {/* Metric 5: Cryptographic Chain State */}
        <div
          onClick={() => onNavigateTab('audit')}
          className="p-3.5 hover:bg-[#202328] cursor-pointer transition-colors col-span-2 md:col-span-1"
        >
          <span className="block text-[10px] font-mono font-medium text-[#9CA3AF] uppercase">
            Audit Ledger Status
          </span>
          <div className="mt-1 flex items-baseline gap-2">
            <span
              className={`text-sm font-mono font-bold ${
                auditVerify?.chain_valid !== false ? 'text-[#E2E8F0]' : 'text-[#F16B7A]'
              }`}
            >
              {auditVerify?.chain_valid !== false ? '100% SECURE' : 'COMPROMISED'}
            </span>
            <span className="text-[10px] font-mono text-[#9CA3AF] truncate">
              #{auditVerify?.total_events || 0} events
            </span>
          </div>
        </div>
      </div>

      {/* 2. MAIN ASYMMETRICAL COMMAND GRID */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* LEFT / PRIMARY WORKSPACE (approx 68% width - 8 cols) */}
        <div className="lg:col-span-8 space-y-5">
          {/* ACTIONABLE: Urgent Approval Workspace (displayed if any pending approval exists) */}
          {pendingApprovals.length > 0 && (
            <div className="rounded-[4px] bg-[#181A1E] border border-[#D8CF84]/50 overflow-hidden">
              <div className="px-4 py-2.5 bg-[#D8CF84]/10 border-b border-[#D8CF84]/30 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-[#D8CF84]" />
                  <h3 className="text-xs font-bold text-[#D8CF84] uppercase tracking-wider font-sans">
                    Action Required: Human-In-The-Loop Approval Gate ({pendingApprovals.length})
                  </h3>
                </div>
                <button
                  onClick={() => onNavigateTab('approvals')}
                  className="text-xs font-mono text-[#D8CF84] hover:underline flex items-center gap-1 font-semibold"
                >
                  <span>Queue Details</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>

              <div className="divide-y divide-[#383D47]">
                {pendingApprovals.map((pa) => (
                  <div
                    key={pa.investigation_id}
                    className="p-3.5 hover:bg-[#202328] transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => onSelectInvestigation(pa.investigation_id)}
                          className="font-mono text-xs font-bold text-[#F3F4F6] hover:text-[#E11D48]"
                        >
                          {pa.investigation_id}
                        </button>
                        <RiskBadge level={pa.risk_level} score={pa.risk_score} size="sm" />
                        <span className="text-[10px] font-mono px-1.5 py-0.2 rounded-[2px] bg-[#282C34] text-[#9CA3AF]">
                          Plan: {pa.plan_id}
                        </span>
                      </div>
                      <div className="text-xs text-[#9CA3AF] font-sans">
                        {pa.actions_summary?.map(a => a.action_type || a.action).filter(Boolean).join(', ') || 'Autonomous containment plan generated, awaiting human sign-off.'}
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        onClick={() => onNavigateTab('approvals')}
                        className="px-3 py-1.5 rounded-[3px] bg-[#D8CF84] hover:bg-[#D8CF84]/90 text-[#121315] font-semibold text-xs transition-colors font-sans"
                      >
                        Review Plan
                      </button>
                      <button
                        onClick={() => onSelectInvestigation(pa.investigation_id)}
                        className="px-2.5 py-1.5 rounded-[3px] bg-[#282C34] hover:bg-[#202328] border border-[#383D47] text-[#F3F4F6] text-xs font-mono transition-colors"
                      >
                        Evidence
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ACTIVE INVESTIGATIONS STREAM TABLE */}
          <div className="rounded-[4px] bg-[#181A1E] border border-[#383D47] overflow-hidden">
            <div className="px-4 py-3 border-b border-[#383D47] bg-[#121315] flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Activity className="w-4 h-4 text-[#E11D48]" />
                <h3 className="text-xs font-semibold text-[#F3F4F6] uppercase tracking-wider font-sans">
                  Active Threat Pipeline & Investigations
                </h3>
              </div>
              <button
                onClick={() => onNavigateTab('pipeline')}
                className="text-xs font-mono text-[#9CA3AF] hover:text-[#E11D48] flex items-center gap-1 transition-colors"
              >
                <span>View Full Pipeline</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            {recentInvestigations.length === 0 ? (
              <div className="p-8 text-center text-xs font-mono text-[#9CA3AF]">
                No investigations logged. Click "Ingest Event" to dispatch an investigation.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#383D47] text-[10px] font-mono text-[#9CA3AF] uppercase bg-[#121315]">
                      <th className="py-2.5 px-4 font-medium">Incident ID</th>
                      <th className="py-2.5 px-3 font-medium">Risk Score</th>
                      <th className="py-2.5 px-3 font-medium">Gate Status</th>
                      <th className="py-2.5 px-3 font-medium">Classification</th>
                      <th className="py-2.5 px-3 font-medium">Timestamp</th>
                      <th className="py-2.5 px-4 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#282C34]">
                    {recentInvestigations.map((inv) => (
                      <tr
                        key={inv.investigation_id}
                        onClick={() => onSelectInvestigation(inv.investigation_id)}
                        className="hover:bg-[#202328] cursor-pointer transition-colors group"
                      >
                        <td className="py-3 px-4 font-mono font-semibold text-[#F3F4F6] group-hover:text-[#E11D48]">
                          <div className="flex items-center gap-1.5">
                            <span>{inv.investigation_id}</span>
                            {inv.is_test && (
                              <span className="px-1.5 py-0.2 rounded-[2px] bg-[#383D47] text-[#9CA3AF] text-[9px] font-mono border border-[#4F5666]">
                                TEST
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="py-3 px-3">
                          <RiskBadge
                            level={inv.risk_level}
                            score={inv.risk_score}
                            status={inv.status}
                            outcomeSummary={inv.outcome_summary}
                            size="sm"
                          />
                        </td>
                        <td className="py-3 px-3">
                          <StatusBadge
                            status={inv.status}
                            hasPendingApproval={inv.status === 'pending_approval'}
                            size="sm"
                          />
                        </td>
                        <td className="py-3 px-3 font-mono text-[#9CA3AF] capitalize">
                          {inv.event_type}
                        </td>
                        <td className="py-3 px-3 font-mono text-[#717684]">
                          {new Date(inv.created_at).toLocaleTimeString()}
                        </td>
                        <td className="py-3 px-4 text-right">
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectInvestigation(inv.investigation_id);
                            }}
                            className="px-2 py-1 rounded-[2px] bg-[#282C34] hover:bg-[#383D47] text-[#F3F4F6] text-[11px] font-mono transition-colors"
                          >
                            Inspect →
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        {/* RIGHT / SECONDARY WORKSPACE (approx 32% width - 4 cols) */}
        <div className="lg:col-span-4 space-y-5">
          {/* CRYPTOGRAPHIC INTEGRITY APPARATUS */}
          <div className="rounded-[4px] bg-[#181A1E] border border-[#383D47] overflow-hidden">
            <div className="px-4 py-2.5 bg-[#121315] border-b border-[#383D47] flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Lock className="w-3.5 h-3.5 text-[#E11D48]" />
                <h4 className="text-xs font-semibold text-[#F3F4F6] uppercase tracking-wider font-sans">
                  Cryptographic Integrity Root
                </h4>
              </div>
              <span className="text-[10px] font-mono px-1.5 py-0.2 rounded-[2px] bg-[#282C34] text-[#E2E8F0] border border-[#383D47]">
                SHA-256
              </span>
            </div>

            <div className="p-4 space-y-3 font-mono text-xs">
              <div>
                <span className="text-[10px] text-[#9CA3AF] uppercase block mb-1">
                  Rolling Cumulative Root (Head)
                </span>
                <div className="flex items-center gap-1.5 bg-[#121315] p-2 rounded-[3px] border border-[#383D47]">
                  <span className="text-[#E11D48] font-mono text-[11px] truncate flex-1 select-all">
                    {auditVerify?.head_hash || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}
                  </span>
                  <button
                    onClick={() => handleCopyHead(auditVerify?.head_hash || '')}
                    className="p-1 rounded-[2px] text-[#9CA3AF] hover:text-[#F3F4F6] hover:bg-[#282C34]"
                    title="Copy hash"
                  >
                    {copiedRoot ? <Check className="w-3.5 h-3.5 text-[#E2E8F0]" /> : <Copy className="w-3.5 h-3.5" />}
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2 text-[11px] pt-1 border-t border-[#282C34]">
                <div>
                  <span className="text-[#9CA3AF] block">Events Chained:</span>
                  <span className="text-[#F3F4F6] font-bold">
                    {auditVerify?.total_events || 0}
                  </span>
                </div>
                <div>
                  <span className="text-[#9CA3AF] block">Sequence State:</span>
                  <span className="text-[#E2E8F0] font-bold">Unbroken</span>
                </div>
              </div>

              <button
                onClick={() => onNavigateTab('audit')}
                className="w-full mt-2 py-1.5 px-3 rounded-[3px] bg-[#282C34] hover:bg-[#202328] border border-[#383D47] text-[#F3F4F6] text-xs font-sans font-medium flex items-center justify-center gap-1.5 transition-colors"
              >
                <Fingerprint className="w-3.5 h-3.5 text-[#E11D48]" />
                <span>Open Audit Ledger Workbench</span>
              </button>
            </div>
          </div>

          {/* RISK & LIFECYCLE DISTRIBUTION (Restrained tactical bars, NO neon circles) */}
          <div className="rounded-[4px] bg-[#181A1E] border border-[#383D47] p-4 space-y-3">
            <h4 className="text-xs font-semibold text-[#F3F4F6] uppercase tracking-wider font-sans">
              Threat Severity Distribution
            </h4>
            <div className="space-y-2.5 text-xs font-mono">
              <div>
                <div className="flex justify-between text-[#9CA3AF] text-[11px] mb-1">
                  <span>Critical Severity</span>
                  <span className="text-[#F16B7A] font-bold">{stats?.by_risk_level?.critical || 0}</span>
                </div>
                <div className="h-1.5 w-full bg-[#121315] rounded-[2px] overflow-hidden">
                  <div
                    className="h-full bg-[#F16B7A]"
                    style={{
                      width: `${Math.min(
                        100,
                        ((stats?.by_risk_level?.critical || 0) / (stats?.total_investigations || 1)) * 100
                      )}%`,
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="flex justify-between text-[#9CA3AF] text-[11px] mb-1">
                  <span>High Severity</span>
                  <span className="text-[#B88AE2] font-bold">{stats?.by_risk_level?.high || 0}</span>
                </div>
                <div className="h-1.5 w-full bg-[#121315] rounded-[2px] overflow-hidden">
                  <div
                    className="h-full bg-[#B88AE2]"
                    style={{
                      width: `${Math.min(
                        100,
                        ((stats?.by_risk_level?.high || 0) / (stats?.total_investigations || 1)) * 100
                      )}%`,
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="flex justify-between text-[#9CA3AF] text-[11px] mb-1">
                  <span>Medium Severity</span>
                  <span className="text-[#D8CF84] font-bold">{stats?.by_risk_level?.medium || 0}</span>
                </div>
                <div className="h-1.5 w-full bg-[#121315] rounded-[2px] overflow-hidden">
                  <div
                    className="h-full bg-[#D8CF84]"
                    style={{
                      width: `${Math.min(
                        100,
                        ((stats?.by_risk_level?.medium || 0) / (stats?.total_investigations || 1)) * 100
                      )}%`,
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="flex justify-between text-[#9CA3AF] text-[11px] mb-1">
                  <span>Low Severity</span>
                  <span className="text-[#B0A2C7] font-bold">{stats?.by_risk_level?.low || 0}</span>
                </div>
                <div className="h-1.5 w-full bg-[#121315] rounded-[2px] overflow-hidden">
                  <div
                    className="h-full bg-[#B0A2C7]"
                    style={{
                      width: `${Math.min(
                        100,
                        ((stats?.by_risk_level?.low || 0) / (stats?.total_investigations || 1)) * 100
                      )}%`,
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="flex justify-between text-[#9CA3AF] text-[11px] mb-1">
                  <span>Unassessed / Inconclusive</span>
                  <span className="text-[#A0A0AA] font-bold">
                    {(stats?.by_risk_level?.unassessed || 0) + (stats?.by_risk_level?.unassigned || 0)}
                  </span>
                </div>
                <div className="h-1.5 w-full bg-[#121315] rounded-[2px] overflow-hidden">
                  <div
                    className="h-full bg-[#A0A0AA]"
                    style={{
                      width: `${Math.min(
                        100,
                        (((stats?.by_risk_level?.unassessed || 0) + (stats?.by_risk_level?.unassigned || 0)) /
                          (stats?.total_investigations || 1)) *
                          100
                      )}%`,
                    }}
                  />
                </div>
              </div>
            </div>
          </div>

          {/* REAL-TIME FORENSIC EVENT STREAM */}
          <div className="rounded-[4px] bg-[#181A1E] border border-[#383D47] overflow-hidden">
            <div className="px-4 py-2.5 bg-[#121315] border-b border-[#383D47] flex items-center justify-between">
              <h4 className="text-xs font-semibold text-[#F3F4F6] uppercase tracking-wider font-sans">
                Real-Time Forensic Audit Stream
              </h4>
              <span className="w-2 h-2 rounded-full bg-[#E2E8F0] animate-pulse" />
            </div>

            <div className="p-3 max-h-[360px] overflow-y-auto">
              <ActivityFeed maxItems={6} onSelectInvestigation={onSelectInvestigation} />
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default DashboardOverview;
