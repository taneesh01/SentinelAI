import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldAlert,
  AlertTriangle,
  Clock,
  CheckCircle2,
  Activity,
  PlayCircle,
  HelpCircle,
  RefreshCw,
  ArrowRight,
  TrendingUp,
  Fingerprint,
  Plus
} from 'lucide-react';
import { api } from '../services/api';
import { SummaryStatsResponse, InvestigationSummary, PendingApprovalItem, AuditVerifyResponse } from '../types/api';
import MetricCard from '../components/MetricCard';
import StatusBadge from '../components/StatusBadge';
import RiskBadge from '../components/RiskBadge';
import ActivityFeed from '../components/ActivityFeed';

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
  const [stats, setStats] = useState<SummaryStatsResponse | null>(null);
  const [recentInvestigations, setRecentInvestigations] = useState<InvestigationSummary[]>([]);
  const [pendingApprovals, setPendingApprovals] = useState<PendingApprovalItem[]>([]);
  const [auditVerify, setAuditVerify] = useState<AuditVerifyResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const loadData = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    try {
      const [statsData, invData, approvalsData, verifyData] = await Promise.all([
        api.getStatsSummary(),
        api.getInvestigations({ limit: 5, offset: 0 }),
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
  }, []);

  useEffect(() => {
    loadData();
    const interval = setInterval(() => loadData(false), 8000);
    return () => clearInterval(interval);
  }, [loadData]);

  if (loading && !stats) {
    return (
      <div className="flex flex-col items-center justify-center py-24 text-slate-400">
        <RefreshCw className="w-8 h-8 animate-spin text-blue-500 mb-3" />
        <p className="text-sm">Connecting to SentinelAI SOC Telemetry...</p>
      </div>
    );
  }

  const criticalHighCount = (stats?.by_risk_level?.critical || 0) + (stats?.by_risk_level?.high || 0);

  return (
    <div className="space-y-6">
      {/* Top Banner & Fast Actions */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-xl font-bold tracking-tight text-white">SOC Command Center</h1>
            {auditVerify && (
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-mono font-medium ${
                  auditVerify.chain_valid
                    ? 'bg-emerald-950/70 border border-emerald-800/80 text-emerald-400'
                    : 'bg-rose-950/70 border border-rose-800/80 text-rose-400'
                }`}
                title={`Chain length: ${auditVerify.total_events} events. Head: ${auditVerify.head_hash.slice(0, 16)}...`}
              >
                <Fingerprint className="w-3.5 h-3.5" />
                {auditVerify.chain_valid ? 'Audit Chain Validated' : 'Audit Chain Compromised'}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Real-time security orchestrator telemetry, human-in-the-loop review, and immutable audit verification.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => loadData(true)}
            disabled={refreshing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800/60 hover:bg-slate-700/60 text-slate-300 text-xs font-medium transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            onClick={onOpenTrigger}
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow-lg shadow-blue-900/30 transition-colors"
          >
            <Plus className="w-4 h-4" />
            New Investigation
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 bg-rose-950/50 border border-rose-800/60 rounded-xl text-xs text-rose-300 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Urgent Approval Callout Banner if any pending */}
      {pendingApprovals.length > 0 && (
        <div className="bg-amber-950/40 border border-amber-600/40 rounded-xl p-4 flex flex-col md:flex-row md:items-center justify-between gap-4 shadow-lg shadow-amber-950/20">
          <div className="flex items-start gap-3">
            <div className="p-2 rounded-lg bg-amber-500/10 border border-amber-500/20 text-amber-400 shrink-0">
              <AlertTriangle className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold text-white">Action Required: Pending Human Approvals</span>
                <span className="px-2 py-0.5 rounded-full bg-amber-500/20 text-amber-300 text-xs font-mono font-bold">
                  {stats?.pending_approvals || pendingApprovals.length}
                </span>
              </div>
              <p className="text-xs text-slate-300 mt-1">
                Remediation actions (containment, isolation, account lockout) have been halted at the policy gate and require authorized human review before execution.
              </p>
            </div>
          </div>
          <button
            onClick={() => onNavigateTab('approvals')}
            className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-bold transition-colors shrink-0 shadow"
          >
            Review Queue
            <ArrowRight className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-6 gap-3">
        <MetricCard
          title="Total Ingested"
          value={stats?.total_investigations ?? 0}
          icon={Activity}
          variant="default"
          subtitle="All recorded incidents"
        />
        <MetricCard
          title="Pending Approval"
          value={stats?.pending_approvals ?? 0}
          icon={Clock}
          variant={stats && stats.pending_approvals > 0 ? 'warning' : 'default'}
          subtitle="Halted at policy gate"
        />
        <MetricCard
          title="Active Executing"
          value={stats?.active_executing ?? 0}
          icon={PlayCircle}
          variant={stats && (stats.active_executing ?? 0) > 0 ? 'info' : 'default'}
          subtitle="In flight (workers)"
        />
        <MetricCard
          title="Terminal Completed"
          value={stats?.by_status?.completed ?? 0}
          icon={CheckCircle2}
          variant="success"
          subtitle="Resolved or closed"
        />
        <MetricCard
          title="Critical / High"
          value={criticalHighCount}
          icon={ShieldAlert}
          variant={criticalHighCount > 0 ? 'danger' : 'default'}
          subtitle="Priority incidents"
        />
        <MetricCard
          title="Indeterminate"
          value={stats?.by_status?.indeterminate ?? 0}
          icon={HelpCircle}
          variant="default"
          subtitle="Awaiting reconciliation"
        />
      </div>

      {/* Analytics & Distribution Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Risk Distribution */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 shadow-sm flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Risk Distribution
              </span>
              <span className="text-xs text-slate-500 font-mono">
                {stats?.total_investigations || 0} incidents
              </span>
            </div>

            <div className="space-y-3">
              {[
                { label: 'Critical', count: stats?.by_risk_level?.critical || 0, bar: 'bg-rose-500', text: 'text-rose-400' },
                { label: 'High', count: stats?.by_risk_level?.high || 0, bar: 'bg-amber-500', text: 'text-amber-400' },
                { label: 'Medium', count: stats?.by_risk_level?.medium || 0, bar: 'bg-blue-500', text: 'text-blue-400' },
                { label: 'Low', count: stats?.by_risk_level?.low || 0, bar: 'bg-slate-500', text: 'text-slate-400' },
              ].map(item => {
                const total = stats?.total_investigations || 1;
                const pct = Math.round((item.count / total) * 100);
                return (
                  <div key={item.label} className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className={`font-medium ${item.text}`}>{item.label}</span>
                      <span className="font-mono text-slate-300">
                        {item.count} <span className="text-slate-500">({pct}%)</span>
                      </span>
                    </div>
                    <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                      <div
                        className={`h-full ${item.bar} transition-all duration-500`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-500">
            <span>Aggregated by Phase 6 correlation model</span>
            <TrendingUp className="w-3.5 h-3.5 text-slate-400" />
          </div>
        </div>

        {/* Status Lifecycle Breakdown */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 shadow-sm flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Investigation Lifecycle
              </span>
              <span className="text-xs text-slate-500 font-mono">Real-time</span>
            </div>

            <div className="space-y-2.5">
              {[
                { label: 'Pending Approval', count: stats?.pending_approvals || 0, dot: 'bg-amber-400' },
                { label: 'Active Executing', count: stats?.active_executing || 0, dot: 'bg-blue-400' },
                { label: 'Completed', count: stats?.by_status?.completed || 0, dot: 'bg-emerald-400' },
                { label: 'Rejected', count: stats?.by_status?.rejected || 0, dot: 'bg-rose-400' },
                { label: 'Failed', count: stats?.by_status?.failed || 0, dot: 'bg-rose-600' },
                { label: 'Indeterminate', count: stats?.by_status?.indeterminate || 0, dot: 'bg-purple-400' },
              ].map(item => (
                <div key={item.label} className="flex items-center justify-between p-2 rounded-lg bg-slate-800/40 border border-slate-800/60">
                  <div className="flex items-center gap-2">
                    <span className={`w-2 h-2 rounded-full ${item.dot}`} />
                    <span className="text-xs text-slate-300 font-medium">{item.label}</span>
                  </div>
                  <span className="text-xs font-mono font-bold text-white">{item.count}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-500">
            <span>Guaranteed by SQLite WAL persistence</span>
            <button
              onClick={() => onNavigateTab('pipeline')}
              className="text-blue-400 hover:text-blue-300 flex items-center gap-1 font-medium"
            >
              View All <ArrowRight className="w-3 h-3" />
            </button>
          </div>
        </div>

        {/* Cryptographic Proof & Integrity */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 shadow-sm flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Cryptographic Integrity
              </span>
              <Fingerprint className="w-4 h-4 text-emerald-400" />
            </div>

            <div className="space-y-3">
              <div className="p-3 rounded-lg bg-slate-800/50 border border-slate-800">
                <div className="text-[11px] text-slate-400 uppercase tracking-wider font-semibold">Audit Ledger Status</div>
                <div className="mt-1 flex items-center gap-2">
                  <span className={`w-2 h-2 rounded-full ${auditVerify?.chain_valid ? 'bg-emerald-400 animate-pulse' : 'bg-rose-400'}`} />
                  <span className="text-xs font-semibold text-white">
                    {auditVerify?.chain_valid ? 'SHA-256 Hash-Chain Verified' : 'Chain Integrity Failure Detected'}
                  </span>
                </div>
                <div className="text-[11px] font-mono text-slate-400 mt-1">
                  {auditVerify ? `${auditVerify.total_events} events sequentially hashed` : 'Verifying chain...'}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-slate-800/50 border border-slate-800">
                <div className="text-[11px] text-slate-400 uppercase tracking-wider font-semibold">Latest Hash Anchor</div>
                <div className="mt-1 font-mono text-[11px] text-slate-300 break-all bg-slate-950/60 p-1.5 rounded border border-slate-800">
                  {auditVerify?.head_hash || '0'.repeat(64)}
                </div>
              </div>
            </div>
          </div>

          <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-500">
            <span>Tamper-evident SQLite triggers</span>
            <button
              onClick={() => onNavigateTab('audit')}
              className="text-emerald-400 hover:text-emerald-300 flex items-center gap-1 font-medium"
            >
              Audit Explorer <ArrowRight className="w-3 h-3" />
            </button>
          </div>
        </div>
      </div>

      {/* Bottom Grid: Recent Investigations & Live Activity Stream */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Recent Investigations (2 columns on lg) */}
        <div className="lg:col-span-2 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-bold text-white tracking-tight">Recent Investigations</h2>
              <p className="text-xs text-slate-400">Latest security incidents under analysis</p>
            </div>
            <button
              onClick={() => onNavigateTab('pipeline')}
              className="text-xs text-blue-400 hover:text-blue-300 font-medium flex items-center gap-1"
            >
              Full Pipeline <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {recentInvestigations.length === 0 ? (
            <div className="p-8 bg-slate-900/40 border border-slate-800 rounded-xl text-center text-slate-500 text-xs">
              No investigations recorded yet. Trigger one to start the orchestrator graph.
            </div>
          ) : (
            <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950/70 border-b border-slate-800 text-slate-400 font-semibold uppercase tracking-wider">
                  <tr>
                    <th className="py-2.5 px-3">Investigation ID</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3">Risk</th>
                    <th className="py-2.5 px-3">Observables</th>
                    <th className="py-2.5 px-3">Started</th>
                    <th className="py-2.5 px-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-medium">
                  {recentInvestigations.map((inv) => (
                    <tr
                      key={inv.investigation_id}
                      onClick={() => onSelectInvestigation(inv.investigation_id)}
                      className="hover:bg-slate-800/40 transition-colors cursor-pointer group"
                    >
                      <td className="py-2.5 px-3 font-mono text-slate-200 group-hover:text-blue-400">
                        {inv.investigation_id.slice(0, 18)}...
                      </td>
                      <td className="py-2.5 px-3">
                        <StatusBadge
                          status={inv.status}
                          hasPendingApproval={inv.has_pending_approval}
                          size="sm"
                        />
                      </td>
                      <td className="py-2.5 px-3">
                        <RiskBadge
                          level={inv.risk_level}
                          score={inv.risk_score}
                          size="sm"
                        />
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-400">
                        {inv.event_type}
                      </td>
                      <td className="py-2.5 px-3 text-slate-400 font-mono text-[11px]">
                        {new Date(inv.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        <span className="text-[11px] text-blue-400 group-hover:underline">
                          Inspect &rarr;
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Live Activity Feed (1 column on lg) */}
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold text-white tracking-tight">Audit Event Stream</h2>
            <span className="text-xs text-slate-500 font-mono">Live Cryptographic Feed</span>
          </div>

          <ActivityFeed
            maxItems={10}
            pollInterval={6000}
            onSelectInvestigation={onSelectInvestigation}
          />
        </div>
      </div>
    </div>
  );
};

export default DashboardOverview;
