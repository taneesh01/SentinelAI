import React, { useState, useEffect, useCallback } from 'react';
import {
  Search,
  Filter,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  Shield,
  FileText,
  AlertCircle
} from 'lucide-react';
import { api } from '../services/api';
import { InvestigationSummary, InvestigationStatus, RiskLevel } from '../types/api';
import StatusBadge from '../components/StatusBadge';
import RiskBadge from '../components/RiskBadge';

interface PipelineViewProps {
  onSelectInvestigation: (id: string) => void;
  selectedInvestigationId?: string | null;
}

export const PipelineView: React.FC<PipelineViewProps> = ({
  onSelectInvestigation,
  selectedInvestigationId,
}) => {
  const [items, setItems] = useState<InvestigationSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [limit, setLimit] = useState(15);
  const [offset, setOffset] = useState(0);
  const [statusFilter, setStatusFilter] = useState<InvestigationStatus | ''>('');
  const [riskFilter, setRiskFilter] = useState<RiskLevel | ''>('');
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fetchInvestigations = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);

    try {
      const resp = await api.getInvestigations({
        limit,
        offset,
        status: statusFilter || undefined,
        risk_level: riskFilter || undefined,
      });
      setItems(resp.items);
      setTotal(resp.total);
      setError(null);
    } catch (err: any) {
      console.error('Failed to fetch investigations:', err);
      setError(err?.message || 'Failed to retrieve investigation pipeline records');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [limit, offset, statusFilter, riskFilter]);

  useEffect(() => {
    fetchInvestigations();
  }, [fetchInvestigations]);

  // Client-side search filtering by ID or text
  const filteredItems = items.filter((inv) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      inv.investigation_id.toLowerCase().includes(q) ||
      (inv.outcome_summary && inv.outcome_summary.toLowerCase().includes(q))
    );
  });

  const totalPages = Math.ceil(total / limit) || 1;
  const currentPage = Math.floor(offset / limit) + 1;

  const handlePageChange = (newPage: number) => {
    if (newPage < 1 || newPage > totalPages) return;
    setOffset((newPage - 1) * limit);
  };

  return (
    <div className="space-y-4">
      {/* Header & Controls */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-800">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
            <Shield className="w-5 h-5 text-blue-500" />
            Investigation Pipeline
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Authoritative registry of automated investigations, human-in-the-loop checkpoints, and forensic artifacts.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => fetchInvestigations(true)}
            disabled={refreshing || loading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800/60 hover:bg-slate-700/60 text-slate-300 text-xs font-medium transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 bg-rose-950/50 border border-rose-800/60 rounded-xl text-xs text-rose-300 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Filter and Search Bar */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-3 flex flex-col md:flex-row gap-3 items-stretch md:items-center justify-between">
        <div className="flex-1 relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by Investigation ID or summary..."
            className="w-full pl-9 pr-3 py-1.5 bg-slate-950/80 border border-slate-800 rounded-lg text-xs text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5 bg-slate-950/80 border border-slate-800 px-2.5 py-1 rounded-lg">
            <Filter className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as any);
                setOffset(0);
              }}
              className="bg-transparent text-xs text-slate-300 focus:outline-none cursor-pointer"
            >
              <option value="" className="bg-slate-900">All Statuses</option>
              <option value="pending_approval" className="bg-slate-900">Pending Approval</option>
              <option value="completed" className="bg-slate-900">Completed</option>
              <option value="rejected" className="bg-slate-900">Rejected</option>
              <option value="failed" className="bg-slate-900">Failed</option>
              <option value="indeterminate" className="bg-slate-900">Indeterminate</option>
            </select>
          </div>

          <div className="flex items-center gap-1.5 bg-slate-950/80 border border-slate-800 px-2.5 py-1 rounded-lg">
            <Shield className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={riskFilter}
              onChange={(e) => {
                setRiskFilter(e.target.value as any);
                setOffset(0);
              }}
              className="bg-transparent text-xs text-slate-300 focus:outline-none cursor-pointer"
            >
              <option value="" className="bg-slate-900">All Risk Levels</option>
              <option value="critical" className="bg-slate-900">Critical</option>
              <option value="high" className="bg-slate-900">High</option>
              <option value="medium" className="bg-slate-900">Medium</option>
              <option value="low" className="bg-slate-900">Low</option>
            </select>
          </div>

          <select
            value={limit}
            onChange={(e) => {
              setLimit(Number(e.target.value));
              setOffset(0);
            }}
            className="bg-slate-950/80 border border-slate-800 text-xs text-slate-300 rounded-lg px-2.5 py-1.5 focus:outline-none cursor-pointer"
          >
            <option value="10" className="bg-slate-900">10 per page</option>
            <option value="15" className="bg-slate-900">15 per page</option>
            <option value="25" className="bg-slate-900">25 per page</option>
            <option value="50" className="bg-slate-900">50 per page</option>
          </select>
        </div>
      </div>

      {/* Main Table */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        {loading && items.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-16 text-slate-400">
            <RefreshCw className="w-6 h-6 animate-spin text-blue-500 mb-2" />
            <p className="text-xs">Loading investigation pipeline...</p>
          </div>
        ) : filteredItems.length === 0 ? (
          <div className="py-16 text-center text-slate-500 text-xs">
            No investigations match the selected filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/70 border-b border-slate-800 text-slate-400 font-semibold uppercase tracking-wider">
                <tr>
                  <th className="py-3 px-3.5">Investigation ID</th>
                  <th className="py-3 px-3.5">Status & Phase</th>
                  <th className="py-3 px-3.5">Risk Level</th>
                  <th className="py-3 px-3.5">Observables</th>
                  <th className="py-3 px-3.5">Created At</th>
                  <th className="py-3 px-3.5">Completed At</th>
                  <th className="py-3 px-3.5 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {filteredItems.map((inv) => {
                  const isSelected = selectedInvestigationId === inv.investigation_id;
                  return (
                    <tr
                      key={inv.investigation_id}
                      onClick={() => onSelectInvestigation(inv.investigation_id)}
                      className={`hover:bg-slate-800/40 transition-colors cursor-pointer group ${
                        isSelected ? 'bg-blue-950/30 border-l-2 border-blue-500' : ''
                      }`}
                    >
                      <td className="py-3 px-3.5 font-mono font-medium text-slate-200 group-hover:text-blue-400">
                        <div className="flex items-center gap-2">
                          <FileText className="w-3.5 h-3.5 text-slate-500 group-hover:text-blue-400" />
                          <span>{inv.investigation_id}</span>
                        </div>
                      </td>
                      <td className="py-3 px-3.5">
                        <StatusBadge
                          status={inv.status}
                          hasPendingApproval={inv.has_pending_approval}
                          size="sm"
                        />
                      </td>
                      <td className="py-3 px-3.5">
                        <RiskBadge
                          level={inv.risk_level}
                          score={inv.risk_score}
                          size="sm"
                        />
                      </td>
                      <td className="py-3 px-3.5 font-mono text-slate-400">
                        {inv.event_type}
                      </td>
                      <td className="py-3 px-3.5 text-slate-400 font-mono text-[11px]">
                        {new Date(inv.created_at).toLocaleString([], {
                          month: 'short',
                          day: 'numeric',
                          hour: '2-digit',
                          minute: '2-digit',
                          second: '2-digit',
                        })}
                      </td>
                      <td className="py-3 px-3.5 text-slate-400 font-mono text-[11px]">
                        {inv.completed_at ? (
                          new Date(inv.completed_at).toLocaleString([], {
                            month: 'short',
                            day: 'numeric',
                            hour: '2-digit',
                            minute: '2-digit',
                            second: '2-digit',
                          })
                        ) : (
                          <span className="text-slate-600">—</span>
                        )}
                      </td>
                      <td className="py-3 px-3.5 text-right">
                        <span className="text-[11px] text-blue-400 font-medium group-hover:underline">
                          View &rarr;
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination Bar */}
        <div className="p-3 bg-slate-950/70 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
          <div>
            Showing <span className="font-mono text-white">{total > 0 ? offset + 1 : 0}</span> to{' '}
            <span className="font-mono text-white">{Math.min(offset + limit, total)}</span> of{' '}
            <span className="font-mono text-white">{total}</span> investigations
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => handlePageChange(currentPage - 1)}
              disabled={currentPage <= 1 || loading}
              className="p-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed text-white"
              title="Previous Page"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="font-mono text-xs">
              Page <span className="text-white font-bold">{currentPage}</span> of {totalPages}
            </span>
            <button
              onClick={() => handlePageChange(currentPage + 1)}
              disabled={currentPage >= totalPages || loading}
              className="p-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed text-white"
              title="Next Page"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default PipelineView;
