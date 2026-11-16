import React, { useState, useEffect, useCallback } from 'react';
import {
  Search,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  Terminal,
  X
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
  const limit = 15;
  const [offset, setOffset] = useState(0);
  const [statusFilter, setStatusFilter] = useState<InvestigationStatus | ''>('');
  const [riskFilter, setRiskFilter] = useState<RiskLevel | ''>('');
  const [searchQuery, setSearchQuery] = useState('');
  const [workspaceMode, setWorkspaceMode] = useState<'live' | 'test' | 'all'>('live');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fetchInvestigations = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);

    try {
      const isTestParam = workspaceMode === 'live' ? false : workspaceMode === 'test' ? true : undefined;
      const includeTestParam = workspaceMode === 'all' ? true : undefined;

      const resp = await api.getInvestigations({
        limit,
        offset,
        status: statusFilter || undefined,
        risk_level: riskFilter || undefined,
        is_test: isTestParam,
        include_test: includeTestParam,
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
  }, [limit, offset, statusFilter, riskFilter, workspaceMode]);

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
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-3 border-b border-[#394339]">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="p-1.5 rounded-[3px] bg-[#263027] text-[#8CB8D8] border border-[#394339]">
              <Terminal className="w-4 h-4 text-[#8CB8D8]" />
            </div>
            <h1 className="text-lg font-bold tracking-tight text-[#E9EFE3] font-sans">
              Investigation Pipeline
            </h1>
            <span className="text-xs font-mono font-semibold px-2 py-0.5 rounded-[2px] bg-[#263027] text-[#A0AA9F] border border-[#394339]">
              {total} Total
            </span>
          </div>
          <p className="text-xs text-[#A0AA9F] mt-1 font-mono">
            Authoritative registry of automated investigations, human-in-the-loop checkpoints, and forensic artifacts.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => fetchInvestigations(true)}
            disabled={refreshing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] bg-[#263027] border border-[#394339] text-[#A0AA9F] hover:text-[#E9EFE3] hover:bg-[#222B23] text-xs font-mono transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-[#C4E36C]' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Filter and Search Toolbar */}
      <div className="p-3 rounded-[4px] bg-[#191F1A] border border-[#394339] flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        {/* Search Input */}
        <div className="relative flex-1 max-w-md">
          <Search className="w-3.5 h-3.5 text-[#A0AA9F] absolute left-3 top-2.5" />
          <input
            type="text"
            placeholder="Search investigation ID or summary..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-8 pr-7 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-xs font-mono text-[#E9EFE3] placeholder-[#6C776B] focus:outline-none focus:border-[#C4E36C]"
          />
          {searchQuery && (
            <button
              onClick={() => setSearchQuery('')}
              className="absolute right-2 top-2 text-[#A0AA9F] hover:text-[#E9EFE3]"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {/* Filter Dropdowns & Workspace Mode */}
        <div className="flex items-center gap-2 flex-wrap text-xs font-mono">
          {/* Workspace Scope Segmented Control */}
          <div className="flex items-center rounded-[3px] bg-[#111512] border border-[#394339] p-0.5 text-xs font-mono">
            <button
              onClick={() => {
                setWorkspaceMode('live');
                setOffset(0);
              }}
              className={`px-2 py-1 rounded-[2px] transition-colors ${
                workspaceMode === 'live'
                  ? 'bg-[#263027] text-[#C4E36C] font-semibold border border-[#C4E36C]/40'
                  : 'text-[#A0AA9F] hover:text-[#E9EFE3]'
              }`}
            >
              Live Operations
            </button>
            <button
              onClick={() => {
                setWorkspaceMode('test');
                setOffset(0);
              }}
              className={`px-2 py-1 rounded-[2px] transition-colors ${
                workspaceMode === 'test'
                  ? 'bg-[#263027] text-[#E9A34A] font-semibold border border-[#E9A34A]/40'
                  : 'text-[#A0AA9F] hover:text-[#E9EFE3]'
              }`}
            >
              Test & Simulation
            </button>
            <button
              onClick={() => {
                setWorkspaceMode('all');
                setOffset(0);
              }}
              className={`px-2 py-1 rounded-[2px] transition-colors ${
                workspaceMode === 'all'
                  ? 'bg-[#263027] text-[#E9EFE3] font-semibold border border-[#394339]'
                  : 'text-[#A0AA9F] hover:text-[#E9EFE3]'
              }`}
            >
              All Data
            </button>
          </div>

          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value as any);
              setOffset(0);
            }}
            className="px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
          >
            <option value="">All Statuses</option>
            <option value="pending_approval">Pending Human Approval</option>
            <option value="completed">Completed</option>
            <option value="inconclusive">Inconclusive</option>
            <option value="rejected">Rejected</option>
            <option value="failed">Failed</option>
            <option value="indeterminate">Indeterminate</option>
          </select>

          <select
            value={riskFilter}
            onChange={(e) => {
              setRiskFilter(e.target.value as any);
              setOffset(0);
            }}
            className="px-2.5 py-1.5 rounded-[3px] bg-[#111512] border border-[#394339] text-[#E9EFE3] focus:outline-none focus:border-[#C4E36C]"
          >
            <option value="">All Risk Levels</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="unassessed">Unassessed</option>
          </select>

          {(statusFilter || riskFilter || searchQuery) && (
            <button
              onClick={() => {
                setStatusFilter('');
                setRiskFilter('');
                setSearchQuery('');
                setOffset(0);
              }}
              className="text-[#C4E36C] hover:underline px-2 py-1 text-xs"
            >
              Reset Filters
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-[3px] bg-[#F06464]/10 border border-[#F06464]/40 text-[#F06464] text-xs font-mono">
          {error}
        </div>
      )}

      {/* Main Table */}
      <div className="rounded-[4px] bg-[#191F1A] border border-[#394339] overflow-hidden">
        {loading ? (
          <div className="py-20 text-center text-xs font-mono text-[#A0AA9F] flex flex-col items-center justify-center gap-2">
            <RefreshCw className="w-5 h-5 animate-spin text-[#C4E36C]" />
            <span>Scanning pipeline registry...</span>
          </div>
        ) : filteredItems.length === 0 ? (
          <div className="p-12 text-center text-xs font-mono text-[#A0AA9F]">
            No investigations match the selected filter criteria.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#394339] text-[10px] font-mono text-[#A0AA9F] uppercase bg-[#111512]">
                  <th className="py-2.5 px-4 font-medium">Investigation ID</th>
                  <th className="py-2.5 px-3 font-medium">Risk Score</th>
                  <th className="py-2.5 px-3 font-medium">Incident Status</th>
                  <th className="py-2.5 px-4 font-medium">Outcome Summary / Specialist Findings</th>
                  <th className="py-2.5 px-3 font-medium">Timestamp</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#252D26]">
                {filteredItems.map((inv) => {
                  const isSelected = selectedInvestigationId === inv.investigation_id;
                  return (
                    <tr
                      key={inv.investigation_id}
                      onClick={() => onSelectInvestigation(inv.investigation_id)}
                      className={`hover:bg-[#222B23] cursor-pointer transition-colors ${
                        isSelected ? 'bg-[#263027] border-l-2 border-[#C4E36C]' : ''
                      }`}
                    >
                      <td className="py-3 px-4 font-mono font-bold text-[#E9EFE3]">
                        <div className="flex items-center gap-1.5">
                          <span>{inv.investigation_id}</span>
                          {inv.is_test && (
                            <span className="px-1.5 py-0.5 rounded-[2px] bg-[#394339] text-[#A0AA9F] text-[10px] font-mono border border-[#4D5A4C]">
                              TEST
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-3">
                        <RiskBadge level={inv.risk_level} score={inv.risk_score} size="sm" />
                      </td>
                      <td className="py-3 px-3">
                        <StatusBadge
                          status={inv.status}
                          hasPendingApproval={inv.status === 'pending_approval'}
                          size="sm"
                        />
                      </td>
                      <td className="py-3 px-4 max-w-md truncate text-[#A0AA9F] font-sans">
                        {inv.outcome_summary || 'Autonomous containment pipeline active.'}
                      </td>
                      <td className="py-3 px-3 font-mono text-[#6C776B] whitespace-nowrap">
                        {new Date(inv.created_at).toLocaleDateString()} {new Date(inv.created_at).toLocaleTimeString()}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectInvestigation(inv.investigation_id);
                          }}
                          className="px-2.5 py-1 rounded-[2px] bg-[#263027] hover:bg-[#394339] text-[#E9EFE3] text-[11px] font-mono transition-colors"
                        >
                          View Details →
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination Toolbar */}
        <div className="px-4 py-3 border-t border-[#394339] bg-[#111512] flex items-center justify-between text-xs font-mono text-[#A0AA9F]">
          <div>
            Showing <span className="font-bold text-[#E9EFE3]">{filteredItems.length}</span> of{' '}
            <span className="font-bold text-[#E9EFE3]">{total}</span> investigations
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => handlePageChange(currentPage - 1)}
              disabled={currentPage <= 1 || loading}
              className="p-1 rounded-[2px] bg-[#263027] border border-[#394339] text-[#E9EFE3] hover:bg-[#222B23] disabled:opacity-40"
              title="Previous Page"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span>
              Page {currentPage} of {totalPages}
            </span>
            <button
              onClick={() => handlePageChange(currentPage + 1)}
              disabled={currentPage >= totalPages || loading}
              className="p-1 rounded-[2px] bg-[#263027] border border-[#394339] text-[#E9EFE3] hover:bg-[#222B23] disabled:opacity-40"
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
