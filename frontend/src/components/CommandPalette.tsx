import React, { useState, useEffect, useRef } from 'react';
import { Search, Activity, ShieldAlert, FileText, CheckSquare, PlusCircle, LogOut, Terminal, X } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { api } from '../services/api';
import { InvestigationSummary } from '../types/api';

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  onNavigate: (view: 'dashboard' | 'pipeline' | 'approvals' | 'audit') => void;
  onSelectInvestigation: (id: string) => void;
  onOpenTrigger?: () => void;
  onOpenTriggerModal?: () => void;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  isOpen,
  onClose,
  onNavigate,
  onSelectInvestigation,
  onOpenTrigger,
  onOpenTriggerModal,
}) => {
  const triggerFn = onOpenTrigger || onOpenTriggerModal;
  const { logout, hasPermission } = useAuth();
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [searchInvs, setSearchInvs] = useState<InvestigationSummary[]>([]);
  const [isSearching, setIsSearching] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  // Focus input on open
  useEffect(() => {
    if (isOpen) {
      setQuery('');
      setSelectedIndex(0);
      setTimeout(() => inputRef.current?.focus(), 50);
    }
  }, [isOpen]);

  // Debounced search for investigations when query has content
  useEffect(() => {
    if (!isOpen || !query.trim()) {
      setSearchInvs([]);
      setIsSearching(false);
      return;
    }

    const timer = setTimeout(async () => {
      setIsSearching(true);
      try {
        const resp = await api.getInvestigations({ limit: 5 });
        const filtered = resp.items.filter(
          (inv) =>
            inv.investigation_id.toLowerCase().includes(query.toLowerCase()) ||
            inv.event_type.toLowerCase().includes(query.toLowerCase()) ||
            inv.status.toLowerCase().includes(query.toLowerCase())
        );
        setSearchInvs(filtered);
      } catch {
        setSearchInvs([]);
      } finally {
        setIsSearching(false);
      }
    }, 200);

    return () => clearTimeout(timer);
  }, [query, isOpen]);

  // Static navigation actions
  const staticActions = [
    {
      id: 'nav-overview',
      category: 'Navigation',
      label: 'Go to SOC Dashboard Overview',
      icon: <Activity className="w-4 h-4 text-blue-400" />,
      action: () => {
        onNavigate('dashboard');
        onClose();
      },
    },
    {
      id: 'nav-pipeline',
      category: 'Navigation',
      label: 'Go to Investigation Pipeline',
      icon: <Terminal className="w-4 h-4 text-cyan-400" />,
      action: () => {
        onNavigate('pipeline');
        onClose();
      },
    },
    {
      id: 'nav-approvals',
      category: 'Navigation',
      label: 'Go to Pending Human Approvals Queue',
      icon: <CheckSquare className="w-4 h-4 text-amber-400" />,
      action: () => {
        onNavigate('approvals');
        onClose();
      },
    },
    {
      id: 'nav-audit',
      category: 'Navigation',
      label: 'Go to Cryptographic Audit Trail & Verifier',
      icon: <FileText className="w-4 h-4 text-emerald-400" />,
      action: () => {
        onNavigate('audit');
        onClose();
      },
    },
  ];

  if (hasPermission('investigations:create')) {
    staticActions.push({
      id: 'action-trigger',
      category: 'Actions',
      label: 'Trigger New Security Investigation...',
      icon: <PlusCircle className="w-4 h-4 text-blue-400" />,
      action: () => {
        onClose();
        if (triggerFn) triggerFn();
      },
    });
  }

  staticActions.push({
    id: 'action-logout',
    category: 'System',
    label: 'Sign Out (Revoke Active Session)',
    icon: <LogOut className="w-4 h-4 text-rose-400" />,
    action: () => {
      onClose();
      logout();
    },
  });

  // Filter static actions based on query
  const filteredActions = staticActions.filter((a) =>
    a.label.toLowerCase().includes(query.toLowerCase())
  );

  // Combine items for keyboard navigation: static actions + investigation results
  const allItems = [
    ...filteredActions.map((a) => ({ type: 'action' as const, data: a })),
    ...searchInvs.map((inv) => ({ type: 'inv' as const, data: inv })),
  ];

  // Keyboard navigation inside palette
  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex((prev) => (allItems.length > 0 ? (prev + 1) % allItems.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex((prev) =>
        allItems.length > 0 ? (prev - 1 + allItems.length) % allItems.length : 0
      );
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const selected = allItems[selectedIndex];
      if (selected) {
        if (selected.type === 'action') {
          selected.data.action();
        } else {
          onSelectInvestigation(selected.data.investigation_id);
          onClose();
        }
      }
    }
  };

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-20 px-4 bg-slate-950/80 backdrop-blur-sm animate-fadeIn"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl bg-soc-surface border border-slate-700 rounded-xl shadow-2xl overflow-hidden text-slate-200"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
      >
        {/* Search Input Bar */}
        <div className="flex items-center px-4 py-3 border-b border-slate-700 bg-slate-900/50">
          <Search className="w-5 h-5 text-slate-400 mr-3 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            placeholder="Type a command or search investigations (Cmd+K)..."
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
            className="w-full bg-transparent text-sm text-white placeholder-slate-400 focus:outline-none"
          />
          <button
            onClick={onClose}
            className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 focus:outline-none"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Results List */}
        <div className="max-h-96 overflow-y-auto p-2 space-y-1">
          {allItems.length === 0 ? (
            <div className="py-8 text-center text-sm text-slate-400">
              {isSearching ? 'Searching investigations...' : 'No matching commands or investigations found.'}
            </div>
          ) : (
            allItems.map((item, idx) => {
              const isSelected = idx === selectedIndex;
              if (item.type === 'action') {
                const action = item.data;
                return (
                  <div
                    key={action.id}
                    onClick={() => action.action()}
                    onMouseEnter={() => setSelectedIndex(idx)}
                    className={`flex items-center justify-between px-3 py-2.5 rounded-lg text-sm cursor-pointer transition-colors ${
                      isSelected ? 'bg-blue-600 text-white' : 'text-slate-300 hover:bg-slate-800'
                    }`}
                  >
                    <div className="flex items-center gap-3">
                      {action.icon}
                      <span className="font-medium">{action.label}</span>
                    </div>
                    <span className={`text-[11px] uppercase tracking-wider font-mono px-1.5 py-0.5 rounded ${
                      isSelected ? 'bg-blue-700 text-blue-100' : 'bg-slate-800 text-slate-400'
                    }`}>
                      {action.category}
                    </span>
                  </div>
                );
              } else {
                const inv = item.data;
                return (
                  <div
                    key={inv.investigation_id}
                    onClick={() => {
                      onSelectInvestigation(inv.investigation_id);
                      onClose();
                    }}
                    onMouseEnter={() => setSelectedIndex(idx)}
                    className={`flex items-center justify-between px-3 py-2.5 rounded-lg text-sm cursor-pointer transition-colors ${
                      isSelected ? 'bg-blue-600 text-white' : 'text-slate-300 hover:bg-slate-800'
                    }`}
                  >
                    <div className="flex items-center gap-3">
                      <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0" />
                      <div>
                        <div className="font-mono text-xs font-semibold">{inv.investigation_id}</div>
                        <div className="text-[11px] text-slate-400 opacity-90">
                          {inv.event_type} • {inv.risk_level || 'unassigned'}
                        </div>
                      </div>
                    </div>
                    <span className="text-xs font-mono">{inv.status}</span>
                  </div>
                );
              }
            })
          )}
        </div>

        {/* Footer Shortcut Hints */}
        <div className="px-4 py-2 border-t border-slate-800 bg-slate-900/80 text-[11px] text-slate-400 flex items-center justify-between font-mono">
          <div className="flex items-center gap-3">
            <span>↑↓ Navigate</span>
            <span>↵ Select</span>
            <span>Esc Close</span>
          </div>
          <span className="text-slate-400">SentinelAI SOC 1.0</span>
        </div>
      </div>
    </div>
  );
};

export default CommandPalette;
