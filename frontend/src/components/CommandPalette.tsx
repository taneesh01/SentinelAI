import React, { useState, useEffect, useRef } from 'react';
import { Search, Activity, ShieldAlert, FileText, CheckSquare, Plus, LogOut, Terminal, X } from 'lucide-react';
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
      icon: <Activity className="w-4 h-4 text-[#E11D48]" />,
      action: () => {
        onNavigate('dashboard');
        onClose();
      },
    },
    {
      id: 'nav-pipeline',
      category: 'Navigation',
      label: 'Go to Investigation Pipeline',
      icon: <Terminal className="w-4 h-4 text-[#94A3B8]" />,
      action: () => {
        onNavigate('pipeline');
        onClose();
      },
    },
    {
      id: 'nav-approvals',
      category: 'Navigation',
      label: 'Go to Pending Human Approvals Queue',
      icon: <CheckSquare className="w-4 h-4 text-[#D8CF84]" />,
      action: () => {
        onNavigate('approvals');
        onClose();
      },
    },
    {
      id: 'nav-audit',
      category: 'Navigation',
      label: 'Go to Cryptographic Audit Ledger',
      icon: <FileText className="w-4 h-4 text-[#94A3B8]" />,
      action: () => {
        onNavigate('audit');
        onClose();
      },
    },
  ];

  const adminActions = [];
  if (triggerFn && hasPermission('investigations:create')) {
    adminActions.push({
      id: 'act-trigger',
      category: 'Actions',
      label: 'Ingest New SecOps Event Observable',
      icon: <Plus className="w-4 h-4 text-[#E11D48]" />,
      action: () => {
        triggerFn();
        onClose();
      },
    });
  }

  adminActions.push({
    id: 'act-logout',
    category: 'Actions',
    label: 'Sign Out / Terminate Console Session',
    icon: <LogOut className="w-4 h-4 text-[#F16B7A]" />,
    action: () => {
      logout();
      onClose();
    },
  });

  const matchingStatic = staticActions.filter(
    (a) =>
      a.label.toLowerCase().includes(query.toLowerCase()) ||
      a.category.toLowerCase().includes(query.toLowerCase())
  );

  const matchingAdmin = adminActions.filter(
    (a) =>
      a.label.toLowerCase().includes(query.toLowerCase()) ||
      a.category.toLowerCase().includes(query.toLowerCase())
  );

  const allItems = [
    ...matchingStatic,
    ...matchingAdmin,
    ...searchInvs.map((inv) => ({
      id: inv.investigation_id,
      category: 'Live Investigations',
      label: `${inv.investigation_id} [${inv.event_type}] - ${inv.status}`,
      icon: <ShieldAlert className="w-4 h-4 text-[#D8CF84]" />,
      action: () => {
        onSelectInvestigation(inv.investigation_id);
        onClose();
      },
    })),
  ];

  // Keyboard navigation
  useEffect(() => {
    if (!isOpen) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        setSelectedIndex((prev) => (prev + 1) % (allItems.length || 1));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setSelectedIndex((prev) => (prev - 1 + (allItems.length || 1)) % (allItems.length || 1));
      } else if (e.key === 'Enter') {
        e.preventDefault();
        if (allItems[selectedIndex]) {
          allItems[selectedIndex].action();
        }
      } else if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, allItems, selectedIndex, onClose]);

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-20 px-4 bg-[#121315]/80 backdrop-blur-sm animate-fade-in">
      <div className="w-full max-w-xl bg-[#181A1E] border border-[#383D47] rounded-[4px] shadow-tac-modal overflow-hidden animate-slide-up">
        {/* Search Input Bar */}
        <div className="flex items-center px-4 py-3 border-b border-[#383D47] bg-[#121315]">
          <Search className="w-4 h-4 text-[#9CA3AF] mr-3 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            placeholder="Type a command or search investigations..."
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
            className="w-full bg-transparent text-[#F3F4F6] placeholder-[#717684] text-xs font-mono focus:outline-none"
          />
          {query && (
            <button
              onClick={() => setQuery('')}
              className="p-1 rounded-[2px] text-[#9CA3AF] hover:text-[#F3F4F6]"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {/* Action Results List */}
        <div className="max-h-80 overflow-y-auto p-2 space-y-1">
          {allItems.length === 0 ? (
            <div className="p-6 text-center text-xs font-mono text-[#9CA3AF]">
              {isSearching ? 'Querying telemetry engine...' : 'No matching commands or investigations.'}
            </div>
          ) : (
            allItems.map((item, idx) => {
              const isSelected = idx === selectedIndex;
              return (
                <div
                  key={item.id}
                  onClick={() => item.action()}
                  onMouseEnter={() => setSelectedIndex(idx)}
                  className={`flex items-center justify-between px-3 py-2 rounded-[3px] text-xs cursor-pointer transition-colors ${
                    isSelected
                      ? 'bg-[#282C34] text-[#F3F4F6] border-l-2 border-[#E11D48]'
                      : 'text-[#9CA3AF] hover:bg-[#202328] hover:text-[#F3F4F6]'
                  }`}
                >
                  <div className="flex items-center gap-2.5 truncate">
                    {item.icon}
                    <span className="truncate font-sans font-medium">{item.label}</span>
                  </div>
                  <span className="text-[10px] font-mono text-[#717684] uppercase shrink-0 ml-2">
                    {item.category}
                  </span>
                </div>
              );
            })
          )}
        </div>

        {/* Footer Keyboard Hints */}
        <div className="px-3.5 py-2 border-t border-[#383D47] bg-[#121315] flex items-center justify-between text-[11px] font-mono text-[#9CA3AF]">
          <div className="flex items-center gap-3">
            <span className="flex items-center gap-1">
              <kbd className="px-1 py-0.2 rounded-[2px] bg-[#282C34] border border-[#383D47] text-[10px] text-[#F3F4F6]">↑↓</kbd>
              Navigate
            </span>
            <span className="flex items-center gap-1">
              <kbd className="px-1 py-0.2 rounded-[2px] bg-[#282C34] border border-[#383D47] text-[10px] text-[#F3F4F6]">↵</kbd>
              Execute
            </span>
          </div>
          <span className="flex items-center gap-1">
            <kbd className="px-1 py-0.2 rounded-[2px] bg-[#282C34] border border-[#383D47] text-[10px] text-[#F3F4F6]">ESC</kbd>
            Dismiss
          </span>
        </div>
      </div>
    </div>
  );
};

export default CommandPalette;
