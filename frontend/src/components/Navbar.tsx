import React from 'react';
import { Shield, Activity, Terminal, CheckSquare, FileText, Plus, Search, LogOut } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export type NavTab = 'dashboard' | 'pipeline' | 'approvals' | 'audit';

interface NavbarProps {
  currentTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  onOpenCommandPalette: () => void;
  onOpenTrigger: () => void;
  pendingApprovalsCount?: number;
  lastRefreshed?: Date | null;
  onRefresh?: () => void;
  isRefreshing?: boolean;
}

export const Navbar: React.FC<NavbarProps> = ({
  currentTab,
  onSelectTab,
  onOpenCommandPalette,
  onOpenTrigger,
  pendingApprovalsCount = 0,
}) => {
  const { user, logout, hasPermission } = useAuth();
  const isMac = typeof window !== 'undefined' && navigator.platform?.toUpperCase().indexOf('MAC') >= 0;

  const roleBadgeStyle = {
    administrator: 'text-[#F3F4F6] bg-[#282C34] border-[#383D47]',
    security_analyst: 'text-[#94A3B8] bg-[#282C34] border-[#383D47]',
    security_approver: 'text-[#D8CF84] bg-[#282C34] border-[#D8CF84]/40',
    auditor: 'text-[#E2E8F0] bg-[#282C34] border-[#E2E8F0]/40',
  }[user?.role || 'security_analyst'] || 'text-[#9CA3AF] bg-[#282C34] border-[#383D47]';

  return (
    <header className="sticky top-0 z-40 w-full border-b border-[#383D47] bg-[#181A1E]">
      <div className="flex h-14 items-center justify-between px-4 sm:px-6">
        {/* Left: Tactical Brand Identity */}
        <div className="flex items-center gap-6">
          <div
            className="flex items-center gap-2.5 cursor-pointer group select-none"
            onClick={() => onSelectTab('dashboard')}
          >
            <div className="p-1.5 rounded-[3px] bg-[#121315] border border-[#383D47] text-[#E11D48] flex items-center justify-center">
              <Shield className="w-4 h-4 text-[#E11D48]" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="font-extrabold tracking-tight text-[#F3F4F6] text-sm font-sans">SentinelAI</span>
                <span className="text-[10px] font-mono font-semibold px-1.5 py-0.2 rounded-[2px] bg-[#282C34] text-[#E11D48] border border-[#383D47]">
                  SOC 1.0
                </span>
              </div>
            </div>
          </div>

          {/* Centralized Tactical Navigation Tabs */}
          <nav className="hidden md:flex items-center gap-1 font-sans text-xs">
            <button
              onClick={() => onSelectTab('dashboard')}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-[3px] font-medium transition-colors ${
                currentTab === 'dashboard'
                  ? 'bg-[#282C34] text-[#F3F4F6] border border-[#383D47]'
                  : 'text-[#9CA3AF] hover:text-[#F3F4F6] hover:bg-[#202328]'
              }`}
            >
              <Activity className="w-3.5 h-3.5 text-[#E11D48]" />
              Overview
            </button>

            <button
              onClick={() => onSelectTab('pipeline')}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-[3px] font-medium transition-colors ${
                currentTab === 'pipeline'
                  ? 'bg-[#282C34] text-[#F3F4F6] border border-[#383D47]'
                  : 'text-[#9CA3AF] hover:text-[#F3F4F6] hover:bg-[#202328]'
              }`}
            >
              <Terminal className="w-3.5 h-3.5 text-[#94A3B8]" />
              Pipeline
            </button>

            <button
              onClick={() => onSelectTab('approvals')}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-[3px] font-medium transition-colors relative ${
                currentTab === 'approvals'
                  ? 'bg-[#282C34] text-[#F3F4F6] border border-[#383D47]'
                  : 'text-[#9CA3AF] hover:text-[#F3F4F6] hover:bg-[#202328]'
              }`}
            >
              <CheckSquare className="w-3.5 h-3.5 text-[#D8CF84]" />
              Approvals
              {pendingApprovalsCount > 0 && (
                <span className="px-1.5 py-0.2 rounded-[2px] text-[10px] font-mono font-bold bg-[#D8CF84] text-[#121315] ml-1">
                  {pendingApprovalsCount}
                </span>
              )}
            </button>

            <button
              onClick={() => onSelectTab('audit')}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-[3px] font-medium transition-colors ${
                currentTab === 'audit'
                  ? 'bg-[#282C34] text-[#F3F4F6] border border-[#383D47]'
                  : 'text-[#9CA3AF] hover:text-[#F3F4F6] hover:bg-[#202328]'
              }`}
            >
              <FileText className="w-3.5 h-3.5 text-[#94A3B8]" />
              Audit Log
            </button>
          </nav>
        </div>

        {/* Right: SOC Command Actions */}
        <div className="flex items-center gap-3">
          {/* Connection Status Ticker */}
          <div className="hidden lg:flex items-center gap-2 px-2 py-1 rounded-[2px] bg-[#121315] border border-[#383D47] text-[11px] font-mono text-[#9CA3AF]">
            <span className="w-2 h-2 rounded-full bg-[#E2E8F0] animate-pulse"></span>
            <span>SEC-OPS ONLINE</span>
          </div>

          {/* Command Palette Trigger */}
          <button
            onClick={onOpenCommandPalette}
            className="flex items-center gap-2 px-2.5 py-1.5 rounded-[3px] bg-[#121315] border border-[#383D47] text-[#9CA3AF] hover:text-[#F3F4F6] hover:border-[#94A3B8] transition-colors text-xs font-mono"
            title="Open Command Palette"
          >
            <Search className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">Actions</span>
            <kbd className="px-1 py-0.2 rounded-[2px] bg-[#282C34] border border-[#383D47] text-[10px]">
              {isMac ? '⌘K' : 'Ctrl+K'}
            </kbd>
          </button>

          {/* Ingest Investigation Action */}
          {hasPermission('investigations:create') && (
            <button
              onClick={onOpenTrigger}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] bg-[#E11D48] hover:bg-[#F43F5E] text-white font-semibold text-xs transition-colors"
            >
              <Plus className="w-3.5 h-3.5 stroke-[2.5]" />
              <span>Ingest Event</span>
            </button>
          )}

          {/* User Profile & Logout */}
          <div className="flex items-center gap-2 pl-2 border-l border-[#383D47]">
            <div className={`hidden sm:flex items-center gap-1.5 px-2 py-0.5 rounded-[2px] text-[11px] font-mono border ${roleBadgeStyle}`}>
              <span className="font-semibold">{user?.username}</span>
              <span className="opacity-50">/</span>
              <span className="uppercase text-[10px]">{user?.role?.replace('_', ' ')}</span>
            </div>

            <button
              onClick={logout}
              className="p-1.5 rounded-[2px] text-[#9CA3AF] hover:text-[#F16B7A] hover:bg-[#282C34] transition-colors"
              title="Logout from console"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </header>
  );
};

export default Navbar;
