import React from 'react';
import { Shield, Activity, Terminal, CheckSquare, FileText, PlusCircle, Search, RefreshCw, LogOut, User } from 'lucide-react';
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
  lastRefreshed,
  onRefresh,
  isRefreshing = false,
}) => {
  const { user, logout, hasPermission } = useAuth();

  const isMac = typeof window !== 'undefined' && navigator.platform.toUpperCase().indexOf('MAC') >= 0;

  const roleColor = {
    administrator: 'text-purple-400 bg-purple-500/10 border-purple-500/30',
    security_analyst: 'text-blue-400 bg-blue-500/10 border-blue-500/30',
    security_approver: 'text-amber-400 bg-amber-500/10 border-amber-500/30',
    auditor: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30',
  }[user?.role || 'security_analyst'];

  return (
    <header className="sticky top-0 z-40 w-full border-b border-slate-800 bg-[#0F172A]/90 backdrop-blur-md">
      <div className="flex h-16 items-center justify-between px-6">
        {/* Left Branding */}
        <div className="flex items-center gap-6">
          <div className="flex items-center gap-2.5 cursor-pointer" onClick={() => onSelectTab('dashboard')}>
            <div className="p-2 rounded-lg bg-blue-600/20 border border-blue-500/40 text-blue-400 shadow-sm">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="font-bold tracking-tight text-white text-base">SentinelAI</span>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-blue-500/10 text-blue-400 border border-blue-500/20">
                  SOC 1.0
                </span>
              </div>
              <span className="text-[11px] text-slate-400 font-mono block">Autonomous SecOps Defense</span>
            </div>
          </div>

          {/* Navigation Links */}
          <nav className="hidden md:flex items-center gap-1 font-mono text-xs">
            <button
              onClick={() => onSelectTab('dashboard')}
              className={`flex items-center gap-2 px-3 py-2 rounded-lg font-medium transition-colors ${
                currentTab === 'dashboard'
                  ? 'bg-slate-800 text-white border border-slate-700'
                  : 'text-slate-400 hover:text-white hover:bg-slate-800/50'
              }`}
            >
              <Activity className="w-4 h-4 text-blue-400" />
              Overview
            </button>

            <button
              onClick={() => onSelectTab('pipeline')}
              className={`flex items-center gap-2 px-3 py-2 rounded-lg font-medium transition-colors ${
                currentTab === 'pipeline'
                  ? 'bg-slate-800 text-white border border-slate-700'
                  : 'text-slate-400 hover:text-white hover:bg-slate-800/50'
              }`}
            >
              <Terminal className="w-4 h-4 text-cyan-400" />
              Pipeline
            </button>

            <button
              onClick={() => onSelectTab('approvals')}
              className={`flex items-center gap-2 px-3 py-2 rounded-lg font-medium transition-colors relative ${
                currentTab === 'approvals'
                  ? 'bg-slate-800 text-white border border-slate-700'
                  : 'text-slate-400 hover:text-white hover:bg-slate-800/50'
              }`}
            >
              <CheckSquare className="w-4 h-4 text-amber-400" />
              Approvals
              {pendingApprovalsCount > 0 && (
                <span className="px-1.5 py-0.5 rounded-full text-[10px] font-bold bg-amber-500 text-slate-950 ml-1">
                  {pendingApprovalsCount}
                </span>
              )}
            </button>

            <button
              onClick={() => onSelectTab('audit')}
              className={`flex items-center gap-2 px-3 py-2 rounded-lg font-medium transition-colors ${
                currentTab === 'audit'
                  ? 'bg-slate-800 text-white border border-slate-700'
                  : 'text-slate-400 hover:text-white hover:bg-slate-800/50'
              }`}
            >
              <FileText className="w-4 h-4 text-emerald-400" />
              Audit Log
            </button>
          </nav>
        </div>

        {/* Right Actions & Operator Badge */}
        <div className="flex items-center gap-3">
          {/* Command Palette Trigger */}
          <button
            onClick={onOpenCommandPalette}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg border border-slate-700/80 bg-slate-900/80 hover:bg-slate-800 text-slate-300 hover:text-white text-xs font-mono transition-colors shadow-sm"
            title="Open Command Palette"
          >
            <Search className="w-3.5 h-3.5 text-slate-400" />
            <span className="hidden sm:inline">Search...</span>
            <kbd className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700">
              {isMac ? '⌘K' : 'Ctrl+K'}
            </kbd>
          </button>

          {/* Trigger Investigation */}
          {hasPermission('investigations:create') && (
            <button
              onClick={onOpenTrigger}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow-sm transition-colors"
            >
              <PlusCircle className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Trigger Investigation</span>
            </button>
          )}

          {/* Refresh & Connection Indicator */}
          <div className="hidden lg:flex items-center gap-2 pl-2 border-l border-slate-800 text-[11px] font-mono text-slate-400">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
            </span>
            <span>{lastRefreshed ? lastRefreshed.toLocaleTimeString() : 'Connected'}</span>
            {onRefresh && (
              <button
                onClick={onRefresh}
                disabled={isRefreshing}
                className="p-1 rounded hover:bg-slate-800 text-slate-400 hover:text-white transition-colors disabled:opacity-50"
                title="Refresh all metrics"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin text-blue-400' : ''}`} />
              </button>
            )}
          </div>

          {/* User Profile & Logout */}
          <div className="flex items-center gap-2 pl-2 border-l border-slate-800">
            <div className="hidden sm:flex flex-col items-end text-xs">
              <span className="font-medium text-white flex items-center gap-1">
                <User className="w-3.5 h-3.5 text-slate-400" />
                {user?.username}
              </span>
              <span className={`text-[10px] font-mono px-1.5 rounded border uppercase ${roleColor}`}>
                {user?.role.replace('_', ' ')}
              </span>
            </div>

            <button
              onClick={() => logout()}
              className="p-2 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-slate-800 transition-colors"
              title="Sign Out"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>
    </header>
  );
};

export default Navbar;
