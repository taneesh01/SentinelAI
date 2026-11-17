import React, { useState, useEffect, useCallback } from 'react';
import { useAuth } from './context/AuthContext';
import LoginView from './views/LoginView';
import Navbar, { NavTab } from './components/Navbar';
import DashboardOverview from './views/DashboardOverview';
import PipelineView from './views/PipelineView';
import ApprovalsView from './views/ApprovalsView';
import AuditView from './views/AuditView';
import InvestigationDrawer from './components/InvestigationDrawer';
import TriggerModal from './components/TriggerModal';
import CommandPalette from './components/CommandPalette';
import { api } from './services/api';

export const AppContent: React.FC = () => {
  const { isAuthenticated, isLoading: authLoading } = useAuth();
  const [currentTab, setCurrentTab] = useState<NavTab>('dashboard');
  const [pendingCount, setPendingCount] = useState(0);

  // Modals & Drawers
  const [selectedInvestigationId, setSelectedInvestigationId] = useState<string | null>(null);
  const [isTriggerOpen, setIsTriggerOpen] = useState(false);
  const [isPaletteOpen, setIsPaletteOpen] = useState(false);

  // Poll pending approvals count for navbar badge
  const updatePendingCount = useCallback(async () => {
    if (!isAuthenticated) return;
    try {
      const stats = await api.getSummaryStats();
      setPendingCount(stats.pending_approvals);
    } catch {
      // Ignore background refresh errors
    }
  }, [isAuthenticated]);

  useEffect(() => {
    if (!isAuthenticated) return;
    updatePendingCount();
    const interval = setInterval(updatePendingCount, 10000);
    return () => clearInterval(interval);
  }, [isAuthenticated, updatePendingCount]);

  // Global hotkey: Cmd+K / Ctrl+K
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setIsPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  if (authLoading) {
    return (
      <div className="min-h-screen bg-[#121315] flex items-center justify-center text-[#9CA3AF]">
        <div className="flex flex-col items-center gap-3">
          <div className="w-6 h-6 border-2 border-[#E11D48] border-t-transparent rounded-full animate-spin" />
          <span className="text-xs font-mono">Authenticating Operator Session...</span>
        </div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return <LoginView />;
  }

  return (
    <div className="min-h-screen bg-[#121315] text-[#F3F4F6] flex flex-col font-sans selection:bg-[#E11D48]/25 selection:text-[#F3F4F6] relative">
      {/* Top SOC Navbar */}
      <Navbar
        currentTab={currentTab}
        onSelectTab={setCurrentTab}
        pendingApprovalsCount={pendingCount}
        onOpenCommandPalette={() => setIsPaletteOpen(true)}
        onOpenTrigger={() => setIsTriggerOpen(true)}
      />

      {/* Main View Area */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-5">
        {currentTab === 'dashboard' && (
          <DashboardOverview
            onSelectInvestigation={setSelectedInvestigationId}
            onNavigateTab={setCurrentTab}
            onOpenTrigger={() => setIsTriggerOpen(true)}
          />
        )}

        {currentTab === 'pipeline' && (
          <PipelineView
            onSelectInvestigation={setSelectedInvestigationId}
            selectedInvestigationId={selectedInvestigationId}
          />
        )}

        {currentTab === 'approvals' && (
          <ApprovalsView onSelectInvestigation={setSelectedInvestigationId} />
        )}

        {currentTab === 'audit' && (
          <AuditView onSelectInvestigation={setSelectedInvestigationId} />
        )}
      </main>

      {/* Deep Investigation Detail Drawer */}
      <InvestigationDrawer
        investigationId={selectedInvestigationId}
        isOpen={!!selectedInvestigationId}
        onClose={() => setSelectedInvestigationId(null)}
      />

      {/* Trigger New Incident Modal */}
      <TriggerModal
        isOpen={isTriggerOpen}
        onClose={() => setIsTriggerOpen(false)}
        onSuccess={(newId) => {
          setSelectedInvestigationId(newId);
          updatePendingCount();
        }}
      />

      {/* Quick Command Palette */}
      <CommandPalette
        isOpen={isPaletteOpen}
        onClose={() => setIsPaletteOpen(false)}
        onNavigate={setCurrentTab}
        onSelectInvestigation={setSelectedInvestigationId}
        onOpenTrigger={() => setIsTriggerOpen(true)}
      />
    </div>
  );
};

export const App: React.FC = () => {
  return <AppContent />;
};

export default App;
