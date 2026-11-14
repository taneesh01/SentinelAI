import React, { useState } from 'react';
import { Shield, Lock, User, AlertCircle, ArrowRight, CheckCircle2 } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export const LoginView: React.FC = () => {
  const { login } = useAuth();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setIsSubmitting(true);

    try {
      await login(username, password);
    } catch (err: any) {
      setError(err.message || 'Authentication failed. Please verify your credentials.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const setCredentials = (user: string, pass: string) => {
    setUsername(user);
    setPassword(pass);
    setError(null);
  };

  return (
    <div className="min-h-screen w-full flex items-center justify-center p-4 bg-[#0F172A] text-slate-100 antialiased selection:bg-blue-600 selection:text-white">
      {/* Cyber Grid Background Effect */}
      <div className="absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-40 pointer-events-none"></div>

      <div className="w-full max-w-md relative z-10">
        <div className="bg-[#1E293B] border border-slate-700/80 rounded-2xl shadow-2xl p-8 backdrop-blur-sm">
          {/* Logo & Header */}
          <div className="flex flex-col items-center text-center mb-8">
            <div className="p-3 rounded-xl bg-blue-600/15 border border-blue-500/40 text-blue-400 mb-3 shadow-lg shadow-blue-500/10">
              <Shield className="w-8 h-8" />
            </div>
            <h1 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
              SentinelAI
              <span className="text-xs font-mono font-medium px-2 py-0.5 rounded bg-blue-500/10 text-blue-400 border border-blue-500/30">
                SOC 1.0
              </span>
            </h1>
            <p className="text-xs text-slate-400 mt-1">Autonomous SecOps Investigation & Response Console</p>
          </div>

          {/* Error Banner */}
          {error && (
            <div className="mb-6 p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-400 text-xs font-mono flex items-start gap-2.5">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {/* Form */}
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="usernameInput" className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5 font-mono">
                Operator Username
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                <input
                  id="usernameInput"
                  type="text"
                  required
                  placeholder="admin, analyst, approver, auditor"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  disabled={isSubmitting}
                  className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-blue-500 font-mono transition-colors"
                />
              </div>
            </div>

            <div>
              <label htmlFor="passwordInput" className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5 font-mono">
                Operator Secret / Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                <input
                  id="passwordInput"
                  type="password"
                  required
                  placeholder="••••••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  disabled={isSubmitting}
                  className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-blue-500 font-mono transition-colors"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={isSubmitting}
              className="w-full py-2.5 px-4 mt-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow-lg shadow-blue-600/20 flex items-center justify-center gap-2 transition-all disabled:opacity-50"
            >
              <span>{isSubmitting ? 'Authenticating with PBKDF2...' : 'Authenticate to SecOps Console'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>

          {/* Quick RBAC Role Presets for Testing & Demonstration */}
          <div className="mt-8 pt-6 border-t border-slate-700/60">
            <span className="text-[11px] font-mono text-slate-400 block mb-2 font-medium uppercase tracking-wider">
              Quick Role Switch (Demo Credentials):
            </span>
            <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
              <button
                type="button"
                onClick={() => setCredentials('admin', 'admin-password-123')}
                className="p-2 rounded bg-slate-900/60 hover:bg-slate-800 border border-slate-700/80 text-left transition-colors text-slate-300"
              >
                <span className="text-purple-400 font-bold block">admin</span>
                <span className="text-slate-500 text-[10px]">Full Control Plane</span>
              </button>
              <button
                type="button"
                onClick={() => setCredentials('approver', 'approver-secret')}
                className="p-2 rounded bg-slate-900/60 hover:bg-slate-800 border border-slate-700/80 text-left transition-colors text-slate-300"
              >
                <span className="text-amber-400 font-bold block">approver</span>
                <span className="text-slate-500 text-[10px]">Decision Authority</span>
              </button>
              <button
                type="button"
                onClick={() => setCredentials('analyst', 'analyst-secret')}
                className="p-2 rounded bg-slate-900/60 hover:bg-slate-800 border border-slate-700/80 text-left transition-colors text-slate-300"
              >
                <span className="text-blue-400 font-bold block">analyst</span>
                <span className="text-slate-500 text-[10px]">Trigger & Triage</span>
              </button>
              <button
                type="button"
                onClick={() => setCredentials('auditor', 'auditor-secret')}
                className="p-2 rounded bg-slate-900/60 hover:bg-slate-800 border border-slate-700/80 text-left transition-colors text-slate-300"
              >
                <span className="text-emerald-400 font-bold block">auditor</span>
                <span className="text-slate-500 text-[10px]">Read-Only Audit</span>
              </button>
            </div>
          </div>
        </div>

        {/* Security Statement Footer */}
        <div className="mt-6 text-center text-xs text-slate-500 font-mono flex items-center justify-center gap-1.5">
          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />
          <span>PBKDF2-HMAC-SHA256 • NIST SP 800-63B-4 • Token Bound</span>
        </div>
      </div>
    </div>
  );
};

export default LoginView;
