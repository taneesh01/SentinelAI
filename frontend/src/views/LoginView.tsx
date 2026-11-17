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
    <div className="min-h-screen w-full flex items-center justify-center p-4 bg-[#121315] text-[#F3F4F6] antialiased selection:bg-[#E11D48]/25 selection:text-[#F3F4F6] relative">
      <div className="w-full max-w-md relative z-10 animate-fade-in">
        <div className="bg-[#181A1E] border border-[#383D47] rounded-[4px] shadow-tac-modal p-8 sm:p-10">
          {/* Logo & Header */}
          <div className="flex flex-col items-center text-center mb-8">
            <div className="p-3 rounded-[3px] bg-[#121315] border border-[#383D47] text-[#E11D48] mb-4">
              <Shield className="w-7 h-7 text-[#E11D48]" />
            </div>
            <h1 className="text-xl font-extrabold tracking-tight text-[#F3F4F6] flex items-center gap-2 font-sans">
              SentinelAI
              <span className="text-[10px] font-mono font-semibold px-1.5 py-0.2 rounded-[2px] bg-[#282C34] text-[#E11D48] border border-[#383D47]">
                SOC 1.0
              </span>
            </h1>
            <p className="text-xs text-[#9CA3AF] mt-1 font-mono">
              Deterministic Autonomous SecOps Console
            </p>
          </div>

          {/* Error Banner */}
          {error && (
            <div className="mb-6 p-3 rounded-[3px] bg-[#F16B7A]/10 border border-[#F16B7A]/40 text-[#F16B7A] text-xs font-mono flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-[#F16B7A]" />
              <span>{error}</span>
            </div>
          )}

          {/* Form */}
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="usernameInput" className="block text-xs font-semibold text-[#9CA3AF] uppercase tracking-wider mb-1.5 font-mono">
                Username
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-[#9CA3AF] absolute left-3 top-3" />
                <input
                  id="usernameInput"
                  type="text"
                  required
                  placeholder="admin, analyst, approver, auditor"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  disabled={isSubmitting}
                  className="w-full pl-9 pr-3 py-2 rounded-[3px] bg-[#121315] border border-[#383D47] text-xs text-[#F3F4F6] placeholder-[#717684] focus:outline-none focus:border-[#E11D48] font-mono transition-colors"
                />
              </div>
            </div>

            <div>
              <label htmlFor="passwordInput" className="block text-xs font-semibold text-[#9CA3AF] uppercase tracking-wider mb-1.5 font-mono">
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-[#9CA3AF] absolute left-3 top-3" />
                <input
                  id="passwordInput"
                  type="password"
                  placeholder="••••••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  disabled={isSubmitting}
                  className="w-full pl-9 pr-3 py-2 rounded-[3px] bg-[#121315] border border-[#383D47] text-xs text-[#F3F4F6] placeholder-[#717684] focus:outline-none focus:border-[#E11D48] font-mono transition-colors"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={isSubmitting}
              className="w-full py-2.5 px-4 rounded-[3px] bg-[#E11D48] hover:bg-[#F43F5E] text-white font-semibold text-xs flex items-center justify-center gap-2 transition-colors disabled:opacity-50"
            >
              <span>{isSubmitting ? 'Authenticating Operator...' : 'Authenticate to SecOps Console'}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </form>

          {/* Quick-credential Preset Buttons */}
          <div className="mt-8 pt-6 border-t border-[#383D47]">
            <span className="block text-[11px] font-mono text-[#9CA3AF] mb-2.5 text-center">
              Quick Role Authentication Presets
            </span>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setCredentials('admin', '')}
                className="px-2.5 py-1.5 rounded-[3px] bg-[#282C34] hover:bg-[#202328] border border-[#383D47] text-xs font-mono text-[#F3F4F6] flex items-center justify-between transition-colors"
              >
                <span>admin</span>
                <span className="text-[10px] text-[#9CA3AF]">superuser</span>
              </button>

              <button
                type="button"
                onClick={() => setCredentials('approver', '')}
                className="px-2.5 py-1.5 rounded-[3px] bg-[#282C34] hover:bg-[#202328] border border-[#383D47] text-xs font-mono text-[#F3F4F6] flex items-center justify-between transition-colors"
              >
                <span>approver</span>
                <span className="text-[10px] text-[#D8CF84]">hitl-gate</span>
              </button>

              <button
                type="button"
                onClick={() => setCredentials('analyst', '')}
                className="px-2.5 py-1.5 rounded-[3px] bg-[#282C34] hover:bg-[#202328] border border-[#383D47] text-xs font-mono text-[#F3F4F6] flex items-center justify-between transition-colors"
              >
                <span>analyst</span>
                <span className="text-[10px] text-[#94A3B8]">triage</span>
              </button>

              <button
                type="button"
                onClick={() => setCredentials('auditor', '')}
                className="px-2.5 py-1.5 rounded-[3px] bg-[#282C34] hover:bg-[#202328] border border-[#383D47] text-xs font-mono text-[#F3F4F6] flex items-center justify-between transition-colors"
              >
                <span>auditor</span>
                <span className="text-[10px] text-[#E2E8F0]">compliance</span>
              </button>
            </div>
          </div>

          <div className="mt-6 flex items-center justify-center gap-1.5 text-[10px] font-mono text-[#717684]">
            <CheckCircle2 className="w-3 h-3 text-[#E2E8F0]" />
            <span>PBKDF2 SHA-256 Hashing • Policy Guardrails Enforced</span>
          </div>
        </div>
      </div>
    </div>
  );
};

export default LoginView;
