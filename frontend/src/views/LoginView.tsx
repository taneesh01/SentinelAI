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
    <div className="min-h-screen w-full flex items-center justify-center p-4 bg-[#111512] text-[#E9EFE3] antialiased selection:bg-[#C4E36C]/25 selection:text-[#E9EFE3] relative">
      <div className="w-full max-w-md relative z-10 animate-fade-in">
        <div className="bg-[#191F1A] border border-[#394339] rounded-[4px] shadow-tac-modal p-8 sm:p-10">
          {/* Logo & Header */}
          <div className="flex flex-col items-center text-center mb-8">
            <div className="p-3 rounded-[3px] bg-[#111512] border border-[#394339] text-[#C4E36C] mb-4">
              <Shield className="w-7 h-7 text-[#C4E36C]" />
            </div>
            <h1 className="text-xl font-extrabold tracking-tight text-[#E9EFE3] flex items-center gap-2 font-sans">
              SentinelAI
              <span className="text-[10px] font-mono font-semibold px-1.5 py-0.2 rounded-[2px] bg-[#263027] text-[#C4E36C] border border-[#394339]">
                SOC 1.0
              </span>
            </h1>
            <p className="text-xs text-[#A0AA9F] mt-1 font-mono">
              Deterministic Autonomous SecOps Console
            </p>
          </div>

          {/* Error Banner */}
          {error && (
            <div className="mb-6 p-3 rounded-[3px] bg-[#F06464]/10 border border-[#F06464]/40 text-[#F06464] text-xs font-mono flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-[#F06464]" />
              <span>{error}</span>
            </div>
          )}

          {/* Form */}
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="usernameInput" className="block text-xs font-semibold text-[#A0AA9F] uppercase tracking-wider mb-1.5 font-mono">
                Username
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-[#A0AA9F] absolute left-3 top-3" />
                <input
                  id="usernameInput"
                  type="text"
                  required
                  placeholder="admin, analyst, approver, auditor"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  disabled={isSubmitting}
                  className="w-full pl-9 pr-3 py-2 rounded-[3px] bg-[#111512] border border-[#394339] text-xs text-[#E9EFE3] placeholder-[#6C776B] focus:outline-none focus:border-[#C4E36C] font-mono transition-colors"
                />
              </div>
            </div>

            <div>
              <label htmlFor="passwordInput" className="block text-xs font-semibold text-[#A0AA9F] uppercase tracking-wider mb-1.5 font-mono">
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-[#A0AA9F] absolute left-3 top-3" />
                <input
                  id="passwordInput"
                  type="password"
                  placeholder="••••••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  disabled={isSubmitting}
                  className="w-full pl-9 pr-3 py-2 rounded-[3px] bg-[#111512] border border-[#394339] text-xs text-[#E9EFE3] placeholder-[#6C776B] focus:outline-none focus:border-[#C4E36C] font-mono transition-colors"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={isSubmitting}
              className="w-full py-2.5 px-4 rounded-[3px] bg-[#C4E36C] hover:bg-[#D4EE85] text-[#111512] font-semibold text-xs flex items-center justify-center gap-2 transition-colors disabled:opacity-50"
            >
              <span>{isSubmitting ? 'Authenticating Operator...' : 'Authenticate to SecOps Console'}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </form>

          {/* Quick-credential Preset Buttons */}
          <div className="mt-8 pt-6 border-t border-[#394339]">
            <span className="block text-[11px] font-mono text-[#A0AA9F] mb-2.5 text-center">
              Quick Role Authentication Presets
            </span>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setCredentials('admin', '')}
                className="px-2.5 py-1.5 rounded-[3px] bg-[#263027] hover:bg-[#222B23] border border-[#394339] text-xs font-mono text-[#E9EFE3] flex items-center justify-between transition-colors"
              >
                <span>admin</span>
                <span className="text-[10px] text-[#A0AA9F]">superuser</span>
              </button>

              <button
                type="button"
                onClick={() => setCredentials('approver', '')}
                className="px-2.5 py-1.5 rounded-[3px] bg-[#263027] hover:bg-[#222B23] border border-[#394339] text-xs font-mono text-[#E9EFE3] flex items-center justify-between transition-colors"
              >
                <span>approver</span>
                <span className="text-[10px] text-[#E9A34A]">hitl-gate</span>
              </button>

              <button
                type="button"
                onClick={() => setCredentials('analyst', '')}
                className="px-2.5 py-1.5 rounded-[3px] bg-[#263027] hover:bg-[#222B23] border border-[#394339] text-xs font-mono text-[#E9EFE3] flex items-center justify-between transition-colors"
              >
                <span>analyst</span>
                <span className="text-[10px] text-[#8CB8D8]">triage</span>
              </button>

              <button
                type="button"
                onClick={() => setCredentials('auditor', '')}
                className="px-2.5 py-1.5 rounded-[3px] bg-[#263027] hover:bg-[#222B23] border border-[#394339] text-xs font-mono text-[#E9EFE3] flex items-center justify-between transition-colors"
              >
                <span>auditor</span>
                <span className="text-[10px] text-[#68B99A]">compliance</span>
              </button>
            </div>
          </div>

          <div className="mt-6 flex items-center justify-center gap-1.5 text-[10px] font-mono text-[#6C776B]">
            <CheckCircle2 className="w-3 h-3 text-[#68B99A]" />
            <span>PBKDF2 SHA-256 Hashing • Policy Guardrails Enforced</span>
          </div>
        </div>
      </div>
    </div>
  );
};

export default LoginView;
