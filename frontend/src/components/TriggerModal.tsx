import React, { useState } from 'react';
import { X, Play, Terminal, AlertCircle } from 'lucide-react';
import { api } from '../services/api';

interface TriggerModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (investigationId: string) => void;
}

const DEFAULT_TEMPLATES: Record<string, Record<string, any>> = {
  phishing: {
    url: 'https://login-verify-account-security.invalid/auth/session',
    sender: 'security-alert@external-warning.invalid',
    recipient: 'finance-lead@company.local',
    subject: 'Urgent: Verify Your Corporate Payroll Account',
  },
  ransomware: {
    host: 'workstation-fin-04',
    user: 'alice.finance',
    process: 'enc_payload.exe',
    encrypted_extension: '.locked',
    ransom_note: 'README_RESTORE_FILES.txt',
  },
  brute_force: {
    target_service: 'ssh',
    target_ip: '10.0.4.15',
    source_ip: '198.51.100.88',
    failed_attempts: 1420,
    target_username: 'root',
  },
  port_scan: {
    source_ip: '203.0.113.45',
    target_subnet: '10.0.0.0/24',
    scanned_ports: [22, 80, 443, 3389, 8080],
    duration_seconds: 18,
  },
};

export const TriggerModal: React.FC<TriggerModalProps> = ({ isOpen, onClose, onSuccess }) => {
  const [eventType, setEventType] = useState('phishing');
  const [payloadStr, setPayloadStr] = useState(JSON.stringify(DEFAULT_TEMPLATES['phishing'], null, 2));
  const [customId, setCustomId] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleEventTypeChange = (newType: string) => {
    setEventType(newType);
    if (DEFAULT_TEMPLATES[newType]) {
      setPayloadStr(JSON.stringify(DEFAULT_TEMPLATES[newType], null, 2));
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    let parsedPayload: Record<string, any>;
    try {
      parsedPayload = JSON.parse(payloadStr);
    } catch {
      setError('Payload must be valid JSON.');
      return;
    }

    setIsSubmitting(true);
    try {
      const resp = await api.triggerInvestigation({
        event_type: eventType,
        raw_payload: parsedPayload,
        investigation_id: customId.trim() || undefined,
      });
      const newId = resp.investigation_id;
      onSuccess(newId);
      onClose();
    } catch (err: any) {
      setError(err.message || 'Failed to trigger investigation.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-fadeIn">
      <div className="w-full max-w-xl bg-soc-surface border border-slate-700 rounded-xl shadow-2xl overflow-hidden text-slate-200">
        <div className="px-6 py-4 border-b border-slate-700 bg-slate-900/60 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Terminal className="w-5 h-5 text-blue-400" />
            <h3 className="font-semibold text-white text-sm">Trigger Autonomous SecOps Investigation</h3>
          </div>
          <button
            onClick={onClose}
            disabled={isSubmitting}
            className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {error && (
            <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-xs font-mono flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="eventTypeSelect" className="block text-xs font-semibold text-white uppercase tracking-wider mb-1.5">
                Event Type
              </label>
              <select
                id="eventTypeSelect"
                value={eventType}
                onChange={(e) => handleEventTypeChange(e.target.value)}
                disabled={isSubmitting}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-blue-500 font-mono"
              >
                <option value="phishing">phishing</option>
                <option value="ransomware">ransomware</option>
                <option value="brute_force">brute_force</option>
                <option value="port_scan">port_scan</option>
                <option value="data_exfiltration">data_exfiltration</option>
              </select>
            </div>

            <div>
              <label htmlFor="customIdInput" className="block text-xs font-semibold text-white uppercase tracking-wider mb-1.5">
                Investigation ID <span className="text-slate-400 text-[10px]">(Optional)</span>
              </label>
              <input
                id="customIdInput"
                type="text"
                placeholder="Auto-generated UUID if blank"
                value={customId}
                onChange={(e) => setCustomId(e.target.value)}
                disabled={isSubmitting}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 placeholder-slate-400 focus:outline-none focus:border-blue-500 font-mono"
              />
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label htmlFor="payloadTextarea" className="block text-xs font-semibold text-white uppercase tracking-wider">
                Raw Event Observables (JSON)
              </label>
              <span className="text-[11px] font-mono text-slate-400">Max 64 KB</span>
            </div>
            <textarea
              id="payloadTextarea"
              rows={8}
              value={payloadStr}
              onChange={(e) => setPayloadStr(e.target.value)}
              disabled={isSubmitting}
              className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200 font-mono focus:outline-none focus:border-blue-500 whitespace-pre"
            />
          </div>

          <div className="pt-2 flex items-center justify-end gap-3 border-t border-slate-800">
            <button
              type="button"
              onClick={onClose}
              disabled={isSubmitting}
              className="px-4 py-2 rounded-lg border border-slate-700 hover:bg-slate-800 text-xs font-medium text-slate-300 transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isSubmitting}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white shadow-sm flex items-center gap-1.5 transition-colors disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {isSubmitting ? 'Dispatching...' : 'Dispatch Investigation'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

export default TriggerModal;
