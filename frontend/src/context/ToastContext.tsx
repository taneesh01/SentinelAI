import React, { createContext, useContext, useState, useCallback } from 'react';
import { CheckCircle2, AlertCircle, Info, AlertTriangle, X } from 'lucide-react';

export type ToastType = 'success' | 'error' | 'warning' | 'info';

export interface ToastItem {
  id: string;
  type: ToastType;
  title: string;
  description?: string;
  duration?: number;
}

interface ToastContextType {
  toasts: ToastItem[];
  addToast: (toast: Omit<ToastItem, 'id'>) => string;
  removeToast: (id: string) => void;
  toast: {
    success: (title: string, description?: string) => string;
    error: (title: string, description?: string) => string;
    warning: (title: string, description?: string) => string;
    info: (title: string, description?: string) => string;
  };
}

const ToastContext = createContext<ToastContextType | undefined>(undefined);

export const ToastProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const removeToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const addToast = useCallback((toast: Omit<ToastItem, 'id'>) => {
    const id = Math.random().toString(36).substring(2, 9);
    const newToast: ToastItem = { ...toast, id };
    setToasts((prev) => [...prev.slice(-3), newToast]); // Stack at most 4 toasts

    const duration = toast.duration || 4000;
    setTimeout(() => {
      removeToast(id);
    }, duration);

    return id;
  }, [removeToast]);

  const toastMethods = {
    success: (title: string, description?: string) => addToast({ type: 'success', title, description }),
    error: (title: string, description?: string) => addToast({ type: 'error', title, description }),
    warning: (title: string, description?: string) => addToast({ type: 'warning', title, description }),
    info: (title: string, description?: string) => addToast({ type: 'info', title, description }),
  };

  return (
    <ToastContext.Provider value={{ toasts, addToast, removeToast, toast: toastMethods }}>
      {children}
      {/* Tactical SOC Toast Viewport */}
      <div
        aria-live="polite"
        className="fixed bottom-4 right-4 z-[100] flex flex-col gap-2 pointer-events-none max-w-sm w-full"
      >
        {toasts.map((t) => {
          const iconMap = {
            success: <CheckCircle2 className="w-4 h-4 text-[#68B99A] shrink-0 mt-0.5" />,
            error: <AlertCircle className="w-4 h-4 text-[#F06464] shrink-0 mt-0.5" />,
            warning: <AlertTriangle className="w-4 h-4 text-[#E9A34A] shrink-0 mt-0.5" />,
            info: <Info className="w-4 h-4 text-[#8CB8D8] shrink-0 mt-0.5" />,
          };

          const borderMap = {
            success: 'border-[#68B99A]/40 bg-[#191F1A]',
            error: 'border-[#F06464]/40 bg-[#191F1A]',
            warning: 'border-[#E9A34A]/40 bg-[#191F1A]',
            info: 'border-[#8CB8D8]/40 bg-[#191F1A]',
          };

          const leftIndicator = {
            success: 'bg-[#68B99A]',
            error: 'bg-[#F06464]',
            warning: 'bg-[#E9A34A]',
            info: 'bg-[#8CB8D8]',
          };

          return (
            <div
              key={t.id}
              className={`pointer-events-auto relative flex items-start gap-3 p-3 rounded-[3px] border shadow-2xl transition-all duration-150 animate-slide-up overflow-hidden ${borderMap[t.type]}`}
            >
              {/* Tactical Left Accent Strip */}
              <div className={`absolute left-0 top-0 bottom-0 w-1 ${leftIndicator[t.type]}`} />
              
              <div className="pl-1">
                {iconMap[t.type]}
              </div>
              <div className="flex-1 min-w-0">
                <h5 className="text-xs font-semibold text-[#E9EFE3] font-sans tracking-tight">{t.title}</h5>
                {t.description && (
                  <p className="text-[11px] text-[#A0AA9F] font-mono mt-0.5 break-all leading-tight">{t.description}</p>
                )}
              </div>
              <button
                onClick={() => removeToast(t.id)}
                className="p-1 rounded-[2px] text-[#A0AA9F] hover:text-[#E9EFE3] hover:bg-[#263027] transition-colors"
                aria-label="Close notification"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
};

export const useToast = () => {
  const context = useContext(ToastContext);
  if (!context) {
    return {
      toasts: [],
      addToast: () => '',
      removeToast: () => {},
      toast: {
        success: () => '',
        error: () => '',
        warning: () => '',
        info: () => '',
      },
    };
  }
  return context;
};

export default ToastProvider;
