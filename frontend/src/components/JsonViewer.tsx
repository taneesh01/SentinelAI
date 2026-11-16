import React, { useState } from 'react';
import { Copy, Check, ChevronDown, ChevronRight, Code } from 'lucide-react';
import { useToast } from '../context/ToastContext';

interface JsonViewerProps {
  data: any;
  title?: string;
  initialExpanded?: boolean;
  initialExpandedDepth?: number;
}

export const JsonViewer: React.FC<JsonViewerProps> = ({
  data,
  title,
  initialExpanded = true,
  initialExpandedDepth: _initialExpandedDepth,
}) => {
  const { toast } = useToast();
  const [copied, setCopied] = useState(false);
  const [isExpanded, setIsExpanded] = useState(initialExpanded);

  const formattedJson = JSON.stringify(data, null, 2);

  const handleCopy = () => {
    navigator.clipboard.writeText(formattedJson);
    setCopied(true);
    toast.success('JSON payload copied to clipboard');
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="rounded-[4px] border border-[#394339] bg-[#191F1A] overflow-hidden font-mono text-xs">
      <div className="flex items-center justify-between px-3.5 py-2 bg-[#111512] border-b border-[#394339]">
        <button
          onClick={() => setIsExpanded(!isExpanded)}
          className="flex items-center gap-2 text-[#E9EFE3] hover:text-[#C4E36C] font-medium transition-colors"
        >
          {isExpanded ? (
            <ChevronDown className="w-3.5 h-3.5 text-[#C4E36C]" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5 text-[#A0AA9F]" />
          )}
          <Code className="w-3.5 h-3.5 text-[#A0AA9F]" />
          <span>{title || 'JSON Payload'}</span>
        </button>

        <button
          onClick={handleCopy}
          className="flex items-center gap-1.5 px-2 py-0.5 rounded-[2px] bg-[#263027] hover:bg-[#222B23] border border-[#394339] text-[#A0AA9F] hover:text-[#E9EFE3] text-[11px] font-mono transition-colors"
        >
          {copied ? (
            <>
              <Check className="w-3 h-3 text-[#68B99A]" />
              <span className="text-[#68B99A] font-semibold">Copied</span>
            </>
          ) : (
            <>
              <Copy className="w-3 h-3 text-[#A0AA9F]" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>

      {isExpanded && (
        <div className="p-3.5 max-h-[380px] overflow-auto leading-relaxed select-text bg-[#111512]">
          <pre className="text-[#E9EFE3] font-mono text-xs whitespace-pre-wrap break-all leading-normal">
            {formattedJson}
          </pre>
        </div>
      )}
    </div>
  );
};

export default JsonViewer;
