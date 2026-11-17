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
    <div className="rounded-[4px] border border-[#383D47] bg-[#181A1E] overflow-hidden font-mono text-xs">
      <div className="flex items-center justify-between px-3.5 py-2 bg-[#121315] border-b border-[#383D47]">
        <button
          onClick={() => setIsExpanded(!isExpanded)}
          className="flex items-center gap-2 text-[#F3F4F6] hover:text-[#E11D48] font-medium transition-colors"
        >
          {isExpanded ? (
            <ChevronDown className="w-3.5 h-3.5 text-[#E11D48]" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5 text-[#9CA3AF]" />
          )}
          <Code className="w-3.5 h-3.5 text-[#9CA3AF]" />
          <span>{title || 'JSON Payload'}</span>
        </button>

        <button
          onClick={handleCopy}
          className="flex items-center gap-1.5 px-2 py-0.5 rounded-[2px] bg-[#282C34] hover:bg-[#202328] border border-[#383D47] text-[#9CA3AF] hover:text-[#F3F4F6] text-[11px] font-mono transition-colors"
        >
          {copied ? (
            <>
              <Check className="w-3 h-3 text-[#E2E8F0]" />
              <span className="text-[#E2E8F0] font-semibold">Copied</span>
            </>
          ) : (
            <>
              <Copy className="w-3 h-3 text-[#9CA3AF]" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>

      {isExpanded && (
        <div className="p-3.5 max-h-[380px] overflow-auto leading-relaxed select-text bg-[#121315]">
          <pre className="text-[#F3F4F6] font-mono text-xs whitespace-pre-wrap break-all leading-normal">
            {formattedJson}
          </pre>
        </div>
      )}
    </div>
  );
};

export default JsonViewer;
